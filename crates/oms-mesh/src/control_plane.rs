//! The control plane: it knows the nodes, issues their credentials and signs the policy.
//!
//! A node gets in with an invitation that works once and only for a while, or because its identity
//! was registered before. It then gets a credential that is valid for a short time and has to be
//! renewed. The policy decides what the credential is good for, and it allows nothing by default.
//!
//! Every change is written to disk before anybody sees it, so a restart never takes back a
//! revocation.

mod client;
mod registry;
mod serving;

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use oms_sdk::Clock;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, watch};

pub use self::client::ControlPlaneLink;
pub(crate) use self::client::unexpected;
use self::registry::Registry;
use crate::{
    address::{NodeName, NodeRef},
    caps::MeshCap,
    error::MeshError,
    identity::{MeshIdentity, NodeId, PublicKey},
    invite::{Invite, InviteId, InviteSecret},
    policy::{
        Access, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern, Target,
        TargetPattern,
    },
    protocol::{Enrollment, Frame, MAX_CLOCK_SKEW_MS, RouterAddress},
    runtime::{blocking, lock},
    token::{MeshToken, NodeCertificate, RootGrant},
    transport::Endpoint,
};

/// How often a credential can be passed on.
const MAX_DELEGATIONS: usize = 4;
/// Most routers that are connected at the same time. Nodes use one, and the others stand by.
const MAX_ROUTERS: usize = 16;
/// Invitations are short-lived bearer secrets.
pub const MAX_INVITE_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;

/// Settings of a [`ControlPlane`].
#[derive(Clone)]
pub struct ControlPlaneConfig {
    /// The key that signs all credentials and policies. Its loss is the loss of the mesh.
    pub identity: MeshIdentity,
    pub clock: Arc<dyn Clock>,
    /// Where nodes, invitations and policy are kept. Without a path they are gone after a restart.
    pub state_file: Option<PathBuf>,
    /// How long a credential is valid.
    pub credential_lifetime: Duration,
    /// Whether the control plane relays between the nodes itself. It then accepts no other router.
    pub is_router: bool,
}

impl ControlPlaneConfig {
    pub const DEFAULT_LIFETIME: Duration = Duration::from_hours(1);

    /// A control plane that is a router too and keeps nothing on disk.
    pub fn in_memory(identity: MeshIdentity, clock: Arc<dyn Clock>) -> Self {
        Self {
            identity,
            clock,
            state_file: None,
            credential_lifetime: Self::DEFAULT_LIFETIME,
            is_router: true,
        }
    }
}

impl fmt::Debug for ControlPlaneConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneConfig")
            .field("identity", &self.identity)
            .field("state_file", &self.state_file)
            .field("credential_lifetime", &self.credential_lifetime)
            .field("is_router", &self.is_router)
            .finish_non_exhaustive()
    }
}

/// What a new node may do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub target: TargetPattern,
    pub caps: MeshCap,
}

/// Terms of an invitation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteOptions {
    /// The name that the new node gets. Without it, the node chooses one.
    pub name: Option<NodeName>,
    /// How long the invitation is valid.
    pub lifetime_ms: u64,
    /// Becomes rules of the policy for the new node when it joins. Without grants, it may only
    /// connect.
    pub grants: Vec<Grant>,
}

impl InviteOptions {
    pub const DEFAULT_LIFETIME_MS: u64 = 60 * 60 * 1000;
}

impl Default for InviteOptions {
    fn default() -> Self {
        Self {
            name: None,
            lifetime_ms: Self::DEFAULT_LIFETIME_MS,
            grants: Vec::new(),
        }
    }
}

/// A node that the control plane knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEntry {
    pub node: NodeId,
    pub name: NodeName,
    pub registered_at_ms: u64,
    /// The node can never join again with this identity.
    pub is_revoked: bool,
}

/// An invitation that has not been used or withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenInvitation {
    pub id: InviteId,
    pub issuer: NodeId,
    pub expires_at_ms: u64,
    pub name: Option<NodeName>,
}

/// The policy, nodes and open invitations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlaneStatus {
    pub policy: PolicySnapshot,
    pub nodes: Vec<NodeEntry>,
    pub invitations: Vec<OpenInvitation>,
}

/// Changes the control plane. Needs the capability `admin-policy` for `mesh://policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminCommand {
    AddRule(PolicyRule),
    /// Removes the rule with this number.
    RemoveRule(u64),
    /// Refuses a node for ever, and everything that it has passed on.
    RevokeNode(NodeRef),
    /// Refuses the present credentials of a node. It can fetch a new one.
    RevokeCredentials(NodeRef),
    /// Refuses all present credentials of all nodes. They have to fetch new ones.
    BumpPolicyEpoch,
    Invite(InviteOptions),
    WithdrawInvite(InviteId),
    /// Lets a node join without an invitation.
    RegisterNode {
        node: NodeId,
        name: NodeName,
    },
    Status,
}

/// Answer to an [`AdminCommand`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminReply {
    Done,
    RuleAdded(u64),
    Revoked(NodeEntry),
    PolicyEpoch(u64),
    Invited(Invite),
    Status(ControlPlaneStatus),
}

struct Inner {
    identity: MeshIdentity,
    clock: Arc<dyn Clock>,
    state_file: Option<PathBuf>,
    lifetime_ms: u64,
    is_router: bool,
    registry: Mutex<Registry>,
    /// Held during a change, so changes happen one after the other.
    changing: Arc<AsyncMutex<()>>,
    policy: watch::Sender<Arc<SignedPolicy>>,
    /// The connected routers in the order in which they came. Nodes use the first one.
    routers: watch::Sender<Vec<ConnectedRouter>>,
}

/// The control plane of a mesh. Copies refer to the same one.
#[derive(Clone)]
pub struct ControlPlane(Arc<Inner>);

impl fmt::Debug for ControlPlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlane")
            .field("node", &self.node())
            .finish_non_exhaustive()
    }
}

impl ControlPlane {
    /// Starts the control plane with what it knew before.
    pub async fn open(config: ControlPlaneConfig) -> Result<Self, MeshError> {
        let registry = match config.state_file.clone() {
            Some(path) => blocking(move || Registry::load(&path)).await?,
            None => Registry::default(),
        };
        let lifetime_ms = u64::try_from(config.credential_lifetime.as_millis())
            .map_err(|_| MeshError::invalid("credential lifetime", "it is too long"))?;
        let signed = SignedPolicy::sign(registry.policy().clone(), &config.identity);
        let (policy, _) = watch::channel(Arc::new(signed));
        Ok(Self(Arc::new(Inner {
            identity: config.identity,
            clock: config.clock,
            state_file: config.state_file,
            lifetime_ms,
            is_router: config.is_router,
            registry: Mutex::new(registry),
            changing: Arc::new(AsyncMutex::new(())),
            policy,
            routers: watch::Sender::new(Vec::new()),
        })))
    }

    /// Writes the state of a new control plane that knows nobody yet.
    pub(crate) fn create_state(path: &Path) -> Result<(), MeshError> {
        Registry::default().save(path)
    }

    /// Lets the node of this very process join and do everything, if it has not joined before.
    pub(crate) async fn admit_own_node(
        &self,
        node: NodeId,
        name: NodeName,
    ) -> Result<(), MeshError> {
        if lock(&self.0.registry).node(&node).is_some() {
            return Ok(());
        }
        self.change(move |registry, now_ms| {
            registry.register(node, name, now_ms)?;
            registry.add_rule(PolicyRule::allow(
                SubjectPattern::Node(node),
                TargetPattern::Any,
                MeshCap::ALL,
            ))
        })
        .await?;
        Ok(())
    }

    /// The identity of the control plane itself.
    pub fn node(&self) -> NodeId {
        self.0.identity.node_id()
    }

    /// The key that all credentials and policies have to be signed with.
    pub fn trust_root(&self) -> PublicKey {
        self.0.identity.public_key()
    }

    /// The current policy, and all later ones.
    pub fn watch_policy(&self) -> watch::Receiver<Arc<SignedPolicy>> {
        self.0.policy.subscribe()
    }

    pub fn status(&self) -> ControlPlaneStatus {
        let now_ms = self.0.clock.now_unix_ms();
        lock(&self.0.registry).status(now_ms)
    }

    /// Changes a copy of the registry, stores it, and only then puts it in place of the old one.
    async fn change<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut Registry, u64) -> Result<T, MeshError> + Send + 'static,
    ) -> Result<T, MeshError> {
        let changing = Arc::clone(&self.0.changing).lock_owned().await;
        let inner = Arc::clone(&self.0);
        blocking(move || {
            let _changing = changing;
            let mut next = lock(&inner.registry).clone();
            let result = change(&mut next, inner.clock.now_unix_ms())?;
            if let Some(path) = &inner.state_file {
                next.save(path)?;
            }
            let signed = SignedPolicy::sign(next.policy().clone(), &inner.identity);
            *lock(&inner.registry) = next;
            inner.policy.send_if_modified(|current| {
                let is_newer = signed.snapshot.revision > current.snapshot.revision;
                if is_newer {
                    *current = Arc::new(signed);
                }
                is_newer
            });
            Ok(result)
        })
        .await
    }

    /// Adds a rule and returns its number.
    pub async fn add_rule(&self, rule: PolicyRule) -> Result<u64, MeshError> {
        self.change(|registry, _| registry.add_rule(rule)).await
    }

    pub async fn remove_rule(&self, id: u64) -> Result<(), MeshError> {
        self.change(move |registry, _| registry.remove_rule(id))
            .await
    }

    /// Refuses a node for ever, and everything that it has passed on.
    pub async fn revoke_node(&self, node: NodeRef) -> Result<NodeEntry, MeshError> {
        self.change(move |registry, _| registry.revoke_node(&node))
            .await
    }

    /// Refuses the present credentials of a node. It can fetch a new one.
    pub async fn revoke_credentials(&self, node: NodeRef) -> Result<NodeEntry, MeshError> {
        self.change(move |registry, _| registry.revoke_credentials(&node))
            .await
    }

    /// Refuses all present credentials and returns the new epoch.
    pub async fn bump_policy_epoch(&self) -> Result<u64, MeshError> {
        self.change(|registry, _| registry.bump_policy_epoch())
            .await
    }

    /// Creates an invitation that one new node can use once.
    pub async fn invite(
        &self,
        issuer: NodeId,
        options: InviteOptions,
    ) -> Result<Invite, MeshError> {
        let invite = Invite::new(self.node())?;
        let (id, digest) = (invite.id, invite.secret.digest());
        self.change(move |registry, now_ms| {
            registry.add_invite(id, digest, issuer, options, now_ms)
        })
        .await?;
        Ok(invite)
    }

    /// Lets a node join without an invitation. Its ID follows from its public key, so nobody else
    /// can use this.
    pub async fn register_node(&self, node: NodeId, name: NodeName) -> Result<(), MeshError> {
        self.change(move |registry, now_ms| registry.register(node, name, now_ms))
            .await
    }

    pub async fn execute(
        &self,
        issuer: NodeId,
        command: AdminCommand,
    ) -> Result<AdminReply, MeshError> {
        Ok(match command {
            AdminCommand::AddRule(rule) => AdminReply::RuleAdded(self.add_rule(rule).await?),
            AdminCommand::RemoveRule(id) => {
                self.remove_rule(id).await?;
                AdminReply::Done
            }
            AdminCommand::RevokeNode(node) => AdminReply::Revoked(self.revoke_node(node).await?),
            AdminCommand::RevokeCredentials(node) => {
                AdminReply::Revoked(self.revoke_credentials(node).await?)
            }
            AdminCommand::BumpPolicyEpoch => {
                AdminReply::PolicyEpoch(self.bump_policy_epoch().await?)
            }
            AdminCommand::Invite(options) => {
                AdminReply::Invited(self.invite(issuer, options).await?)
            }
            AdminCommand::WithdrawInvite(id) => {
                self.change(move |registry, _| registry.withdraw_invite(id))
                    .await?;
                AdminReply::Done
            }
            AdminCommand::RegisterNode { node, name } => {
                self.register_node(node, name).await?;
                AdminReply::Done
            }
            AdminCommand::Status => AdminReply::Status(self.status()),
        })
    }

    /// Lets a node join. `peer` has proved that it holds the key of its identity.
    pub(crate) async fn enroll(
        &self,
        peer: NodeId,
        name: Option<NodeName>,
        invite: Option<(InviteId, InviteSecret)>,
    ) -> Result<Enrollment, MeshError> {
        // A node that is registered already changes nothing, so this needs no write.
        let is_known = lock(&self.0.registry).node(&peer).is_some();
        if !is_known {
            let invite = invite.map(|(id, secret)| (id, secret.digest()));
            self.change(move |registry, now_ms| registry.join(peer, name, invite, now_ms))
                .await?;
        }
        self.issue(peer)
    }

    /// Issues a credential to a registered node.
    pub(crate) fn issue(&self, peer: NodeId) -> Result<Enrollment, MeshError> {
        let inner = &self.0;
        let (name, token) = {
            let registry = lock(&inner.registry);
            let entry = registry.node(&peer).ok_or_else(|| {
                MeshError::EnrollmentRefused("this node has not joined the mesh".into())
            })?;
            if entry.is_revoked {
                return Err(MeshError::EnrollmentRefused("this node was revoked".into()));
            }
            let now_ms = inner.clock.now_unix_ms();
            let policy = registry.policy();
            let grant = RootGrant {
                issuer: self.node(),
                subject: peer,
                name: entry.name.clone(),
                // The policy decides what a node may do. What the node passes on is narrower.
                caps: MeshCap::ALL,
                scope: vec![TargetPattern::Any],
                not_before_ms: now_ms.saturating_sub(MAX_CLOCK_SKEW_MS),
                not_after_ms: now_ms.saturating_add(inner.lifetime_ms),
                policy_epoch: policy.policy_epoch,
                revocation_epoch: policy.revocation_epoch,
                max_hops: MAX_DELEGATIONS,
            };
            (entry.name.clone(), MeshToken::issue(grant, &inner.identity))
        };
        let active = inner
            .routers
            .borrow()
            .first()
            .map(|router| router.address.clone());
        Ok(Enrollment {
            trust_root: self.trust_root(),
            token,
            certificate: NodeCertificate::issue(peer, name, &inner.identity),
            policy: SignedPolicy::clone(&inner.policy.borrow()),
            router: active,
            is_router: inner.is_router,
        })
    }

    /// Whether the policy allows a node to do something to the mesh itself.
    fn authorize(&self, peer: NodeId, target: &Target, caps: MeshCap) -> Result<(), MeshError> {
        let enrollment = self.issue(peer)?;
        let mut view = PolicyView::new(enrollment.trust_root);
        view.adopt(&enrollment.policy)?;
        let token = enrollment.token.verify(&enrollment.trust_root)?;
        let access = Access {
            member: None,
            target,
            caps,
            task: None,
        };
        view.authorize(&token, &access, self.0.clock.now_unix_ms())
            .map(|_| ())
    }

    /// Answers a request of a node. Returns `None` for a frame that is not for the control plane.
    pub(crate) async fn answer(&self, peer: NodeId, frame: Frame) -> Option<Frame> {
        let (request, answer) = match frame {
            Frame::Enroll {
                request,
                name,
                invite,
            } => {
                let enrolled = self.enroll(peer, name, invite).await;
                (
                    request,
                    enrolled.map(|enrollment| Frame::enrolled(request, enrollment)),
                )
            }
            Frame::Refresh { request } => {
                let issued = self.issue(peer);
                (
                    request,
                    issued.map(|enrollment| Frame::enrolled(request, enrollment)),
                )
            }
            Frame::Admin { request, command } => {
                let reply = match self.authorize(peer, &Target::Policy, MeshCap::ADMIN_POLICY) {
                    Ok(()) => self.execute(peer, command).await,
                    Err(error) => Err(error),
                };
                let answer = reply.map(|reply| Frame::AdminReply {
                    request,
                    reply: Box::new(reply),
                });
                (request, answer)
            }
            _ => return None,
        };
        Some(answer.unwrap_or_else(|error| Frame::error(Some(request), &error)))
    }

    /// Lets a router receive every new policy, and puts it in line for the time when nodes need it.
    ///
    /// All nodes use the same router, because they would not see each other otherwise. The place in
    /// line is lost when the result is dropped.
    fn admit_router(&self, peer: NodeId, endpoint: Endpoint) -> Result<RouterListing, MeshError> {
        if self.0.is_router {
            return Err(MeshError::invalid(
                "router",
                "the control plane relays itself, so it needs no other router",
            ));
        }
        self.authorize(peer, &Target::Relay, MeshCap::ROUTE_RELAY)?;
        let connection = Arc::new(());
        let router = ConnectedRouter {
            address: RouterAddress {
                node: peer,
                endpoint,
            },
            connection: Arc::clone(&connection),
        };
        let is_listed = self.0.routers.send_if_modified(|routers| {
            // A router that connects again before its old connection has ended keeps its place.
            if let Some(known) = routers.iter_mut().find(|known| known.address.node == peer) {
                *known = router;
            } else if routers.len() < MAX_ROUTERS {
                routers.push(router);
            } else {
                return false;
            }
            true
        });
        if !is_listed {
            return Err(MeshError::LimitReached {
                what: "routers",
                limit: MAX_ROUTERS,
            });
        }
        Ok(RouterListing {
            control_plane: self.clone(),
            connection,
        })
    }

    pub(crate) fn identity(&self) -> &MeshIdentity {
        &self.0.identity
    }

    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.0.clock)
    }

    pub(crate) fn is_router(&self) -> bool {
        self.0.is_router
    }
}

/// A router that is connected to the control plane.
#[derive(Debug)]
struct ConnectedRouter {
    address: RouterAddress,
    /// Differs for each connection of the same router.
    connection: Arc<()>,
}

/// The place of a router in line, for as long as its connection lasts.
#[derive(Debug)]
struct RouterListing {
    control_plane: ControlPlane,
    connection: Arc<()>,
}

impl RouterListing {
    fn watch(&self) -> watch::Receiver<Vec<ConnectedRouter>> {
        self.control_plane.0.routers.subscribe()
    }

    fn is_first(&self, routers: &[ConnectedRouter]) -> bool {
        routers
            .first()
            .is_some_and(|first| Arc::ptr_eq(&first.connection, &self.connection))
    }
}

impl Drop for RouterListing {
    /// The router may have connected again already, and then it keeps its place.
    fn drop(&mut self) {
        self.control_plane.0.routers.send_if_modified(|routers| {
            let count = routers.len();
            routers.retain(|router| !Arc::ptr_eq(&router.connection, &self.connection));
            routers.len() < count
        });
    }
}

#[cfg(test)]
mod tests {
    use oms_mesh_kernel::MeshKernelError;
    use oms_sdk::FixedClock;
    use tempfile::TempDir;

    use super::*;

    const NOW: u64 = 1_000_000_000;

    fn identity(byte: u8) -> MeshIdentity {
        MeshIdentity::from_secret_bytes(&[byte; 32])
    }

    async fn control_plane(clock: &Arc<FixedClock>) -> ControlPlane {
        let clock: Arc<dyn Clock> = Arc::<FixedClock>::clone(clock);
        ControlPlane::open(ControlPlaneConfig::in_memory(identity(1), clock))
            .await
            .unwrap()
    }

    fn presented(invite: &Invite) -> (InviteId, InviteSecret) {
        (invite.id, invite.secret.clone())
    }

    fn refusal(result: Result<Enrollment, MeshError>) -> String {
        match result {
            Err(MeshError::EnrollmentRefused(reason)) => reason,
            other => panic!("expected a refused enrollment, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_invitation_works_once_and_not_after_its_time() {
        let clock = Arc::new(FixedClock::new(NOW));
        let mesh = control_plane(&clock).await;
        let (alice, bob) = (identity(2).node_id(), identity(3).node_id());
        assert!(refusal(mesh.enroll(alice, None, None).await).contains("no invitation"));

        let invite = presented(
            &mesh
                .invite(identity(9).node_id(), InviteOptions::default())
                .await
                .unwrap(),
        );
        let joined = mesh
            .enroll(alice, None, Some(invite.clone()))
            .await
            .unwrap();
        assert_eq!(joined.token.holder(), alice);
        // The answer may have been lost, so the same node can ask again.
        mesh.enroll(alice, None, Some(invite.clone()))
            .await
            .unwrap();
        assert!(refusal(mesh.enroll(bob, None, Some(invite)).await).contains("used"));

        let invite = presented(
            &mesh
                .invite(identity(9).node_id(), InviteOptions::default())
                .await
                .unwrap(),
        );
        clock.advance_ms(InviteOptions::DEFAULT_LIFETIME_MS);
        assert!(refusal(mesh.enroll(bob, None, Some(invite)).await).contains("expired"));
    }

    #[tokio::test]
    async fn knowing_the_number_of_an_invitation_is_not_enough() {
        let mesh = control_plane(&Arc::new(FixedClock::new(NOW))).await;
        let invite = mesh
            .invite(identity(9).node_id(), InviteOptions::default())
            .await
            .unwrap();
        let other = Invite::new(mesh.node()).unwrap();
        let guessed = Some((invite.id, other.secret));
        let bob = identity(3).node_id();
        assert!(refusal(mesh.enroll(bob, None, guessed).await).contains("unknown"));
        mesh.enroll(bob, None, Some(presented(&invite)))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn invitations_are_bounded_visible_withdrawable_and_revoked_with_their_issuer() {
        let mesh = control_plane(&Arc::new(FixedClock::new(NOW))).await;
        let issuer = identity(9).node_id();
        mesh.register_node(issuer, "issuer".parse().unwrap())
            .await
            .unwrap();

        let too_long = InviteOptions {
            lifetime_ms: MAX_INVITE_LIFETIME_MS + 1,
            ..InviteOptions::default()
        };
        assert!(mesh.invite(issuer, too_long).await.is_err());

        let first = mesh.invite(issuer, InviteOptions::default()).await.unwrap();
        assert_eq!(mesh.status().invitations[0].id, first.id);
        mesh.execute(issuer, AdminCommand::WithdrawInvite(first.id))
            .await
            .unwrap();
        assert_eq!(mesh.status().invitations, Vec::new());

        let second = mesh.invite(issuer, InviteOptions::default()).await.unwrap();
        mesh.revoke_node(NodeRef::Id(issuer)).await.unwrap();
        assert_eq!(mesh.status().invitations, Vec::new());
        let guest = identity(8).node_id();
        assert!(
            refusal(mesh.enroll(guest, None, Some(presented(&second))).await).contains("unknown")
        );
    }

    #[tokio::test]
    async fn a_registered_node_needs_no_invitation_until_it_is_revoked() {
        let mesh = control_plane(&Arc::new(FixedClock::new(NOW))).await;
        let alice = identity(2).node_id();
        let name: NodeName = "alice".parse().unwrap();
        mesh.register_node(alice, name.clone()).await.unwrap();
        let joined = mesh.enroll(alice, None, None).await.unwrap();
        assert_eq!(joined.certificate.name, name);

        let taken = mesh
            .register_node(identity(3).node_id(), name.clone())
            .await;
        assert!(matches!(taken, Err(MeshError::AlreadyExists { .. })));

        mesh.revoke_node(NodeRef::Name(name)).await.unwrap();
        assert!(refusal(mesh.enroll(alice, None, None).await).contains("revoked"));
        let invite = mesh
            .invite(identity(9).node_id(), InviteOptions::default())
            .await
            .unwrap();
        let again = mesh.enroll(alice, None, Some(presented(&invite))).await;
        assert!(refusal(again).contains("revoked"));

        let mut view = PolicyView::new(mesh.trust_root());
        view.adopt(&mesh.watch_policy().borrow()).unwrap();
        let old = joined.token.verify(&mesh.trust_root()).unwrap();
        assert!(matches!(
            view.check_credential(&old, NOW),
            Err(MeshError::Credential(MeshKernelError::Revoked))
        ));
    }

    #[tokio::test]
    async fn only_a_node_with_the_right_to_it_can_change_the_policy() {
        let mesh = control_plane(&Arc::new(FixedClock::new(NOW))).await;
        let alice = identity(2).node_id();
        mesh.register_node(alice, "alice".parse().unwrap())
            .await
            .unwrap();
        let bump = || Frame::Admin {
            request: 1,
            command: AdminCommand::BumpPolicyEpoch,
        };
        let before = mesh.status().policy.policy_epoch;
        assert!(matches!(
            mesh.answer(alice, bump()).await,
            Some(Frame::Error {
                request: Some(1),
                ..
            })
        ));
        assert_eq!(mesh.status().policy.policy_epoch, before);

        mesh.add_rule(PolicyRule::allow(
            SubjectPattern::Node(alice),
            TargetPattern::Exact(Target::Policy),
            MeshCap::ADMIN_POLICY,
        ))
        .await
        .unwrap();
        assert!(matches!(
            mesh.answer(alice, bump()).await,
            Some(Frame::AdminReply { request: 1, .. })
        ));
        assert_eq!(mesh.status().policy.policy_epoch, before + 1);
    }

    #[tokio::test]
    async fn everything_survives_a_restart_and_a_failed_write_changes_nothing() {
        let dir = TempDir::new().unwrap();
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(NOW));
        let config = ControlPlaneConfig {
            state_file: Some(dir.path().join("control-plane.json")),
            ..ControlPlaneConfig::in_memory(identity(1), clock)
        };
        let alice = identity(2).node_id();
        let before = {
            let mesh = ControlPlane::open(config.clone()).await.unwrap();
            mesh.register_node(alice, "alice".parse().unwrap())
                .await
                .unwrap();
            mesh.revoke_node(NodeRef::Id(alice)).await.unwrap();
            mesh.bump_policy_epoch().await.unwrap();
            mesh.status()
        };
        let mesh = ControlPlane::open(config).await.unwrap();
        assert_eq!(mesh.status(), before);
        assert!(refusal(mesh.enroll(alice, None, None).await).contains("revoked"));

        drop(dir);
        assert!(mesh.bump_policy_epoch().await.is_err());
        assert_eq!(mesh.status(), before);
    }
}
