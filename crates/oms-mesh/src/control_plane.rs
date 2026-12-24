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
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use oms_sdk::Clock;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, watch};

pub use self::client::ControlPlaneLink;
pub(crate) use self::client::unexpected;
use self::registry::{Author, Registry};
use crate::{
    address::{MemberAddress, MemberId, NodeName, NodeRef},
    caps::MeshCap,
    data_dir::DataDir,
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
    /// Whose rights let the node in. This is the control plane itself for the nodes that its own
    /// program has registered.
    pub registered_by: NodeId,
    /// The node can never join again with this identity.
    pub is_revoked: bool,
}

/// An invitation that has not been used or withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenInvitation {
    pub id: InviteId,
    /// The node whose rights were used.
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

/// Who gives an [`AdminCommand`]. The connection has to prove the key that holds the credential.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminActor {
    /// The member that acts, or `None` if the node itself does.
    pub member: Option<MemberAddress>,
    /// The credential that the member acts with, unless it is the one of its node.
    pub credential: Option<MeshToken>,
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

/// The files of the control plane, for as long as it may write to them.
#[derive(Debug, Default)]
struct Storage {
    /// Keeps the directory locked.
    dir: Option<DataDir>,
    is_closed: bool,
}

struct Inner {
    identity: MeshIdentity,
    clock: Arc<dyn Clock>,
    state_file: Option<PathBuf>,
    lifetime_ms: u64,
    is_router: bool,
    /// The node of this very process, whose owner is the owner of the mesh.
    own_node: OnceLock<NodeId>,
    storage: Mutex<Storage>,
    registry: Mutex<Registry>,
    /// Held during a change, so changes happen one after the other.
    changing: Arc<AsyncMutex<()>>,
    policy: watch::Sender<Arc<SignedPolicy>>,
    /// The connected routers in the order in which they came. Nodes use the first one.
    routers: watch::Sender<Vec<ConnectedRouter>>,
}

impl Inner {
    /// Issues a credential to a registered node.
    fn credential(
        &self,
        registry: &Registry,
        peer: NodeId,
        now_ms: u64,
    ) -> Result<MeshToken, MeshError> {
        let entry = registry.node(&peer).ok_or_else(|| {
            MeshError::EnrollmentRefused("this node has not joined the mesh".into())
        })?;
        if entry.is_revoked {
            return Err(MeshError::EnrollmentRefused("this node was revoked".into()));
        }
        let policy = registry.policy();
        let grant = RootGrant {
            issuer: self.identity.node_id(),
            subject: peer,
            name: entry.name.clone(),
            // The policy decides what a node may do. What the node passes on is narrower.
            caps: MeshCap::ALL,
            scope: vec![TargetPattern::Any],
            not_before_ms: now_ms.saturating_sub(MAX_CLOCK_SKEW_MS),
            not_after_ms: now_ms.saturating_add(self.lifetime_ms),
            policy_epoch: policy.policy_epoch,
            revocation_epoch: policy.revocation_epoch,
            max_hops: MAX_DELEGATIONS,
        };
        Ok(MeshToken::issue(grant, &self.identity))
    }

    /// Asks the policy of `registry` whether somebody may do something to the mesh itself. `peer` is
    /// the identity that the connection has proved. Returns whose rights allow it.
    fn authorize(
        &self,
        registry: &Registry,
        peer: NodeId,
        actor: &AdminActor,
        target: &Target,
        caps: MeshCap,
        now_ms: u64,
    ) -> Result<Author, MeshError> {
        let trust_root = self.identity.public_key();
        let token = match &actor.credential {
            Some(credential) => credential.verify(&trust_root)?,
            None => self
                .credential(registry, peer, now_ms)?
                .verify(&trust_root)?,
        };
        if token.holder() != peer {
            return Err(MeshError::WrongPeer {
                expected: token.holder(),
                actual: peer,
            });
        }
        if let Some(member) = &actor.member {
            if !token.speaks_for(member) {
                return Err(MeshError::invalid(
                    "credential",
                    format!("its holder may not speak for `{member}`"),
                ));
            }
        }
        let access = Access {
            member: actor.member.as_ref().map(|address| &address.member),
            target,
            caps,
            task: None,
        };
        PolicyView::of_control_plane(trust_root, registry.policy())
            .authorize(&token, &access, now_ms)?;
        Ok(Author {
            node: token.subject(),
            holders: token.delegates().collect(),
        })
    }

    /// Fails if the owner of the mesh could not undo a change, because the node of this process or
    /// the person at it may not change the policy any more.
    fn check_own_node(&self, registry: &Registry, now_ms: u64) -> Result<(), MeshError> {
        let Some(node) = self.own_node.get() else {
            return Ok(());
        };
        let operator = MemberAddress::new(*node, MemberId::operator());
        for member in [None, Some(operator)] {
            let actor = AdminActor {
                member,
                credential: None,
            };
            self.authorize(
                registry,
                *node,
                &actor,
                &Target::Policy,
                MeshCap::ADMIN_POLICY,
                now_ms,
            )
            .map_err(|error| {
                MeshError::invalid(
                    "change",
                    format!("the node of the control plane could not undo it: {error}"),
                )
            })?;
        }
        Ok(())
    }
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
            own_node: OnceLock::new(),
            storage: Mutex::default(),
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

    /// Keeps the data directory locked until the control plane is closed.
    pub(crate) fn hold_data_dir(&self, dir: DataDir) {
        lock(&self.0.storage).dir = Some(dir);
    }

    /// Refuses all later changes and gives the data directory back. A change that is being written
    /// keeps it until it is done.
    pub(crate) fn close(&self) {
        *lock(&self.0.storage) = Storage {
            dir: None,
            is_closed: true,
        };
    }

    /// Lets the node of this very process join and do everything, if it has not joined before. No
    /// change can take away its right to change the policy from then on.
    pub(crate) async fn admit_own_node(
        &self,
        node: NodeId,
        name: NodeName,
    ) -> Result<(), MeshError> {
        self.0.own_node.get_or_init(|| node);
        if lock(&self.0.registry).node(&node).is_some() {
            return Ok(());
        }
        let control_plane = self.node();
        self.change(move |registry, now_ms| {
            registry.register(node, name, control_plane, now_ms)?;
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
    ///
    /// `change` runs after all changes before it are done. Whether a request is allowed has to be
    /// decided there, or a revocation that came first would not count.
    async fn change<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut Registry, u64) -> Result<T, MeshError> + Send + 'static,
    ) -> Result<T, MeshError> {
        let changing = Arc::clone(&self.0.changing).lock_owned().await;
        let inner = Arc::clone(&self.0);
        blocking(move || {
            let _changing = changing;
            let _dir = {
                let storage = lock(&inner.storage);
                if storage.is_closed {
                    return Err(MeshError::Closed);
                }
                storage.dir.clone()
            };
            let now_ms = inner.clock.now_unix_ms();
            let mut next = lock(&inner.registry).clone();
            let result = change(&mut next, now_ms)?;
            inner.check_own_node(&next, now_ms)?;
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
        let control_plane = self.node();
        let author = Author {
            node: issuer,
            holders: Vec::new(),
        };
        self.change(move |registry, now_ms| registry.invite(control_plane, author, options, now_ms))
            .await
    }

    /// Lets a node join without an invitation. Its ID follows from its public key, so nobody else
    /// can use this.
    pub async fn register_node(&self, node: NodeId, name: NodeName) -> Result<(), MeshError> {
        let control_plane = self.node();
        self.change(move |registry, now_ms| registry.register(node, name, control_plane, now_ms))
            .await
    }

    /// Carries out a command if the policy allows it to `actor`. `peer` has proved that it holds the
    /// key of its identity.
    pub(crate) async fn administer(
        &self,
        peer: NodeId,
        actor: AdminActor,
        command: AdminCommand,
    ) -> Result<AdminReply, MeshError> {
        let allowed = move |inner: &Inner, registry: &Registry, now_ms| {
            inner.authorize(
                registry,
                peer,
                &actor,
                &Target::Policy,
                MeshCap::ADMIN_POLICY,
                now_ms,
            )
        };
        if matches!(command, AdminCommand::Status) {
            let now_ms = self.0.clock.now_unix_ms();
            let registry = lock(&self.0.registry);
            allowed(&self.0, &registry, now_ms)?;
            return Ok(AdminReply::Status(registry.status(now_ms)));
        }
        let inner = Arc::clone(&self.0);
        self.change(move |registry, now_ms| {
            let author = allowed(&inner, registry, now_ms)?;
            registry.execute(inner.identity.node_id(), author, command, now_ms)
        })
        .await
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
        let token = {
            let registry = lock(&inner.registry);
            inner.credential(&registry, peer, inner.clock.now_unix_ms())?
        };
        let name = token.grant().name.clone();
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
        let now_ms = self.0.clock.now_unix_ms();
        let registry = lock(&self.0.registry);
        self.0
            .authorize(
                &registry,
                peer,
                &AdminActor::default(),
                target,
                caps,
                now_ms,
            )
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
            Frame::Admin {
                request,
                actor,
                command,
            } => {
                let reply = self.administer(peer, *actor, command).await;
                (
                    request,
                    reply.map(|reply| Frame::AdminReply {
                        request,
                        reply: Box::new(reply),
                    }),
                )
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

    async fn allow_admin(mesh: &ControlPlane, node: NodeId) {
        mesh.add_rule(PolicyRule::allow(
            SubjectPattern::Node(node),
            TargetPattern::Exact(Target::Policy),
            MeshCap::ADMIN_POLICY,
        ))
        .await
        .unwrap();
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
        allow_admin(&mesh, issuer).await;
        let withdraw = AdminCommand::WithdrawInvite(first.id);
        mesh.administer(issuer, AdminActor::default(), withdraw)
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
            actor: Box::default(),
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

        allow_admin(&mesh, alice).await;
        assert!(matches!(
            mesh.answer(alice, bump()).await,
            Some(Frame::AdminReply { request: 1, .. })
        ));
        assert_eq!(mesh.status().policy.policy_epoch, before + 1);
    }

    /// Whoever takes over a node can have many requests on the way when its revocation arrives.
    #[tokio::test]
    async fn a_request_that_waits_behind_the_revocation_of_its_node_is_refused() {
        let mesh = control_plane(&Arc::new(FixedClock::new(NOW))).await;
        let laptop = identity(2);
        let (node, accomplice) = (laptop.node_id(), identity(3).node_id());
        mesh.register_node(node, "laptop".parse().unwrap())
            .await
            .unwrap();
        allow_admin(&mesh, node).await;

        let invite = AdminCommand::Invite(InviteOptions::default());
        let register = AdminCommand::RegisterNode {
            node: accomplice,
            name: "accomplice".parse().unwrap(),
        };
        let link = ControlPlaneLink::Local(mesh.clone());
        let busy = Arc::clone(&mesh.0.changing).lock_owned().await;
        let (revoked, remote, local, ()) = tokio::join!(
            biased;
            mesh.revoke_node(NodeRef::Id(node)),
            mesh.answer(
                node,
                Frame::Admin {
                    request: 1,
                    actor: Box::default(),
                    command: invite,
                },
            ),
            link.admin(&laptop, AdminActor::default(), register),
            async { drop(busy) },
        );
        assert!(revoked.unwrap().is_revoked);
        assert!(matches!(remote, Some(Frame::Error { .. })), "{remote:?}");
        assert!(
            matches!(local, Err(MeshError::EnrollmentRefused(_))),
            "{local:?}"
        );
        let status = mesh.status();
        assert_eq!(status.invitations, Vec::new());
        assert!(status.nodes.iter().all(|entry| entry.node != accomplice));
    }

    #[tokio::test]
    async fn a_closed_control_plane_changes_nothing_and_gives_its_directory_back() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("mesh");
        let dir = DataDir::open(&path).unwrap();
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(NOW));
        let (identity, state) = dir.control_plane().unwrap();
        let mesh = ControlPlane::open(ControlPlaneConfig {
            state_file: Some(state),
            ..ControlPlaneConfig::in_memory(identity, clock)
        })
        .await
        .unwrap();
        mesh.hold_data_dir(dir);
        mesh.bump_policy_epoch().await.unwrap();
        assert!(matches!(DataDir::open(&path), Err(MeshError::Busy(_))));
        let before = mesh.status();

        mesh.close();
        let _next = DataDir::open(&path).unwrap();
        assert!(matches!(
            mesh.bump_policy_epoch().await,
            Err(MeshError::Closed)
        ));
        assert_eq!(mesh.status(), before);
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
