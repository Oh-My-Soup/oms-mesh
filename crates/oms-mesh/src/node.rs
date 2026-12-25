//! A node: it connects the members of this process to those of other nodes.
//!
//! The node gets a credential from the control plane and keeps one connection to a router open. It
//! signs what its members send, and it checks what arrives on its own, because the router is not
//! trusted to do so: who sent it, whether the policy allows it, and whether it is new.

mod connection;
mod incoming;
mod outgoing;
mod services;
#[cfg(test)]
mod test_mesh;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use oms_mesh_kernel::next_sequence;
use tokio::{
    sync::{Notify, Semaphore, watch},
    time::timeout,
};

pub use self::services::{ServiceCall, ServiceHandler};
use self::{
    incoming::SubjectGates,
    outgoing::{Letter, Pending, TrackedWorker},
    services::Offer,
};
use crate::{
    address::{MemberAddress, MemberId, NodeName, ServiceName},
    caps::MeshCap,
    channels::ChannelBus,
    control_plane::{AdminActor, AdminCommand, AdminReply, ControlPlaneLink},
    error::{ErrorCode, MeshError},
    identity::{MeshIdentity, NodeId, PublicKey},
    invite::Invite,
    policy::{MAX_NODES, PolicyView, SharedPolicy, Target, TargetPattern},
    protocol::{Enrollment, Outbox, RouterAddress},
    report::Report,
    runtime::{Background, lock},
    server::MeshServer,
    token::{Attenuation, MeshToken, NodeCertificate, VerifiedToken},
    transport::Endpoint,
};

/// Most services and workers for other nodes that run at the same time.
const MAX_JOBS: usize = 64;

/// Which router a node uses.
#[derive(Debug, Clone)]
pub enum RouterChoice {
    /// One in this process.
    Local(MeshServer),
    /// This one.
    Fixed(RouterAddress),
    /// The one that the control plane names, which can be the control plane itself.
    Assigned,
}

/// Settings of a [`MeshNode`].
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub identity: MeshIdentity,
    pub control_plane: ControlPlaneLink,
    pub router: RouterChoice,
    /// The name that the node would like to have.
    pub name: Option<NodeName>,
    /// Needed the first time, unless the control plane knows the identity of the node.
    pub invite: Option<Invite>,
}

/// What a node knows about its place in the mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    pub node: NodeId,
    pub name: NodeName,
    /// The router that the node is connected to at the moment.
    pub router: Option<NodeId>,
    pub policy_revision: u64,
    pub policy_epoch: u64,
    /// The node gets a new credential before this time.
    pub credential_expires_at_ms: u64,
}

/// The connection to a router.
struct Link {
    router: NodeId,
    /// The credential of the router, unless it is the control plane.
    credential: Option<VerifiedToken>,
    /// Since when that credential has been out of date.
    stale_since_ms: Option<u64>,
    outbox: Outbox,
}

struct State {
    token: MeshToken,
    certificate: NodeCertificate,
    /// The router that the control plane names.
    router: Option<RouterAddress>,
    link: Option<Link>,
    /// The last number of an envelope or another request.
    last_seq: u64,
    /// The last ID assigned to a confirmed remote worker in `workers`.
    last_worker_id: u64,
    pending: BTreeMap<u64, Pending>,
    /// Envelopes that were refused because their credential is out of date.
    stalled: Vec<Letter>,
    /// The present runs of other nodes, as far as they have told this one.
    sessions: BTreeMap<NodeId, u64>,
    /// Enrolled nodes verified via control-plane-signed certificates or root grants.
    enrolled_nodes: BTreeSet<NodeId>,
    /// The last envelopes of each enrolled root subject and its delegated signers, so that none is
    /// accepted twice and unenrolled delegate keys cannot grow this map without bound.
    gates: BTreeMap<NodeId, SubjectGates>,
    offers: BTreeMap<ServiceName, Offer>,
    /// Workers on other nodes that act with a part of the rights of this one.
    workers: BTreeMap<MemberAddress, TrackedWorker>,
    /// Sequence numbers of confirmed spawns whose workers are no longer tracked in `workers`
    /// (for example because a guest giver ended before confirmation), kept only while an older
    /// spawn for the same remote worker is still in flight.
    ended_confirmed_spawns: BTreeMap<MemberAddress, u64>,
}

struct Inner {
    identity: MeshIdentity,
    trust_root: PublicKey,
    control_plane: ControlPlaneLink,
    router: RouterChoice,
    bus: ChannelBus,
    report: Report,
    started_at_ms: u64,
    /// Never held while another lock is taken.
    policy: SharedPolicy,
    state: Mutex<State>,
    refresh_wanted: Notify,
    /// Tells whoever waits for it that the credential was renewed.
    renewed: Notify,
    connected: watch::Sender<Option<NodeId>>,
    jobs: Arc<Semaphore>,
    /// Set when the node leaves on purpose, so nobody reports that as an interruption.
    has_left: AtomicBool,
}

/// The connection of a [`ChannelBus`] to the mesh. It ends when this value is dropped.
pub struct MeshNode {
    inner: Arc<Inner>,
    _tasks: [Background; 2],
}

impl fmt::Debug for MeshNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshNode")
            .field("node", &self.inner.node())
            .field("router", &*self.inner.connected.borrow())
            .finish_non_exhaustive()
    }
}

impl MeshNode {
    /// Joins the mesh and connects to a router in the background.
    ///
    /// Fails if the control plane cannot be reached or refuses the node. Later interruptions are
    /// reported, and the node connects again on its own.
    pub async fn start(
        config: NodeConfig,
        bus: ChannelBus,
        report: Report,
    ) -> Result<Self, MeshError> {
        if bus.node() != config.identity.node_id() {
            return Err(MeshError::WrongPeer {
                expected: bus.node(),
                actual: config.identity.node_id(),
            });
        }
        let enrollment = config
            .control_plane
            .enroll(&config.identity, config.name, config.invite.as_ref())
            .await?;
        let mut policy = PolicyView::new(enrollment.trust_root);
        policy.adopt(&enrollment.policy)?;
        let policy = Arc::new(Mutex::new(policy));
        bus.set_policy(Arc::clone(&policy));
        bus.set_node_name(enrollment.certificate.name.clone());
        let router = assigned_router(&config.control_plane, &enrollment);
        let inner = Arc::new(Inner {
            identity: config.identity,
            trust_root: enrollment.trust_root,
            control_plane: config.control_plane,
            router: config.router,
            started_at_ms: bus.now_ms(),
            bus,
            report,
            policy,
            state: Mutex::new(State {
                token: enrollment.token,
                enrolled_nodes: BTreeSet::from([enrollment.certificate.node]),
                certificate: enrollment.certificate,
                router,
                link: None,
                last_seq: 0,
                last_worker_id: 0,
                pending: BTreeMap::new(),
                stalled: Vec::new(),
                sessions: BTreeMap::new(),
                gates: BTreeMap::new(),
                offers: BTreeMap::new(),
                workers: BTreeMap::new(),
                ended_confirmed_spawns: BTreeMap::new(),
            }),
            refresh_wanted: Notify::new(),
            renewed: Notify::new(),
            connected: watch::Sender::new(None),
            jobs: Arc::new(Semaphore::new(MAX_JOBS)),
            has_left: AtomicBool::new(false),
        });
        let tasks = [
            Background::spawn(Arc::clone(&inner).keep_connected()),
            Background::spawn(Arc::clone(&inner).keep_credential()),
        ];
        Ok(Self {
            inner,
            _tasks: tasks,
        })
    }

    pub fn node(&self) -> NodeId {
        self.inner.node()
    }

    pub fn bus(&self) -> &ChannelBus {
        &self.inner.bus
    }

    pub fn status(&self) -> NodeStatus {
        let (policy_revision, policy_epoch) = {
            let policy = lock(&self.inner.policy);
            (policy.revision(), policy.policy_epoch())
        };
        let state = lock(&self.inner.state);
        NodeStatus {
            node: self.inner.node(),
            name: state.certificate.name.clone(),
            router: state.link.as_ref().map(|link| link.router),
            policy_revision,
            policy_epoch,
            credential_expires_at_ms: state.token.not_after_ms(),
        }
    }

    /// Waits until the node is connected to a router.
    pub async fn connected(&self, within: Duration) -> Result<NodeId, MeshError> {
        let mut connected = self.inner.connected.subscribe();
        let router = timeout(within, connected.wait_for(Option::is_some))
            .await
            .map_err(|_| MeshError::Timeout("the connection to a router"))?
            .map_err(|_| MeshError::Closed)?;
        router.ok_or(MeshError::NotConnected)
    }

    /// The credential of this node. Whoever holds it has to be this node to use it.
    pub fn credential(&self) -> MeshToken {
        lock(&self.inner.state).token.clone()
    }

    /// The credential that a member acts with, which is that of this node for most of them.
    pub(crate) fn credential_of(&self, member: &MemberId) -> MeshToken {
        match self.inner.bus.credential(member) {
            Some(own) => own.token.clone(),
            None => self.credential(),
        }
    }

    /// Passes a part of the rights of `by` on, for example to an agent with a key of its own. `by`
    /// needs all capabilities that it passes on, and any per-member deny rules for `by` or its
    /// local spawn ancestors remain enforced on the delegated chain.
    pub fn delegate(&self, by: &MemberId, rights: Attenuation) -> Result<MeshToken, MeshError> {
        let authority = self.inner.bus.require_authority(by, rights.caps)?;
        let delegators = authority.delegators(by);
        lock(&self.inner.policy).check_delegation_denied(
            self.node(),
            &delegators,
            &rights.scope,
            rights.caps,
        )?;
        match authority.credential {
            Some(own) => match &own.identity {
                Some(identity) => own.token.attenuate(identity, rights),
                None => own
                    .token
                    .attenuate_as(&self.inner.identity, delegators, rights),
            },
            None => self
                .credential()
                .attenuate_as(&self.inner.identity, delegators, rights),
        }
    }

    /// The key of the control plane, which has signed all credentials.
    pub fn trust_root(&self) -> PublicKey {
        self.inner.trust_root
    }

    /// Changes the policy or the list of nodes. `by` needs the capability `admin-policy`, and the
    /// policy has to allow it to `by`, with the credential that it acts with.
    pub async fn admin(
        &self,
        by: &MemberId,
        command: AdminCommand,
    ) -> Result<AdminReply, MeshError> {
        let (_, authority) = self
            .inner
            .bus
            .check_authority(by, &Target::Policy, MeshCap::ADMIN_POLICY)
            .await?;
        let own = authority.credential;
        let ancestors = authority.local_ancestors;
        let needs_node_attenuation = own.is_none() && !ancestors.is_empty();
        if needs_node_attenuation {
            self.inner.await_credential().await?;
        }
        let build_actor = || -> Result<AdminActor, MeshError> {
            let credential = match (&own, ancestors.is_empty()) {
                (Some(own), true) => Some(own.token.clone()),
                (Some(own), false) if own.identity.is_some() => Some(own.token.clone()),
                (Some(own), false) => Some(own.token.attenuate_as(
                    &self.inner.identity,
                    ancestors.clone(),
                    Attenuation {
                        delegate: self.node(),
                        agent: None,
                        caps: MeshCap::ADMIN_POLICY,
                        scope: vec![TargetPattern::Exact(Target::Policy)],
                        not_after_ms: own.token.not_after_ms(),
                    },
                )?),
                (None, true) => None,
                (None, false) => {
                    let token = self.credential();
                    Some(token.attenuate_as(
                        &self.inner.identity,
                        ancestors.clone(),
                        Attenuation {
                            delegate: self.node(),
                            agent: None,
                            caps: MeshCap::ADMIN_POLICY,
                            scope: vec![TargetPattern::Exact(Target::Policy)],
                            not_after_ms: token.not_after_ms(),
                        },
                    )?)
                }
            };
            Ok(AdminActor {
                member: Some(MemberAddress::new(self.node(), by.clone())),
                credential,
            })
        };
        // The connection has to prove the key that holds the credential.
        let identity = own
            .as_ref()
            .and_then(|own| own.identity.as_ref())
            .unwrap_or(&self.inner.identity);
        let actor = build_actor()?;
        let result = self
            .inner
            .control_plane
            .admin(identity, actor, command.clone())
            .await;
        match result {
            Err(error) if needs_node_attenuation && error.code() == ErrorCode::StaleCredential => {
                self.inner.refresh().await?;
                let actor = build_actor()?;
                self.inner
                    .control_plane
                    .admin(identity, actor, command)
                    .await
            }
            other => other,
        }
    }
}

impl Drop for MeshNode {
    fn drop(&mut self) {
        self.inner.has_left.store(true, Ordering::Release);
        self.inner.disconnect();
    }
}

/// The router that the control plane names, which can be the control plane itself.
fn assigned_router(
    control_plane: &ControlPlaneLink,
    enrollment: &Enrollment,
) -> Option<RouterAddress> {
    let endpoint = control_plane.endpoint();
    if enrollment.is_router {
        return endpoint.map(|endpoint| RouterAddress {
            node: control_plane.node(),
            endpoint: endpoint.clone(),
        });
    }
    // A path is only good on the machine of the router. On another one it leads to somebody else.
    let is_remote = matches!(endpoint, Some(Endpoint::Tcp(_)));
    enrollment
        .router
        .clone()
        .filter(|router| !is_remote || matches!(router.endpoint, Endpoint::Tcp(_)))
}

impl Inner {
    fn node(&self) -> NodeId {
        self.identity.node_id()
    }
}

impl State {
    fn next_seq(&mut self) -> Result<u64, MeshError> {
        self.last_seq = next_sequence(self.last_seq).map_err(MeshError::Credential)?;
        Ok(self.last_seq)
    }

    pub(super) fn note_enrolled(&mut self, node: NodeId) {
        if self.enrolled_nodes.len() < MAX_NODES {
            self.enrolled_nodes.insert(node);
        }
    }

    pub(super) fn is_enrolled(&self, node: &NodeId) -> bool {
        self.enrolled_nodes.contains(node)
    }
}

#[cfg(test)]
mod tests {
    use oms_sdk::SystemClock;

    use super::*;
    use crate::control_plane::{ControlPlane, ControlPlaneConfig};

    #[tokio::test]
    async fn a_router_elsewhere_cannot_name_a_path_on_this_machine() {
        let [root, laptop, relay] =
            [1, 2, 3].map(|byte| MeshIdentity::from_secret_bytes(&[byte; 32]));
        let control_plane = ControlPlane::open(ControlPlaneConfig {
            is_router: false,
            ..ControlPlaneConfig::in_memory(root, Arc::new(SystemClock))
        })
        .await
        .unwrap();
        control_plane
            .register_node(laptop.node_id(), "laptop".parse().unwrap())
            .await
            .unwrap();
        let mut enrollment = control_plane.issue(laptop.node_id()).unwrap();
        let at = |endpoint: &str| RouterAddress {
            node: relay.node_id(),
            endpoint: endpoint.parse().unwrap(),
        };
        let link = |endpoint: &str| ControlPlaneLink::Remote {
            node: control_plane.node(),
            endpoint: endpoint.parse().unwrap(),
        };
        let mut assigned = |control_plane: &str, router: &str| {
            enrollment.router = Some(at(router));
            assigned_router(&link(control_plane), &enrollment)
        };
        let (path, address) = ("unix:/run/mesh.sock", "127.0.0.1:7946");
        let elsewhere = "mesh.example.com:7946";
        assert_eq!(assigned(elsewhere, path), None);
        assert_eq!(assigned(elsewhere, address), Some(at(address)));
        assert_eq!(assigned("unix:/run/control.sock", path), Some(at(path)));
    }
}
