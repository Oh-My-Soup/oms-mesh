//! Accepts connections for a control plane, a router, or both at the same address.

use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use oms_sdk::Clock;
use tokio::{
    sync::{Semaphore, watch},
    time::sleep,
};

use crate::{
    control_plane::ControlPlane,
    error::MeshError,
    identity::{MeshIdentity, NodeId},
    policy::MAX_NODES,
    protocol::{Connection, Frame, HANDSHAKE_DEADLINE, accept},
    report::Report,
    router::{Router, RouterConfig, RouterLink},
    runtime::{Background, lock},
    transport::{MeshListener, RawStream},
};

/// Most clients that have not proved their identity yet.
const MAX_HANDSHAKES: usize = 256;
/// Most connections at the same time. A node needs a second one for a moment to renew its
/// credential.
const MAX_CONNECTIONS: usize = MAX_NODES * 2;
/// Most of them that one identity can have, so it cannot keep the others out. A node that has lost
/// its network leaves some behind until they count as dead.
const MAX_CONNECTIONS_OF_ONE: usize = 16;
/// How long to wait when the system cannot accept a connection, for example without free files.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

struct Inner {
    identity: MeshIdentity,
    control_plane: Option<ControlPlane>,
    router: Option<Router>,
    handshakes: Semaphore,
    connections: Arc<Semaphore>,
    /// How many connections each identity has.
    peers: Mutex<BTreeMap<NodeId, usize>>,
    closed: watch::Sender<bool>,
    report: Report,
    /// Keeps the router up to date, and connected to its control plane.
    tasks: Mutex<Vec<Background>>,
}

/// The side of a control plane or a router that others connect to. Copies refer to the same server.
#[derive(Clone)]
pub struct MeshServer(Arc<Inner>);

impl fmt::Debug for MeshServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshServer")
            .field("node", &self.node())
            .field("control_plane", &self.0.control_plane)
            .field("router", &self.0.router)
            .finish_non_exhaustive()
    }
}

impl MeshServer {
    fn new(
        identity: MeshIdentity,
        control_plane: Option<ControlPlane>,
        router: Option<Router>,
        report: Report,
        mut tasks: Vec<Background>,
    ) -> Self {
        if let Some(router) = &router {
            tasks.push(router.watch_over());
        }
        Self(Arc::new(Inner {
            identity,
            control_plane,
            router,
            handshakes: Semaphore::new(MAX_HANDSHAKES),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            peers: Mutex::new(BTreeMap::new()),
            closed: watch::Sender::new(false),
            report,
            tasks: Mutex::new(tasks),
        }))
    }

    /// A server for a control plane, and for a router with the same identity if the control plane
    /// is meant to be one. Has to be called inside a Tokio runtime.
    pub fn for_control_plane(
        control_plane: ControlPlane,
        report: Report,
    ) -> Result<Self, MeshError> {
        let identity = control_plane.identity().clone();
        if !control_plane.is_router() {
            return Ok(Self::new(
                identity,
                Some(control_plane),
                None,
                report,
                Vec::new(),
            ));
        }
        let router = Router::new(
            identity.clone(),
            control_plane.trust_root(),
            control_plane.clock(),
        );
        let mut policy = control_plane.watch_policy();
        router.adopt_policy(&Arc::clone(&policy.borrow_and_update()))?;
        router.open();
        let feeding = {
            let (router, report) = (router.clone(), report.clone());
            async move {
                while policy.changed().await.is_ok() {
                    let signed = Arc::clone(&policy.borrow_and_update());
                    if let Err(error) = router.adopt_policy(&signed) {
                        report.problem("the router refuses the new policy", &error);
                    }
                }
            }
        };
        let tasks = vec![Background::spawn(feeding)];
        Ok(Self::new(
            identity,
            Some(control_plane),
            Some(router),
            report,
            tasks,
        ))
    }

    /// Joins a mesh as a router, and keeps connected to its control plane.
    pub async fn for_router(
        config: RouterConfig,
        clock: Arc<dyn Clock>,
        report: Report,
    ) -> Result<Self, MeshError> {
        let link = RouterLink::join(config, clock).await?;
        let router = link.router().clone();
        let identity = router.identity().clone();
        let tasks = vec![Background::spawn(link.run(report.clone()))];
        Ok(Self::new(identity, None, Some(router), report, tasks))
    }

    /// The identity that whoever connects has to expect.
    pub fn node(&self) -> NodeId {
        self.0.identity.node_id()
    }

    pub fn control_plane(&self) -> Option<&ControlPlane> {
        self.0.control_plane.as_ref()
    }

    pub fn router(&self) -> Option<&Router> {
        self.0.router.as_ref()
    }

    /// Accepts connections until the future is dropped. Connections that are open by then go on.
    pub async fn listen(&self, mut listener: MeshListener) {
        loop {
            match listener.accept().await {
                Ok(stream) => self.spawn(stream),
                Err(error) => {
                    self.0
                        .report
                        .problem("a connection was not accepted", &error);
                    sleep(ACCEPT_PAUSE).await;
                }
            }
        }
    }

    /// Ends all connections, also the one to a control plane, and accepts no new ones.
    pub fn close(&self) {
        self.0.closed.send_replace(true);
        lock(&self.0.tasks).clear();
    }

    /// Opens a connection to this server within the process.
    pub(crate) fn connect(&self) -> RawStream {
        let (near, far) = RawStream::pair();
        self.spawn(far);
        near
    }

    fn spawn(&self, stream: RawStream) {
        // Without a free slot the connection is closed at once, so a flood uses no memory.
        let Ok(slot) = Arc::clone(&self.0.connections).try_acquire_owned() else {
            return;
        };
        let server = self.clone();
        let mut closed = self.0.closed.subscribe();
        tokio::spawn(async move {
            let _slot = slot;
            tokio::select! {
                _ = closed.wait_for(|closed| *closed) => {}
                ended = server.serve(stream) => {
                    // The other side has been told the reason, or has not even proved who it is.
                    if let Err(error) = ended {
                        server.0.report.detail("a connection has ended", &error);
                    }
                }
            }
        });
    }

    /// Counts a connection until the result is dropped. Fails if the identity has too many.
    fn count(&self, peer: NodeId) -> Result<Counted<'_>, MeshError> {
        let peers = &self.0.peers;
        let mut counts = lock(peers);
        let count = counts.entry(peer).or_default();
        if *count >= MAX_CONNECTIONS_OF_ONE {
            return Err(MeshError::LimitReached {
                what: "connections of one node",
                limit: MAX_CONNECTIONS_OF_ONE,
            });
        }
        *count = count.saturating_add(1);
        Ok(Counted { peers, peer })
    }

    async fn serve(&self, stream: RawStream) -> Result<(), MeshError> {
        let handshake = self
            .0
            .handshakes
            .try_acquire()
            .map_err(|_| MeshError::Busy("the server".into()))?;
        let mut connection = accept(stream, &self.0.identity).await?;
        let first = connection.reader.receive(HANDSHAKE_DEADLINE).await?;
        drop(handshake);
        let _counted = match self.count(connection.peer()) {
            Ok(counted) => counted,
            Err(error) => {
                connection.writer.send(&Frame::error(None, &error)).await?;
                return Err(error);
            }
        };
        match first {
            None => Ok(()),
            Some(Frame::Attach { request, attach }) => match &self.0.router {
                Some(router) => router.serve(connection, request, *attach).await,
                None => refuse(connection, "this server is no router").await,
            },
            Some(Frame::WatchPolicy { request, endpoint }) => match &self.0.control_plane {
                Some(control_plane) => {
                    control_plane
                        .serve_router(connection, request, endpoint)
                        .await
                }
                None => refuse(connection, "this server is no control plane").await,
            },
            Some(frame) => match &self.0.control_plane {
                Some(control_plane) => control_plane.serve(connection, frame).await,
                None => refuse(connection, "this server is no control plane").await,
            },
        }
    }
}

/// A connection of an identity.
struct Counted<'a> {
    peers: &'a Mutex<BTreeMap<NodeId, usize>>,
    peer: NodeId,
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        let mut counts = lock(self.peers);
        if let Some(count) = counts.get_mut(&self.peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.peer);
            }
        }
    }
}

async fn refuse(mut connection: Connection, reason: &str) -> Result<(), MeshError> {
    let error = MeshError::malformed("frame", reason);
    connection.writer.send(&Frame::error(None, &error)).await?;
    Err(error)
}

#[cfg(test)]
mod tests {
    use oms_sdk::SystemClock;

    use super::*;
    use crate::{
        address::NodeRef,
        caps::MeshCap,
        channels::{BusConfig, ChannelBus},
        control_plane::{ControlPlaneConfig, ControlPlaneLink},
        error::ErrorCode,
        node::{MeshNode, NodeConfig, RouterChoice},
        policy::{PolicyRule, SubjectPattern, Target, TargetPattern},
        protocol::connect,
    };

    /// Nodes get a new policy from their router. This one says nothing when it is revoked itself.
    #[tokio::test(start_paused = true)]
    async fn a_router_cannot_hide_its_own_revocation_for_long() {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let identity = MeshIdentity::generate().unwrap();
        let control_plane = ControlPlane::open(ControlPlaneConfig {
            is_router: false,
            ..ControlPlaneConfig::in_memory(identity, Arc::clone(&clock))
        })
        .await
        .unwrap();
        let (relay, laptop) = (
            MeshIdentity::generate().unwrap(),
            MeshIdentity::generate().unwrap(),
        );
        for (identity, name) in [(&relay, "relay"), (&laptop, "laptop")] {
            control_plane
                .register_node(identity.node_id(), name.parse().unwrap())
                .await
                .unwrap();
        }
        let relay_id = relay.node_id();
        control_plane
            .add_rule(PolicyRule::allow(
                SubjectPattern::Node(relay_id),
                TargetPattern::Exact(Target::Relay),
                MeshCap::ROUTE_RELAY,
            ))
            .await
            .unwrap();
        let enrollment = control_plane.issue(relay_id).unwrap();
        let router = Router::new(relay.clone(), enrollment.trust_root, Arc::clone(&clock));
        router.adopt_policy(&Arc::new(enrollment.policy)).unwrap();
        router.set_credential(enrollment.token);
        router.open();
        let silent_router =
            MeshServer::new(relay, None, Some(router), Report::silent(), Vec::new());

        let bus = ChannelBus::open(BusConfig {
            node: laptop.node_id(),
            session: 1,
            clock,
            transcript: None,
            host: None,
        })
        .await
        .unwrap();
        let config = NodeConfig {
            identity: laptop,
            control_plane: ControlPlaneLink::Local(control_plane.clone()),
            router: RouterChoice::Local(silent_router),
            name: None,
            invite: None,
        };
        let node = MeshNode::start(config, bus, Report::silent())
            .await
            .unwrap();
        node.connected(HANDSHAKE_DEADLINE).await.unwrap();

        control_plane
            .revoke_node(NodeRef::Id(relay_id))
            .await
            .unwrap();
        sleep(Duration::from_secs(60)).await;
        assert_eq!(
            node.status().router,
            Some(relay_id),
            "nobody has told the node"
        );
        sleep(Duration::from_mins(5)).await;
        assert_eq!(node.status().router, None);
    }

    #[tokio::test(start_paused = true)]
    async fn one_identity_cannot_take_all_connections() {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let identity = MeshIdentity::generate().unwrap();
        let control_plane = ControlPlane::open(ControlPlaneConfig::in_memory(identity, clock))
            .await
            .unwrap();
        let (greedy, other) = (
            MeshIdentity::generate().unwrap(),
            MeshIdentity::generate().unwrap(),
        );
        for (identity, name) in [(&greedy, "greedy"), (&other, "other")] {
            control_plane
                .register_node(identity.node_id(), name.parse().unwrap())
                .await
                .unwrap();
        }
        let server = MeshServer::for_control_plane(control_plane, Report::silent()).unwrap();
        let ask = async |identity: &MeshIdentity| {
            let stream = server.connect();
            let mut connection = connect(stream, identity, server.node()).await.unwrap();
            let question = Frame::Refresh { request: 1 };
            connection.writer.send(&question).await.unwrap();
            let answer = connection.reader.receive(HANDSHAKE_DEADLINE).await.unwrap();
            (connection, answer)
        };

        let mut open = Vec::new();
        for _ in 0..MAX_CONNECTIONS_OF_ONE {
            let (connection, answer) = ask(&greedy).await;
            assert!(matches!(answer, Some(Frame::Enrolled { .. })), "{answer:?}");
            open.push(connection);
        }
        let (_, answer) = ask(&greedy).await;
        assert!(
            matches!(
                answer,
                Some(Frame::Error {
                    code: ErrorCode::Busy,
                    ..
                })
            ),
            "{answer:?}"
        );
        let (_, answer) = ask(&other).await;
        assert!(matches!(answer, Some(Frame::Enrolled { .. })), "{answer:?}");

        drop(open);
        // The server notices that at once, and the time passes only when it has nothing to do.
        sleep(Duration::from_secs(1)).await;
        let (_, answer) = ask(&greedy).await;
        assert!(matches!(answer, Some(Frame::Enrolled { .. })), "{answer:?}");
    }
}
