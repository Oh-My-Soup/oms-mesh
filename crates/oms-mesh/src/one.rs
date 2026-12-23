//! A whole mesh in one process: control plane, router, node and channels.
//!
//! This is how a swarm runs on one machine. It needs no other program, and without a data directory
//! and an address it opens no file and no socket. With an address, nodes on other machines can join
//! the same swarm.

use std::{
    fmt,
    future::{Future, poll_fn},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};

use oms_sdk::{Clock, SystemClock};

use crate::{
    address::NodeName,
    channels::{ChannelBus, WorkerHost},
    control_plane::{ControlPlane, ControlPlaneConfig, ControlPlaneLink},
    data_dir::{DataDir, Membership},
    error::MeshError,
    identity::MeshIdentity,
    node::{MeshNode, NodeConfig, RouterChoice},
    report::Report,
    running::{RunningConfig, RunningNode},
    runtime::{Background, blocking, lock},
    server::MeshServer,
    transport::{Endpoint, MeshListener},
};

/// How long the node may need to connect to the router in the same process.
const START_DEADLINE: Duration = Duration::from_secs(10);
const DEFAULT_NAME: &str = "home";

/// Settings of a [`MeshOne`].
#[derive(Clone)]
pub struct MeshOneConfig {
    /// Where keys, policy and transcript are kept. Without it, nothing survives the process.
    pub data_dir: Option<PathBuf>,
    /// Where other nodes can connect.
    pub listen: Vec<Endpoint>,
    /// The name of the local node when it is created.
    pub name: Option<NodeName>,
    /// Whether this process relays between the nodes. Otherwise the mesh needs a separate router.
    pub is_router: bool,
    /// Runs the workers that `add` starts.
    pub host: Option<Arc<dyn WorkerHost>>,
    /// How long the credentials of nodes are valid. They are renewed in time.
    pub credential_lifetime: Duration,
    pub clock: Arc<dyn Clock>,
    pub report: Report,
}

impl MeshOneConfig {
    /// A swarm within the process that leaves no trace.
    pub fn in_memory() -> Self {
        Self {
            data_dir: None,
            listen: Vec::new(),
            name: None,
            is_router: true,
            host: None,
            credential_lifetime: ControlPlaneConfig::DEFAULT_LIFETIME,
            clock: Arc::new(SystemClock),
            report: Report::silent(),
        }
    }
}

impl fmt::Debug for MeshOneConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshOneConfig")
            .field("data_dir", &self.data_dir)
            .field("listen", &self.listen)
            .field("name", &self.name)
            .field("is_router", &self.is_router)
            .field("has_host", &self.host.is_some())
            .finish_non_exhaustive()
    }
}

/// A mesh in one process. It ends when this value is dropped.
#[derive(Debug)]
pub struct MeshOne {
    // The node leaves before its server closes, or it would report an interruption.
    node: RunningNode,
    server: OwnServer,
    endpoints: Vec<Endpoint>,
    _listeners: Vec<Listening>,
}

/// Ends the connections and the control plane of a server when it is dropped.
#[derive(Debug)]
struct OwnServer(MeshServer);

impl Drop for OwnServer {
    fn drop(&mut self) {
        self.0.close();
        if let Some(control_plane) = self.0.control_plane() {
            control_plane.close();
        }
    }
}

type Work = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A listener in the background. When this value is dropped, the listener is gone at once, with its
/// socket file. [`Background`] alone only asks the runtime to end the task some time later, and a
/// new mesh could then lose its own socket file to the old listener.
struct Listening {
    work: Arc<Mutex<Option<Work>>>,
    _task: Background,
}

impl Listening {
    fn spawn(work: impl Future<Output = ()> + Send + 'static) -> Self {
        let work: Work = Box::pin(work);
        let work = Arc::new(Mutex::new(Some(work)));
        let shared = Arc::clone(&work);
        let task = Background::spawn(poll_fn(move |context| match lock(&shared).as_mut() {
            Some(work) => work.as_mut().poll(context),
            None => Poll::Ready(()),
        }));
        Self { work, _task: task }
    }
}

impl fmt::Debug for Listening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Listening")
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        *lock(&self.work) = None;
    }
}

/// What a mesh keeps in its data directory, or makes up for one run.
struct Parts {
    dir: Option<DataDir>,
    control_plane: (MeshIdentity, Option<PathBuf>),
    node: MeshIdentity,
    session: u64,
}

impl Parts {
    fn load(data_dir: Option<PathBuf>, now_ms: u64) -> Result<Self, MeshError> {
        let Some(path) = data_dir else {
            return Ok(Self {
                dir: None,
                control_plane: (MeshIdentity::generate()?, None),
                node: MeshIdentity::generate()?,
                session: now_ms.max(1),
            });
        };
        let dir = DataDir::open(&path)?;
        let (identity, state) = dir.control_plane()?;
        Ok(Self {
            control_plane: (identity, Some(state)),
            node: dir.node_identity()?,
            session: dir.next_session(now_ms)?,
            dir: Some(dir),
        })
    }
}

impl MeshOne {
    pub async fn start(config: MeshOneConfig) -> Result<Self, MeshError> {
        let now_ms = config.clock.now_unix_ms();
        let data_dir = config.data_dir.clone();
        let parts = blocking(move || Parts::load(data_dir, now_ms)).await?;
        let (identity, state_file) = parts.control_plane;
        let control_plane = ControlPlane::open(ControlPlaneConfig {
            state_file,
            is_router: config.is_router,
            credential_lifetime: config.credential_lifetime,
            ..ControlPlaneConfig::in_memory(identity, Arc::clone(&config.clock))
        })
        .await?;
        if let Some(dir) = &parts.dir {
            control_plane.hold_data_dir(dir.clone());
        }
        let name = match config.name {
            Some(name) => name,
            None => DEFAULT_NAME.parse()?,
        };
        control_plane
            .admit_own_node(parts.node.node_id(), name)
            .await?;
        let server = OwnServer(MeshServer::for_control_plane(
            control_plane.clone(),
            config.report.clone(),
        )?);

        let node_config = NodeConfig {
            identity: parts.node,
            control_plane: ControlPlaneLink::Local(control_plane.clone()),
            router: if config.is_router {
                RouterChoice::Local(server.0.clone())
            } else {
                RouterChoice::Assigned
            },
            name: None,
            invite: None,
        };
        let node = RunningNode::start(RunningConfig {
            node: node_config,
            session: parts.session,
            clock: config.clock,
            host: config.host,
            dir: parts.dir.clone(),
            report: config.report,
        })
        .await?;
        if config.is_router {
            node.node().connected(START_DEADLINE).await?;
        }

        let mut listen = config.listen;
        if let Some(dir) = &parts.dir {
            let endpoint = dir.socket();
            dir.save_membership(&Membership {
                control_plane: control_plane.node(),
                endpoint: endpoint.clone(),
                router: None,
            })?;
            listen.push(endpoint);
        }
        let mut endpoints = Vec::new();
        let mut listeners = Vec::new();
        for endpoint in &listen {
            let listener = MeshListener::bind(endpoint).await?;
            endpoints.push(listener.endpoint()?);
            let server = server.0.clone();
            // The socket file is in the directory.
            let dir = parts.dir.clone();
            listeners.push(Listening::spawn(async move {
                server.listen(listener).await;
                drop(dir);
            }));
        }
        Ok(Self {
            node,
            server,
            endpoints,
            _listeners: listeners,
        })
    }

    /// The local node. Its [`execute`](MeshNode::execute) carries out `/swarm` and `/mesh`.
    pub fn node(&self) -> &MeshNode {
        self.node.node()
    }

    /// The members, channels and mailboxes of this process.
    pub fn bus(&self) -> &ChannelBus {
        self.node().bus()
    }

    pub fn server(&self) -> &MeshServer {
        &self.server.0
    }

    /// The addresses at which this process listens, with the ports that the system chose.
    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::channels::{MemberSpec, OutgoingMessage};

    #[tokio::test]
    async fn dropping_the_mesh_closes_old_handles_and_keeps_the_directory_locked() {
        let root = TempDir::new().unwrap();
        let mut config = MeshOneConfig::in_memory();
        config.data_dir = Some(root.path().join("mesh"));
        let mesh = MeshOne::start(config.clone()).await.unwrap();
        let member = mesh.bus().register(MemberSpec::main()).unwrap();

        drop(mesh);
        assert!(member.next_event().await.is_none());
        let message =
            |text: &str| OutgoingMessage::new("all".parse().unwrap(), text.parse().unwrap());
        assert!(member.send(message("late")).await.is_err());

        let next = MeshOne::start(config.clone()).await.unwrap();
        assert!(member.send(message("still late")).await.is_err());
        let main = next.bus().register(MemberSpec::main()).unwrap();
        main.send(message("in the new run")).await.unwrap();

        drop((member, main, next));
        drop(MeshOne::start(config).await.unwrap());
    }

    /// The runtime has one thread here, so nothing can run between the end of the mesh and the
    /// checks.
    #[tokio::test]
    async fn nothing_touches_the_directory_once_it_is_free() {
        let root = TempDir::new().unwrap();
        let mut config = MeshOneConfig::in_memory();
        config.data_dir = Some(root.path().join("mesh"));
        let mesh = MeshOne::start(config.clone()).await.unwrap();
        let control_plane = mesh.server().control_plane().unwrap().clone();
        let socket = root.path().join("mesh").join("mesh.sock");
        #[cfg(unix)]
        assert!(socket.exists());

        drop(mesh);
        assert!(!socket.exists(), "the old listener would delete it later");
        let late = control_plane.bump_policy_epoch().await;
        assert!(matches!(late, Err(MeshError::Closed)), "{late:?}");
        drop(MeshOne::start(config).await.unwrap());
    }
}
