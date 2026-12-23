//! A node that takes part in a mesh whose control plane runs elsewhere.
//!
//! It is the same swarm as with [`MeshOne`](crate::one::MeshOne), with the same commands. Only the
//! control plane and the router are on another machine.

use std::{fmt, path::PathBuf, sync::Arc};

use oms_sdk::{Clock, SystemClock};

use crate::{
    access::{MeshAccess, Place},
    channels::{BusConfig, ChannelBus, WorkerHost},
    control_plane::{AdminCommand, AdminReply, ControlPlaneLink},
    data_dir::{self, DataDir},
    error::MeshError,
    node::{MeshNode, NodeConfig, RouterChoice},
    protocol::{Enrollment, RouterAddress},
    report::Report,
    runtime::blocking,
};

/// Settings of a [`JoinedMesh`].
#[derive(Clone)]
pub struct JoinConfig {
    pub mesh: MeshAccess,
    /// Where the router is for this node, for example at the end of a tunnel. Without this, the
    /// control plane says it. A node at another router than the others does not see them.
    pub router: Option<RouterAddress>,
    /// Runs the workers that `add` starts here.
    pub host: Option<Arc<dyn WorkerHost>>,
    pub clock: Arc<dyn Clock>,
    pub report: Report,
}

impl JoinConfig {
    pub fn new(mesh: MeshAccess) -> Self {
        Self {
            mesh,
            router: None,
            host: None,
            clock: Arc::new(SystemClock),
            report: Report::silent(),
        }
    }
}

impl fmt::Debug for JoinConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinConfig")
            .field("mesh", &self.mesh)
            .field("router", &self.router)
            .field("has_host", &self.host.is_some())
            .finish_non_exhaustive()
    }
}

/// A node with its channels. It leaves the mesh when this value is dropped.
#[derive(Debug)]
pub struct JoinedMesh {
    node: MeshNode,
    _dir: Option<DataDir>,
}

impl JoinedMesh {
    /// Joins the mesh, or connects to it again. Fails if the control plane cannot be reached.
    pub async fn start(config: JoinConfig) -> Result<Self, MeshError> {
        let place = Place::open(&config.mesh, config.clock.now_unix_ms()).await?;
        let router = config.router.or_else(|| place.router.clone());
        let bus = ChannelBus::open(BusConfig {
            node: place.identity.node_id(),
            session: place.session,
            clock: config.clock,
            transcript: place.dir.as_ref().map(DataDir::transcript),
            host: config.host,
        })
        .await?;
        let node_config = NodeConfig {
            identity: place.identity.clone(),
            control_plane: place.link(),
            router: router
                .clone()
                .map_or(RouterChoice::Assigned, RouterChoice::Fixed),
            name: config.mesh.name,
            invite: config.mesh.invite,
        };
        let node = MeshNode::start(node_config, bus, config.report).await?;
        place.remember(router)?;
        Ok(Self {
            node,
            _dir: place.dir,
        })
    }

    /// The node. Its [`execute`](MeshNode::execute) carries out `/swarm` and `/mesh`.
    pub fn node(&self) -> &MeshNode {
        &self.node
    }

    /// The members, channels and mailboxes of this process.
    pub fn bus(&self) -> &ChannelBus {
        self.node.bus()
    }
}

/// What the control plane says about the node in a data directory.
#[derive(Debug, Clone)]
pub struct MeshReport {
    pub enrollment: Enrollment,
    /// The policy and all nodes, or why this node must not see them.
    pub registry: Result<AdminReply, String>,
}

/// Asks the control plane about the mesh of a data directory, also while another program uses it.
pub async fn inspect(data_dir: PathBuf) -> Result<MeshReport, MeshError> {
    let (identity, membership) = blocking(move || {
        let membership = data_dir::membership(&data_dir)?.ok_or_else(|| MeshError::NotFound {
            what: "mesh in the data directory",
            name: data_dir.display().to_string(),
        })?;
        Ok((data_dir::node_identity(&data_dir)?, membership))
    })
    .await?;
    let link = ControlPlaneLink::Remote {
        node: membership.control_plane,
        endpoint: membership.endpoint,
    };
    Ok(MeshReport {
        enrollment: link.refresh(&identity).await?,
        registry: link
            .admin(&identity, AdminCommand::Status)
            .await
            .map_err(|error| error.to_string()),
    })
}
