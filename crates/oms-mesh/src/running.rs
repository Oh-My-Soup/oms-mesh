//! A node of this process together with its bus and its data directory.
//!
//! [`MeshOne`](crate::one::MeshOne) and [`JoinedMesh`](crate::joined::JoinedMesh) both keep a
//! [`RunningNode`], so they end in the same way.

use std::sync::Arc;

use oms_sdk::Clock;

use crate::{
    channels::{BusConfig, ChannelBus, WorkerHost},
    data_dir::DataDir,
    error::MeshError,
    node::{MeshNode, NodeConfig},
    report::Report,
};

/// Settings of a [`RunningNode`].
pub(crate) struct RunningConfig {
    pub(crate) node: NodeConfig,
    /// Higher than in each earlier run of the node.
    pub(crate) session: u64,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) host: Option<Arc<dyn WorkerHost>>,
    /// Holds the transcript. Without a directory, the channels are gone at the end.
    pub(crate) dir: Option<DataDir>,
    pub(crate) report: Report,
}

/// A node with its bus.
///
/// Both end when this value is dropped, also if somebody still has the handle of a member. The bus
/// keeps the data directory locked for as long as it has the transcript open.
#[derive(Debug)]
pub(crate) struct RunningNode(MeshNode);

impl RunningNode {
    /// Opens the bus and joins the mesh.
    pub(crate) async fn start(config: RunningConfig) -> Result<Self, MeshError> {
        let bus = ChannelBus::open(BusConfig {
            node: config.node.identity.node_id(),
            session: config.session,
            clock: config.clock,
            transcript: config.dir.as_ref().map(DataDir::transcript),
            host: config.host,
        })
        .await?;
        bus.hold_data_dir(config.dir);
        MeshNode::start(config.node, bus, config.report)
            .await
            .map(Self)
    }

    pub(crate) fn node(&self) -> &MeshNode {
        &self.0
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        self.0.bus().close();
    }
}
