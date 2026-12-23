//! A control plane and nodes in memory, for the tests of a node.

use std::sync::Arc;

use oms_sdk::Clock;

use super::{MeshNode, NodeConfig, RouterChoice};
use crate::{
    channels::{BusConfig, ChannelBus},
    control_plane::{ControlPlane, ControlPlaneConfig, ControlPlaneLink},
    identity::MeshIdentity,
    policy::PolicyRule,
    report::Report,
    token::MeshToken,
};

/// The run of every node.
pub(super) const SESSION: u64 = 7;

pub(super) fn identity(byte: u8) -> MeshIdentity {
    MeshIdentity::from_secret_bytes(&[byte; 32])
}

pub(super) struct TestMesh {
    pub(super) control_plane: ControlPlane,
    clock: Arc<dyn Clock>,
}

impl TestMesh {
    /// Starts a control plane that is no router and knows these nodes.
    pub(super) async fn start(
        clock: Arc<dyn Clock>,
        nodes: &[(&MeshIdentity, &str)],
        rules: Vec<PolicyRule>,
    ) -> Self {
        let control_plane = ControlPlane::open(ControlPlaneConfig {
            is_router: false,
            ..ControlPlaneConfig::in_memory(identity(1), Arc::clone(&clock))
        })
        .await
        .unwrap();
        for (node, name) in nodes {
            control_plane
                .register_node(node.node_id(), name.parse().unwrap())
                .await
                .unwrap();
        }
        for rule in rules {
            control_plane.add_rule(rule).await.unwrap();
        }
        Self {
            control_plane,
            clock,
        }
    }

    /// The credential that a node gets.
    pub(super) fn token_of(&self, node: &MeshIdentity) -> MeshToken {
        self.control_plane.issue(node.node_id()).unwrap().token
    }

    /// Starts a node. With [`RouterChoice::Assigned`] it has no router and stays alone.
    pub(super) async fn node(&self, identity: &MeshIdentity, router: RouterChoice) -> MeshNode {
        let bus = ChannelBus::open(BusConfig {
            node: identity.node_id(),
            session: SESSION,
            clock: Arc::clone(&self.clock),
            transcript: None,
            host: None,
        })
        .await
        .unwrap();
        let config = NodeConfig {
            identity: identity.clone(),
            control_plane: ControlPlaneLink::Local(self.control_plane.clone()),
            router,
            name: None,
            invite: None,
        };
        MeshNode::start(config, bus, Report::silent())
            .await
            .unwrap()
    }
}
