//! How a program gets into a mesh, and how it finds the way back after a restart.

use std::path::PathBuf;

use crate::{
    address::NodeName,
    control_plane::ControlPlaneLink,
    data_dir::{DataDir, Membership},
    error::MeshError,
    identity::{MeshIdentity, NodeId},
    invite::Invite,
    protocol::RouterAddress,
    runtime::blocking,
    transport::Endpoint,
};

/// The way of a node or a router into a mesh. After the first time, the data directory knows it.
#[derive(Debug, Clone, Default)]
pub struct MeshAccess {
    /// Where the key, the way to the mesh and the transcript are kept. Without it, nothing survives
    /// the process, and it needs a new invitation the next time.
    pub data_dir: Option<PathBuf>,
    /// Where the control plane is.
    pub control_plane: Option<Endpoint>,
    /// The identity that the control plane has to prove. An invitation contains it.
    pub control_plane_id: Option<NodeId>,
    /// Needed the first time, unless the control plane knows the identity of this program.
    pub invite: Option<Invite>,
    /// The name that this program would like to have. An invitation can contain another one.
    pub name: Option<NodeName>,
}

impl MeshAccess {
    /// Joins with an invitation and keeps nothing on disk.
    pub fn with_invite(control_plane: Endpoint, invite: Invite) -> Self {
        Self {
            control_plane: Some(control_plane),
            invite: Some(invite),
            ..Self::default()
        }
    }
}

/// A program with its identity and the way to its mesh.
#[derive(Debug)]
pub(crate) struct Place {
    pub(crate) dir: Option<DataDir>,
    pub(crate) identity: MeshIdentity,
    pub(crate) session: u64,
    /// The router that was used last, if it was a particular one.
    pub(crate) router: Option<RouterAddress>,
    control_plane: NodeId,
    endpoint: Endpoint,
}

impl Place {
    pub(crate) async fn open(access: &MeshAccess, now_ms: u64) -> Result<Self, MeshError> {
        let data_dir = access.data_dir.clone();
        let (dir, known, identity, session) = blocking(move || {
            let Some(path) = data_dir else {
                return Ok((None, None, MeshIdentity::generate()?, now_ms.max(1)));
            };
            let dir = DataDir::open(&path)?;
            let (known, identity) = (dir.membership()?, dir.node_identity()?);
            let session = dir.next_session(now_ms)?;
            Ok((Some(dir), known, identity, session))
        })
        .await?;
        let invited = access.invite.as_ref().map(|invite| invite.control_plane);
        let control_plane = access
            .control_plane_id
            .or(invited)
            .or(known.as_ref().map(|known| known.control_plane))
            .ok_or_else(|| {
                MeshError::invalid("access", "an invitation is needed to join the mesh")
            })?;
        let (last_endpoint, last_router) = match known {
            // The way to another mesh is no way to this one.
            Some(known) if known.control_plane == control_plane => {
                (Some(known.endpoint), known.router)
            }
            _ => (None, None),
        };
        let endpoint = access
            .control_plane
            .clone()
            .or(last_endpoint)
            .ok_or_else(|| {
                MeshError::invalid("access", "the address of the control plane is missing")
            })?;
        Ok(Self {
            dir,
            identity,
            session,
            router: last_router,
            control_plane,
            endpoint,
        })
    }

    pub(crate) fn link(&self) -> ControlPlaneLink {
        ControlPlaneLink::Remote {
            node: self.control_plane,
            endpoint: self.endpoint.clone(),
        }
    }

    /// Notes the way for the next time, now that it has worked.
    pub(crate) fn remember(&self, router: Option<RouterAddress>) -> Result<(), MeshError> {
        match &self.dir {
            Some(dir) => dir.save_membership(&Membership {
                control_plane: self.control_plane,
                endpoint: self.endpoint.clone(),
                router,
            }),
            None => Ok(()),
        }
    }
}
