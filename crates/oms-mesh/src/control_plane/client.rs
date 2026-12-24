//! The way from a node or a router to its control plane.

use tokio::time::timeout;

use super::{AdminActor, AdminCommand, AdminReply, ControlPlane};
use crate::{
    address::NodeName,
    error::MeshError,
    identity::{MeshIdentity, NodeId},
    invite::Invite,
    protocol::{Enrollment, Frame, REPLY_DEADLINE, connect},
    transport::Endpoint,
};

/// Every connection carries one request.
const REQUEST: u64 = 1;

/// Where the control plane is.
#[derive(Debug, Clone)]
pub enum ControlPlaneLink {
    /// In this process.
    Local(ControlPlane),
    Remote {
        /// The identity that it has to prove. An [`Invite`] contains it.
        node: NodeId,
        endpoint: Endpoint,
    },
}

impl ControlPlaneLink {
    pub fn node(&self) -> NodeId {
        match self {
            Self::Local(control_plane) => control_plane.node(),
            Self::Remote { node, .. } => *node,
        }
    }

    pub(crate) fn endpoint(&self) -> Option<&Endpoint> {
        match self {
            Self::Local(_) => None,
            Self::Remote { endpoint, .. } => Some(endpoint),
        }
    }

    /// Gets the first credential of a node.
    pub(crate) async fn enroll(
        &self,
        identity: &MeshIdentity,
        name: Option<NodeName>,
        invite: Option<&Invite>,
    ) -> Result<Enrollment, MeshError> {
        if let Some(invite) = invite {
            // The secret must not reach anybody but the control plane that issued it.
            if invite.control_plane != self.node() {
                return Err(MeshError::WrongPeer {
                    expected: invite.control_plane,
                    actual: self.node(),
                });
            }
        }
        let invite = invite.map(|invite| (invite.id, invite.secret.clone()));
        let enrollment = match self {
            Self::Local(control_plane) => {
                control_plane
                    .enroll(identity.node_id(), name, invite)
                    .await?
            }
            Self::Remote { .. } => {
                let frame = Frame::Enroll {
                    request: REQUEST,
                    name,
                    invite,
                };
                enrollment(self.request(identity, frame).await?)?
            }
        };
        self.check(identity, enrollment)
    }

    /// Gets a new credential for a node that has joined.
    pub(crate) async fn refresh(&self, identity: &MeshIdentity) -> Result<Enrollment, MeshError> {
        let enrollment = match self {
            Self::Local(control_plane) => control_plane.issue(identity.node_id())?,
            Self::Remote { .. } => {
                let frame = Frame::Refresh { request: REQUEST };
                enrollment(self.request(identity, frame).await?)?
            }
        };
        self.check(identity, enrollment)
    }

    /// Has a command carried out. `identity` holds the credential of `actor`.
    pub(crate) async fn admin(
        &self,
        identity: &MeshIdentity,
        actor: AdminActor,
        command: AdminCommand,
    ) -> Result<AdminReply, MeshError> {
        match self {
            Self::Local(control_plane) => {
                control_plane
                    .administer(identity.node_id(), actor, command)
                    .await
            }
            Self::Remote { .. } => {
                let frame = Frame::Admin {
                    request: REQUEST,
                    actor: Box::new(actor),
                    command,
                };
                match self.request(identity, frame).await? {
                    Frame::AdminReply { reply, .. } => Ok(*reply),
                    other => Err(unexpected(other)),
                }
            }
        }
    }

    async fn request(&self, identity: &MeshIdentity, frame: Frame) -> Result<Frame, MeshError> {
        let endpoint = self.endpoint().ok_or(MeshError::NotConnected)?;
        let stream = endpoint.connect().await?;
        let mut connection = connect(stream, identity, self.node()).await?;
        connection.writer.send(&frame).await?;
        let answer = connection.reader.receive(REPLY_DEADLINE);
        timeout(REPLY_DEADLINE, answer)
            .await
            .map_err(|_| MeshError::Timeout("the answer of the control plane"))??
            .ok_or(MeshError::Closed)
    }

    /// Checks that the control plane has given this node a credential that others will accept.
    fn check(
        &self,
        identity: &MeshIdentity,
        enrollment: Enrollment,
    ) -> Result<Enrollment, MeshError> {
        let (expected, actual) = (self.node(), enrollment.trust_root.node_id());
        if actual != expected {
            return Err(MeshError::WrongPeer { expected, actual });
        }
        let token = enrollment.token.verify(&enrollment.trust_root)?;
        enrollment.certificate.verify(&enrollment.trust_root)?;
        for actual in [token.holder(), enrollment.certificate.node] {
            if actual != identity.node_id() {
                return Err(MeshError::WrongPeer {
                    expected: identity.node_id(),
                    actual,
                });
            }
        }
        Ok(enrollment)
    }
}

fn enrollment(answer: Frame) -> Result<Enrollment, MeshError> {
    match answer {
        Frame::Enrolled { enrollment, .. } => Ok(*enrollment),
        other => Err(unexpected(other)),
    }
}

pub(crate) fn unexpected(answer: Frame) -> MeshError {
    match answer {
        Frame::Error { code, message, .. } => MeshError::Remote {
            code,
            message: crate::text::Label::shortened(&message).to_string(),
        },
        _ => MeshError::malformed("answer", "it does not fit the request"),
    }
}
