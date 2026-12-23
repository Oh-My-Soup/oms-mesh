//! The frames of an authenticated connection.
//!
//! A frame with a `request` number gets an answer with the same number: the frame that belongs to
//! it, [`Frame::Ack`] or [`Frame::Error`].

use serde::{Deserialize, Serialize};

use super::{RelayEnvelope, RelayReply};
use crate::{
    address::{MemberId, NodeName, ServiceName},
    control_plane::{AdminCommand, AdminReply},
    error::{ErrorCode, MeshError, WaitCycleError},
    identity::{NodeId, PublicKey},
    invite::{InviteId, InviteSecret},
    policy::{SignedPolicy, TargetPattern},
    roster::{ChannelRecord, MemberRecord, ServiceRecord},
    token::{MeshToken, NodeCertificate},
    transport::Endpoint,
};

/// One message between two mesh programs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Frame {
    /// To the control plane: asks for the first credential.
    ///
    /// A node that is registered already needs no invitation.
    Enroll {
        request: u64,
        name: Option<NodeName>,
        invite: Option<(InviteId, InviteSecret)>,
    },
    /// To the control plane: asks for a new credential before the old one expires.
    Refresh {
        request: u64,
    },
    /// Answer to `Enroll` and `Refresh`.
    Enrolled {
        request: u64,
        enrollment: Box<Enrollment>,
    },
    /// To the control plane: changes the policy or the list of nodes.
    Admin {
        request: u64,
        command: AdminCommand,
    },
    AdminReply {
        request: u64,
        reply: Box<AdminReply>,
    },
    /// From a router to the control plane: asks for a `RevokeEpoch` now and after each change, and
    /// for work.
    WatchPolicy {
        request: u64,
        /// Where nodes can reach the router.
        endpoint: Endpoint,
    },
    /// From the control plane to a router: whether nodes use it from now on, or another one.
    RouterActive(bool),

    /// From a node to a router: joins the network.
    Attach {
        request: u64,
        attach: Box<Attach>,
    },
    Attached {
        request: u64,
        attached: Box<Attached>,
    },
    /// From a router to its nodes: a new credential that shows that it may relay.
    RouterCredential(Box<MeshToken>),
    /// From a node to a router: replaces the credential of the connection.
    Renew {
        request: u64,
        token: Box<MeshToken>,
    },
    RegisterService {
        request: u64,
        service: ServiceRecord,
    },
    WithdrawService {
        request: u64,
        service: ServiceName,
    },
    DiscoverServices {
        request: u64,
        pattern: TargetPattern,
    },
    /// Answer to `DiscoverServices`.
    Services {
        request: u64,
        services: Vec<ServiceRecord>,
        /// `false` if there are more, so the pattern has to be narrower.
        is_complete: bool,
    },
    /// From a router: the channels that the node may use, because its rights can have changed.
    Channels(Vec<ChannelRecord>),
    /// The members of one node, or what has changed about them.
    RosterSync(Box<RosterSync>),
    /// From a router: nobody can end the wait of this member any more.
    WaitRefused {
        member: MemberId,
        /// The time in the record of the member that the router has judged. A later wait is not
        /// meant.
        updated_at_ms: u64,
        refusal: WaitRefusal,
    },
    /// A message for a channel, a member or a service of other nodes. The number of the request is
    /// the sequence number of the envelope.
    RelayEnvelope(Box<RelayEnvelope>),
    /// The answer to an envelope.
    RelayReply(Box<RelayReply>),

    /// The current policy with all revocations.
    RevokeEpoch(Box<SignedPolicy>),
    Heartbeat,
    Ack {
        request: u64,
    },
    Error {
        request: Option<u64>,
        code: ErrorCode,
        message: String,
    },
}

impl Frame {
    /// The answer to a request that failed.
    pub(crate) fn error(request: Option<u64>, error: &MeshError) -> Self {
        Self::Error {
            request,
            code: error.code(),
            message: crate::text::Label::shortened(&error.to_string()).to_string(),
        }
    }

    pub(crate) fn enrolled(request: u64, enrollment: Enrollment) -> Self {
        Self::Enrolled {
            request,
            enrollment: Box::new(enrollment),
        }
    }
}

/// Why nobody can end a wait any more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitRefusal {
    /// The members wait for each other in this order.
    Cycle(Vec<String>),
    /// The awaited member does not run.
    NotRunning(String),
    NobodyRuns,
}

impl WaitRefusal {
    /// The refusal that an error of the wait rules stands for.
    pub(crate) fn of(error: &MeshError) -> Option<Self> {
        match error {
            MeshError::WaitCycle(WaitCycleError { cycle }) => Some(Self::Cycle(cycle.clone())),
            MeshError::NotRunning(member) => Some(Self::NotRunning(member.clone())),
            MeshError::NoRunnablePeer => Some(Self::NobodyRuns),
            _ => None,
        }
    }
}

impl From<WaitRefusal> for MeshError {
    fn from(refusal: WaitRefusal) -> Self {
        match refusal {
            WaitRefusal::Cycle(cycle) => WaitCycleError { cycle }.into(),
            WaitRefusal::NotRunning(member) => Self::NotRunning(member),
            WaitRefusal::NobodyRuns => Self::NoRunnablePeer,
        }
    }
}

/// What the control plane tells a node about itself and the mesh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    /// The key that signs all credentials and policies.
    pub trust_root: PublicKey,
    pub token: MeshToken,
    pub certificate: NodeCertificate,
    pub policy: SignedPolicy,
    /// The router that all nodes use, if one is connected.
    pub router: Option<RouterAddress>,
    /// Whether the control plane is the router itself.
    pub is_router: bool,
}

/// Where a router is, and who it has to be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterAddress {
    pub node: NodeId,
    pub endpoint: Endpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attach {
    pub token: MeshToken,
    pub certificate: NodeCertificate,
    /// Higher than in any earlier run of the node.
    pub session: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attached {
    /// Shows that the router may relay. Missing if the router is the control plane.
    pub credential: Option<MeshToken>,
    /// The channels that the node may use.
    pub channels: Vec<ChannelRecord>,
}

/// The part of the roster that belongs to one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RosterSync {
    pub node: NodeCertificate,
    /// The present run of the node, so messages can be made out to it. See
    /// [`EnvelopeHeader`](super::EnvelopeHeader).
    pub session: u64,
    /// The records replace everything that was known about the node before.
    pub complete: bool,
    pub members: Vec<MemberRecord>,
    pub removed: Vec<MemberId>,
    /// The node has left the network.
    pub left: bool,
}
