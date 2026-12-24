//! Errors of the mesh, and the codes that stand for them on the wire.

use oms_mesh_kernel::MeshKernelError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{address::ChannelName, identity::NodeId, text::Label};

/// The members in `cycle` wait for each other, so no message could end the last wait.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("wait cycle: {}", .cycle.join(" -> "))]
pub struct WaitCycleError {
    /// Addresses in waiting order. The first one is repeated at the end. In a long cycle, `…` stands
    /// for the members in the middle.
    pub cycle: Vec<String>,
}

/// Errors of all operations of this crate.
#[derive(Debug, Error)]
pub enum MeshError {
    /// A name, an address, a setting or a command does not have the right form.
    #[error("invalid {what}: {reason}")]
    Invalid { what: &'static str, reason: String },

    /// Bytes from outside do not have the expected structure.
    #[error("malformed {what}: {reason}")]
    Malformed { what: &'static str, reason: String },

    #[error("the {what} has {size} bytes, but at most {limit} are allowed")]
    TooLarge {
        what: &'static str,
        size: usize,
        limit: usize,
    },

    #[error("no more than {limit} {what} are allowed")]
    LimitReached { what: &'static str, limit: usize },

    #[error("the signature of the {0} is not valid")]
    BadSignature(&'static str),

    /// The other side proved an identity, but not the expected one.
    #[error("expected {expected}, but the other side is {actual}")]
    WrongPeer { expected: NodeId, actual: NodeId },

    /// The credential itself is not acceptable, whatever it is used for.
    #[error("the credential is refused: {}", refusal(*.0))]
    Credential(MeshKernelError),

    /// The credential is good, but it or the policy does not allow this.
    #[error("not allowed to {action} `{target}`: {}", refusal(*.reason))]
    Refused {
        action: String,
        target: String,
        reason: MeshKernelError,
    },

    /// A member uses a capability that it does not have.
    #[error("`{member}` lacks the capability `{capability}`")]
    MissingCapability { member: String, capability: String },

    /// Only those who started a worker may steer or stop it, and the main agent and the operator.
    #[error("`{member}` may not control `{target}`, which it did not start")]
    NotItsWorker { member: String, target: String },

    #[error(transparent)]
    WaitCycle(#[from] WaitCycleError),

    #[error("nobody could end this wait, because no other member is running")]
    NoRunnablePeer,

    /// The awaited member ended its turn or stopped without sending what the waiter waits for.
    #[error("`{0}` is not running, so it will not answer")]
    NotRunning(String),

    #[error("`{0}` is already waiting")]
    AlreadyWaiting(String),

    #[error("there is no {what} `{name}`")]
    NotFound { what: &'static str, name: String },

    #[error("the {what} `{name}` already exists")]
    AlreadyExists { what: &'static str, name: String },

    #[error("{0} is archived")]
    Archived(ChannelName),

    #[error("the control plane refused the enrollment: {0}")]
    EnrollmentRefused(String),

    #[error("{0} is busy, try again later")]
    Busy(String),

    #[error("{0} took too long")]
    Timeout(&'static str),

    #[error("the connection is closed")]
    Closed,

    #[error("this node is not connected to a mesh")]
    NotConnected,

    #[error("no router is connected to the control plane at the moment")]
    NoRouter,

    /// All nodes of a mesh use the same router, and this is not the one.
    #[error("this router is not active")]
    InactiveRouter,

    /// The other side answered with an error.
    #[error("{message}")]
    Remote { code: ErrorCode, message: String },

    #[error("the random number generator of the system failed: {0}")]
    Random(getrandom::Error),

    #[error("transcript database: {0}")]
    Transcript(#[from] rusqlite::Error),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl MeshError {
    pub(crate) fn invalid(what: &'static str, reason: impl Into<String>) -> Self {
        Self::Invalid {
            what,
            reason: reason.into(),
        }
    }

    /// The reason can quote the other side, so it becomes one short line.
    pub(crate) fn malformed(what: &'static str, reason: &(impl ToString + ?Sized)) -> Self {
        Self::Malformed {
            what,
            reason: Label::shortened(&reason.to_string()).to_string(),
        }
    }

    pub(crate) fn not_found(what: &'static str, name: &(impl ToString + ?Sized)) -> Self {
        Self::NotFound {
            what,
            name: name.to_string(),
        }
    }

    /// The code that tells the other side what it can do about this error.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Invalid { .. }
            | Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::BadSignature(_) => ErrorCode::Malformed,
            Self::Credential(reason) | Self::Refused { reason, .. } => match reason {
                MeshKernelError::StalePolicyEpoch | MeshKernelError::Expired => {
                    ErrorCode::StaleCredential
                }
                _ => ErrorCode::Denied,
            },
            Self::WrongPeer { .. }
            | Self::MissingCapability { .. }
            | Self::NotItsWorker { .. }
            | Self::EnrollmentRefused(_) => ErrorCode::Denied,
            Self::NotFound { .. } | Self::NotRunning(_) => ErrorCode::NotFound,
            Self::AlreadyExists { .. } | Self::Archived(_) | Self::AlreadyWaiting(_) => {
                ErrorCode::Conflict
            }
            Self::WaitCycle(_) | Self::NoRunnablePeer => ErrorCode::WaitCycle,
            Self::LimitReached { .. } | Self::Busy(_) => ErrorCode::Busy,
            Self::Timeout(_)
            | Self::Closed
            | Self::NotConnected
            | Self::NoRouter
            | Self::InactiveRouter => ErrorCode::Unavailable,
            Self::Remote { code, .. } => *code,
            Self::Random(_) | Self::Transcript(_) | Self::Io(_) => ErrorCode::Internal,
        }
    }
}

/// What kind of error the other side reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The request can never succeed in this form.
    Malformed,
    /// The policy or the credential does not allow it.
    Denied,
    /// A new credential is needed. Fetch one and try again.
    StaleCredential,
    NotFound,
    Conflict,
    WaitCycle,
    /// A limit is reached. Try again later.
    Busy,
    Unavailable,
    Internal,
}

/// The reason of a kernel decision as part of a sentence.
fn refusal(reason: MeshKernelError) -> String {
    match reason {
        MeshKernelError::EmptyRequest => "the request names no capability".into(),
        MeshKernelError::NoMatchingAllow => "no policy rule allows it".into(),
        MeshKernelError::ExplicitDeny => "a policy rule denies it".into(),
        MeshKernelError::StalePolicyEpoch => "it was issued before the policy changed".into(),
        MeshKernelError::Revoked => "it was revoked".into(),
        MeshKernelError::NotYetValid => "it is not valid yet".into(),
        MeshKernelError::Expired => "it has expired".into(),
        MeshKernelError::TooManyHops => "it was passed on too often".into(),
        MeshKernelError::WrongSigner { hop } => {
            format!("delegation {hop} was not signed by the holder")
        }
        MeshKernelError::CapabilityEscalation { hop } => {
            format!("delegation {hop} claims a capability that its parent does not have")
        }
        MeshKernelError::ExpiryExtended { hop } => {
            format!("delegation {hop} lasts longer than its parent")
        }
        MeshKernelError::ScopeWidened { hop } => {
            format!("delegation {hop} names targets that its parent does not cover")
        }
        MeshKernelError::TaskChanged { hop } => {
            format!("delegation {hop} changes the task of its parent")
        }
        MeshKernelError::OtherTask => "it is bound to another task".into(),
        MeshKernelError::CapabilityNotGranted => "the credential lacks the capability".into(),
        MeshKernelError::OutOfScope => "the credential does not cover this target".into(),
        MeshKernelError::FenceRollback => "it would undo a revocation".into(),
        MeshKernelError::EpochExhausted => "the epoch counter is exhausted".into(),
        MeshKernelError::UnknownMember => "there is no such member".into(),
        MeshKernelError::WaiterNotRunnable => "the member does not run".into(),
        MeshKernelError::TargetInactive => "the awaited member does not run".into(),
        MeshKernelError::WaitCycle => "it would close a wait cycle".into(),
        MeshKernelError::NoRunnablePeer => "no other member runs".into(),
        MeshKernelError::MailboxFull => "the mailbox is full".into(),
        MeshKernelError::SequenceExhausted => "the sequence numbers are exhausted".into(),
        MeshKernelError::StaleSequence => "it was already received".into(),
    }
}
