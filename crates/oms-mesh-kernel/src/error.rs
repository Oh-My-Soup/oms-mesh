use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Why the kernel refused a request.
#[derive(Debug, Clone, Copy)]
pub enum MeshKernelError {
    /// The request names no capability, so there is nothing to allow.
    EmptyRequest,
    /// No allow rule covers every requested capability for this subject and target.
    NoMatchingAllow,
    /// A deny rule covers a requested capability.
    ExplicitDeny,
    /// The credential was issued under an older policy epoch than the live one.
    StalePolicyEpoch,
    /// The credential, or somebody who passed it on, was revoked.
    Revoked,
    /// The credential is not valid yet.
    NotYetValid,
    /// The credential has expired.
    Expired,
    /// The chain has more hops than its root permits.
    TooManyHops,
    /// The hop was not signed by the holder of the credential before it.
    WrongSigner {
        hop: usize,
    },
    /// The hop claims a capability that its parent does not have.
    CapabilityEscalation {
        hop: usize,
    },
    /// The hop claims to be valid for longer than its parent.
    ExpiryExtended {
        hop: usize,
    },
    /// The hop claims targets that its parent does not cover.
    ScopeWidened {
        hop: usize,
    },
    /// The hop drops or changes the task that its parent is bound to.
    TaskChanged {
        hop: usize,
    },
    /// The request is for another task than the one that the credential is bound to.
    OtherTask,
    /// The credential does not hold a requested capability.
    CapabilityNotGranted,
    /// The target is outside the scope of the credential.
    OutOfScope,
    /// An update of the revocation state would forget a revocation.
    FenceRollback,
    /// An epoch reached `u64::MAX`.
    EpochExhausted,
    /// A member index is out of range.
    UnknownMember,
    /// The member is already waiting, or does not run.
    WaiterNotRunnable,
    /// The awaited member does not run and will not answer.
    TargetInactive,
    /// The awaited member waits, directly or through others, for the member that wants to wait.
    WaitCycle,
    /// Every other member waits or does not run, so nobody could end the wait.
    NoRunnablePeer,
    /// The mailbox holds as many messages as it may.
    MailboxFull,
    /// A sequence number reached `u64::MAX`.
    SequenceExhausted,
    /// The sequence number was already used, or is older than the last one.
    StaleSequence,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for MeshKernelError {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for MeshKernelError {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (MeshKernelError::EmptyRequest, MeshKernelError::EmptyRequest) => true,
            (MeshKernelError::NoMatchingAllow, MeshKernelError::NoMatchingAllow) => true,
            (MeshKernelError::ExplicitDeny, MeshKernelError::ExplicitDeny) => true,
            (MeshKernelError::StalePolicyEpoch, MeshKernelError::StalePolicyEpoch) => true,
            (MeshKernelError::Revoked, MeshKernelError::Revoked) => true,
            (MeshKernelError::NotYetValid, MeshKernelError::NotYetValid) => true,
            (MeshKernelError::Expired, MeshKernelError::Expired) => true,
            (MeshKernelError::TooManyHops, MeshKernelError::TooManyHops) => true,
            (
                MeshKernelError::WrongSigner { hop: left },
                MeshKernelError::WrongSigner { hop: right },
            ) => *left == *right,
            (
                MeshKernelError::CapabilityEscalation { hop: left },
                MeshKernelError::CapabilityEscalation { hop: right },
            ) => *left == *right,
            (
                MeshKernelError::ExpiryExtended { hop: left },
                MeshKernelError::ExpiryExtended { hop: right },
            ) => *left == *right,
            (
                MeshKernelError::ScopeWidened { hop: left },
                MeshKernelError::ScopeWidened { hop: right },
            ) => *left == *right,
            (
                MeshKernelError::TaskChanged { hop: left },
                MeshKernelError::TaskChanged { hop: right },
            ) => *left == *right,
            (MeshKernelError::OtherTask, MeshKernelError::OtherTask) => true,
            (MeshKernelError::CapabilityNotGranted, MeshKernelError::CapabilityNotGranted) => true,
            (MeshKernelError::OutOfScope, MeshKernelError::OutOfScope) => true,
            (MeshKernelError::FenceRollback, MeshKernelError::FenceRollback) => true,
            (MeshKernelError::EpochExhausted, MeshKernelError::EpochExhausted) => true,
            (MeshKernelError::UnknownMember, MeshKernelError::UnknownMember) => true,
            (MeshKernelError::WaiterNotRunnable, MeshKernelError::WaiterNotRunnable) => true,
            (MeshKernelError::TargetInactive, MeshKernelError::TargetInactive) => true,
            (MeshKernelError::WaitCycle, MeshKernelError::WaitCycle) => true,
            (MeshKernelError::NoRunnablePeer, MeshKernelError::NoRunnablePeer) => true,
            (MeshKernelError::MailboxFull, MeshKernelError::MailboxFull) => true,
            (MeshKernelError::SequenceExhausted, MeshKernelError::SequenceExhausted) => true,
            (MeshKernelError::StaleSequence, MeshKernelError::StaleSequence) => true,
            _ => false,
        }
    }
}

impl Eq for MeshKernelError {}

} // verus!
