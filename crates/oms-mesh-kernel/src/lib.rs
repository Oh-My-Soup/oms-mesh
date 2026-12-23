//! Verified decisions of the OMS mesh.
//!
//! The kernel answers four questions, and each answer is proved correct by Verus:
//!
//! - [`policy`] and [`chain`]: may this subject use these capabilities on this target?
//! - [`fence`]: is this credential still good, or was it revoked?
//! - [`wait_state`] and [`wait_graph`]: may this member wait, or could nobody wake it again?
//! - [`wake`] and [`mailbox`]: does this message cause an automatic answer, and where does it go?
//!
//! It performs no I/O and has no clock. Time, digests and names are arguments.
#![forbid(unsafe_code)]

pub mod bytes;
pub mod caps;
pub mod chain;
pub mod error;
pub mod fence;
pub mod mailbox;
pub mod pattern;
pub mod policy;
pub mod principal;
pub mod proof;
mod wait_cycle;
pub mod wait_graph;
pub mod wait_state;
pub mod wake;

pub use caps::CapSet;
pub use chain::{
    Access, DelegationHop, EffectiveGrant, RootGrant, authorize_request, evaluate_chain,
};
#[cfg(verus_only)]
pub use chain::{chain_valid_spec, request_allowed_spec};
pub use error::MeshKernelError;
#[cfg(verus_only)]
pub use fence::fenced_spec;
pub use fence::{FenceState, RevocationFence};
pub use mailbox::{BoundedMailbox, MailboxEntry, SequenceGate, next_sequence};
pub use pattern::{Pattern, scope_admits, scope_within};
pub use policy::{PolicyDecision, PolicyRule, RuleEffect, SubjectPattern, authorize, is_denied};
#[cfg(verus_only)]
pub use policy::{allowed_caps_spec, denied_spec, policy_allows_spec};
pub use principal::PrincipalId;
pub use wait_graph::{WaitEdge, check_wait_edge_acyclic};
#[cfg(verus_only)]
pub use wait_graph::{reaches_spec, wait_graph_acyclic_spec};
#[cfg(verus_only)]
pub use wait_state::wait_state_live_spec;
pub use wait_state::{MemberActivity, WaitSource, check_wait_admission, find_hanging_wait};
pub use wake::{FrameFlags, automatic_reply, should_trigger_wake_reply};
