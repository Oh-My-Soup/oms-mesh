//! Persistent subagent lifecycle management: TTL idle parking, cold revival across restarts,
//! and parent model/mode change isolation.
//!
//! Supported state transitions include:
//! - `Running -> Idle -> ParkedIdle` and direct `Running -> ParkedIdle`
//! - `ParkedIdle -> Revived` (both warm in-process and cold across process restarts via
//!   persisted [`SubagentManifest`] files)
//! - `Revived -> Running | Idle | ParkedIdle | Completed | Killed`
//! - `Killed -> Revived` via explicit reopen (clearing the persisted kill tombstone)
//! - Parent model/mode changes NEVER kill running, idle, parked, or revived subagents.

mod manager;
mod manifest;
mod reviver;

use std::{fmt, path::PathBuf};

use oms_platform_fs_safe::FsSafeError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::{
    manager::SubagentLifecycleManager,
    manifest::{
        MAX_MANIFEST_BYTES, MAX_PERSISTED_MANIFESTS, MAX_PERSISTED_TRANSCRIPT_ENTRIES,
        MAX_TRANSCRIPT_RECORD_BYTES, PersistedTranscriptRecord, SUBAGENT_MANIFEST_SCHEMA_VERSION,
        SubagentManifest, SubagentManifestStore,
    },
    reviver::{
        ColdReviver, DEFAULT_IDLE_TTL_MS, DEFAULT_MAX_LIVE_IDLE, LifecycleConfig,
        MAX_MANAGED_AGENTS, ManifestColdReviver, RegisterSubagentRequest, RevivedSessionContext,
        RevivedSubagent,
    },
};
use crate::{address::MemberId, roster::MemberState, text::Label};

/// Lifecycle state of a managed subagent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubagentLifecycleState {
    /// Actively executing a turn.
    Running,
    /// Finished its turn with a live in-memory session; eligible for TTL idle parking.
    Idle,
    /// Unloaded from memory after idle TTL or idle cap; persisted manifest ready for revival.
    ParkedIdle,
    /// Cold- or warm-revived from [`Self::ParkedIdle`] (or reopened from [`Self::Killed`]).
    Revived,
    /// Cleanly completed; preserved for read-only `/seance` follow-up inspection.
    Completed,
    /// Explicitly terminated with a persisted tombstone blocking accidental auto-revival.
    Killed,
}

impl SubagentLifecycleState {
    /// Canonical lowercase state label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Idle => "idle",
            Self::ParkedIdle => "parked_idle",
            Self::Revived => "revived",
            Self::Completed => "completed",
            Self::Killed => "killed",
        }
    }

    /// Returns `true` when the subagent has an active or revivable in-memory lifecycle.
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::Idle | Self::Revived)
    }

    /// Returns `true` when the subagent is parked idle on disk awaiting revival.
    pub const fn is_parked(self) -> bool {
        matches!(self, Self::ParkedIdle)
    }

    /// Returns `true` when transitioning from `self` to `next` is a valid lifecycle transition.
    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (Self::Running, Self::Idle | Self::ParkedIdle | Self::Completed | Self::Killed)
            | (
                Self::Idle | Self::Revived,
                Self::Running | Self::Idle | Self::ParkedIdle | Self::Completed | Self::Killed,
            )
            | (Self::ParkedIdle, Self::Revived | Self::Completed | Self::Killed)
            | (Self::Killed, Self::Revived) => true,
            (Self::Running, Self::Running | Self::Revived)
            | (Self::Idle | Self::Revived, Self::Revived)
            | (Self::ParkedIdle, Self::Running | Self::Idle | Self::ParkedIdle)
            | (Self::Completed, _)
            | (
                Self::Killed,
                Self::Running | Self::Idle | Self::ParkedIdle | Self::Completed | Self::Killed,
            ) => false,
        }
    }

    /// Project this lifecycle state onto the mesh roster's [`MemberState`].
    pub const fn to_member_state(self) -> MemberState {
        match self {
            Self::Running | Self::Revived => MemberState::Working,
            Self::Idle => MemberState::Idle,
            Self::ParkedIdle => MemberState::Parked,
            Self::Completed => MemberState::Stopped,
            Self::Killed => MemberState::Killed,
        }
    }
}

impl fmt::Display for SubagentLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parent session model or mode mutation reported to [`SubagentLifecycleManager::notify_parent_change`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParentSessionChange {
    /// Parent switched its active model selector.
    ModelChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<Label>,
        current: Label,
    },
    /// Parent switched its interaction/operating mode (e.g. `code` -> `plan`).
    ModeChanged { previous: Label, current: Label },
}

/// Audit report returned by [`SubagentLifecycleManager::notify_parent_change`].
///
/// Guarantees that `killed == 0`: parent model/mode changes never terminate running or parked
/// subagents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentChangeReport {
    pub change: ParentSessionChange,
    pub preserved_running: usize,
    pub preserved_idle: usize,
    pub preserved_parked: usize,
    pub preserved_revived: usize,
    pub killed: usize,
}

/// Lifecycle transition events emitted to subscribers (such as `/hub`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LifecycleEvent {
    Registered {
        agent_id: MemberId,
        state: SubagentLifecycleState,
    },
    Transitioned {
        agent_id: MemberId,
        from: SubagentLifecycleState,
        to: SubagentLifecycleState,
    },
    ColdRevived {
        agent_id: MemberId,
        revival_count: u32,
        from_disk: bool,
    },
    ParentSessionChanged {
        change: ParentSessionChange,
        preserved_active: usize,
        preserved_parked: usize,
    },
}

/// Errors returned by persistent subagent lifecycle operations and manifest storage.
#[derive(Debug, Error)]
pub enum LifecycleError {
    /// A configuration field or manifest value is invalid.
    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },

    /// An illegal lifecycle state transition was attempted (fail-closed, `CS-34`).
    #[error("invalid lifecycle transition for `{agent_id}`: {from} -> {to}")]
    InvalidTransition {
        agent_id: MemberId,
        from: SubagentLifecycleState,
        to: SubagentLifecycleState,
    },

    /// Requested subagent was not found in memory or in the persisted manifest store.
    #[error("unknown subagent `{0}`")]
    NotFound(MemberId),

    /// Subagent with the same ID is already actively registered.
    #[error("subagent `{0}` already exists")]
    AlreadyExists(MemberId),

    /// A killed/tombstoned subagent was rejected by normal revival (use `reopen_killed` instead).
    #[error("subagent `{0}` was killed and tombstoned; use explicit reopen to revive")]
    Tombstoned(MemberId),

    /// A manifest file or transcript payload exceeded its byte limit (`CS-37`).
    #[error("{what} is {size} bytes, exceeding limit of {limit} bytes")]
    TooLarge {
        what: &'static str,
        size: usize,
        limit: usize,
    },

    /// A bounded registry or store capacity limit was reached (`CS-37`).
    #[error("limit reached for {what}: at most {limit} allowed")]
    LimitReached { what: &'static str, limit: usize },

    /// Monotonic revision counter overflowed (`CS-36`).
    #[error("revision counter overflowed for subagent `{0}`")]
    RevisionOverflow(MemberId),

    /// Manifest store path failed symlink or confinement checks.
    #[error("unsafe manifest path `{}`: {reason}", path.display())]
    UnsafePath { path: PathBuf, reason: String },

    /// A reviver callback failed while restoring a parked session.
    #[error("failed to revive `{agent_id}`: {reason}")]
    ReviveFailed { agent_id: MemberId, reason: String },

    /// Confined filesystem access failed.
    #[error(transparent)]
    FsSafe(#[from] FsSafeError),

    /// Underlying OS I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl LifecycleError {
    fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::Invalid {
            field,
            reason: reason.into(),
        }
    }
}
