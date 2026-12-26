//! Interactive subagent inspection surfaces: `/hub` live transcript focus registry,
//! `/seance` read-only completed-session inspection, and `/tan` tangent side-conversation
//! branching.

mod seance;
mod tangent;
mod view;

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::{
    seance::{
        MAX_ACTIVE_SEANCES, MAX_CLOSED_SEANCES, MAX_SEANCE_EXCHANGES, MAX_SEANCE_TEXT_BYTES,
        SeanceCommand, SeanceExchange, SeanceId, SeanceManager, SeanceSession,
    },
    tangent::{
        MAX_CLOSED_TANGENTS, MAX_TANGENT_MESSAGES, MAX_TANGENTS, TANGENT_PREVIEW_CHARS,
        TangentCommand, TangentId, TangentManager, TangentOpenRequest, TangentSnapshot,
        TangentStatus, TangentSummaryCard,
    },
    view::{
        AgentHubView, DEFAULT_RING_CAPACITY, FocusedAgentSnapshot, HubAgentSummary, HubCommand,
        HubEvent, HubFilter, MAX_HUB_AGENTS, MAX_RING_CAPACITY, MAX_TRANSCRIPT_ENTRY_BYTES,
    },
};
use crate::{address::MemberId, lifecycle::SubagentLifecycleState};

/// Semantic role of one ring-buffered transcript entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptRole {
    User,
    Assistant,
    ToolCall,
    ToolResult,
    System,
    Steer,
}

impl TranscriptRole {
    /// Canonical lowercase role string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::ToolCall => "tool_call",
            Self::ToolResult => "tool_result",
            Self::System => "system",
            Self::Steer => "steer",
        }
    }
}

impl fmt::Display for TranscriptRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TranscriptRole {
    type Err = HubError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user" => Ok(Self::User),
            "assistant" => Ok(Self::Assistant),
            "tool_call" | "toolcall" => Ok(Self::ToolCall),
            "tool_result" | "toolresult" => Ok(Self::ToolResult),
            "system" => Ok(Self::System),
            "steer" => Ok(Self::Steer),
            other => Err(HubError::invalid(
                "transcript role",
                format!("unknown role `{other}`"),
            )),
        }
    }
}

/// One bounded, sanitized, secret-redacted transcript entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub role: TranscriptRole,
    pub content: String,
}

/// Point-in-time ring-buffered transcript snapshot for a subagent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptSnapshot {
    pub agent_id: MemberId,
    pub total_seen: u64,
    pub dropped_entries: u64,
    pub entries: Vec<TranscriptEntry>,
}

/// Errors returned by `/hub`, `/seance`, and `/tan` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HubError {
    /// A command, identifier, capacity, or argument is invalid.
    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },

    /// Requested agent, seance, or tangent was not found.
    #[error("{what} `{name}` was not found")]
    NotFound { what: &'static str, name: String },

    /// A subagent is in a state that disallows the requested operation (e.g. `/seance` on a
    /// still-running or tombstoned agent).
    #[error("subagent `{agent_id}` is {state} and cannot perform `{action}`")]
    InvalidState {
        agent_id: MemberId,
        state: SubagentLifecycleState,
        action: &'static str,
    },

    /// A session or tangent is already closed/concluded.
    #[error("{what} `{name}` is already closed")]
    Closed { what: &'static str, name: String },

    /// A bounded capacity limit was reached (`CS-37`).
    #[error("limit reached for {what}: at most {limit} allowed")]
    LimitReached { what: &'static str, limit: usize },

    /// Checked ID allocation overflowed (`CS-36`).
    #[error("identifier space exhausted for {0}")]
    IdOverflow(&'static str),
}

impl HubError {
    fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::Invalid {
            field,
            reason: reason.into(),
        }
    }
}

/// Strip an optional leading `/<cmd>` or `<cmd>` token only at a whitespace or EOF boundary.
///
/// Any leading slash token other than `/<cmd>` fails closed (`CS-34`).
fn strip_command_prefix<'a>(input: &'a str, cmd: &'static str) -> Result<&'a str, HubError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok("");
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let first = parts.next().unwrap_or_default();
    let tail = parts.next().map_or("", str::trim);
    if let Some(slash_word) = first.strip_prefix('/') {
        if slash_word.eq_ignore_ascii_case(cmd) {
            return Ok(tail);
        }
        return Err(HubError::invalid(
            cmd,
            format!("unexpected slash command `{first}`; expected `/{cmd}`"),
        ));
    }
    if first == cmd {
        return Ok(tail);
    }
    Ok(trimmed)
}
