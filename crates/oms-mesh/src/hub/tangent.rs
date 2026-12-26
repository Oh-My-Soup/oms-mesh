//! `/tan` tangent side-conversation branch helper ([`TangentManager`]).
//!
//! Forks a side-conversation off a parent `(SessionId, BranchId)` onto a freshly allocated
//! [`BranchId`] so exploratory questions stay isolated from the main conversation transcript,
//! supports focus switching (`focus` / `blur`), folding, and concluding with a compact
//! [`TangentSummaryCard`] breadcrumb.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    str::FromStr,
    sync::{Arc, Mutex},
};

use oms_contracts::{BranchId, SessionId, TurnId};
use oms_sdk::Clock;
use serde::{Deserialize, Serialize};

use crate::{
    address::serde_as_text,
    hub::{
        HubError, MAX_TRANSCRIPT_ENTRY_BYTES, TranscriptEntry, TranscriptRole, strip_command_prefix,
    },
    runtime::lock,
    structured::{sanitize_and_redact, sanitize_and_redact_label},
    text::{Body, Label},
};

/// Maximum concurrent active tangent side-conversations managed at once (`CS-37`).
pub const MAX_TANGENTS: usize = 64;
/// Maximum concluded/abandoned tangents retained for read-only lookup before evicting oldest (`CS-37`).
pub const MAX_CLOSED_TANGENTS: usize = 64;
/// Maximum retained messages per tangent side-conversation (`CS-37`).
pub const MAX_TANGENT_MESSAGES: usize = 256;
/// Preview tail character bound on concluded tangent summary cards.
pub const TANGENT_PREVIEW_CHARS: usize = 320;
const MAX_TANGENT_ID_BYTES: usize = 64;

/// Validated typed identifier for a `/tan` tangent side-conversation (`tan-<seq>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TangentId(String);

impl TangentId {
    /// Validate and parse a [`TangentId`].
    pub fn parse(raw: &str) -> Result<Self, HubError> {
        if raw.is_empty() || raw.len() > MAX_TANGENT_ID_BYTES {
            return Err(HubError::invalid(
                "tangent_id",
                format!("must be 1..={MAX_TANGENT_ID_BYTES} bytes"),
            ));
        }
        if !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(HubError::invalid(
                "tangent_id",
                "must contain only ASCII letters, digits, `-`, or `_`",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the underlying identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TangentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TangentId {
    type Err = HubError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

serde_as_text!(TangentId);

/// Lifecycle state of a tangent side-conversation branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TangentStatus {
    /// Open and accepting side-conversation messages.
    Active,
    /// Concluded with a summary card breadcrumb.
    Concluded,
    /// Abandoned/closed without promoting a summary.
    Abandoned,
}

/// Parameters for opening a new `/tan` side-conversation branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TangentOpenRequest {
    pub parent_session_id: SessionId,
    pub parent_branch_id: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_turn_id: Option<TurnId>,
    pub topic: Label,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_prompt: Option<Body>,
}

/// Immutable snapshot of one tangent side-conversation branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TangentSnapshot {
    pub id: TangentId,
    pub parent_session_id: SessionId,
    pub parent_branch_id: BranchId,
    /// Distinct forked branch ID allocated for this side-conversation.
    pub branch_id: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_turn_id: Option<TurnId>,
    pub topic: Label,
    pub status: TangentStatus,
    pub folded: bool,
    pub focused: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub messages: Vec<TranscriptEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Compact display-only breadcrumb produced when a tangent concludes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TangentSummaryCard {
    pub tangent_id: TangentId,
    pub branch_id: BranchId,
    pub topic: Label,
    pub summary: String,
    pub message_count: usize,
    pub preview: String,
}

/// Parsed `/tan` slash-command operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TangentCommand {
    Open {
        prompt: Body,
    },
    List,
    Focus {
        id: TangentId,
    },
    Blur,
    Fold {
        id: TangentId,
    },
    Expand {
        id: TangentId,
    },
    Conclude {
        id: TangentId,
        summary: Option<String>,
    },
    Abandon {
        id: TangentId,
    },
}

impl TangentCommand {
    /// Parse a `/tan` command line (with or without leading `/tan`).
    pub fn parse(input: &str) -> Result<Self, HubError> {
        let rest = strip_command_prefix(input, "tan")?;
        if rest.is_empty() || rest.eq_ignore_ascii_case("list") {
            return Ok(Self::List);
        }
        let mut parts = rest.splitn(2, char::is_whitespace);
        let first = parts.next().unwrap_or_default();
        let tail = parts.next().map_or("", str::trim);
        match first.to_ascii_lowercase().as_str() {
            "focus" => Ok(Self::Focus {
                id: TangentId::parse(tail)?,
            }),
            "blur" | "back" | "main" => {
                if !tail.is_empty() {
                    return Err(HubError::invalid(
                        "tan blur",
                        "unexpected trailing arguments",
                    ));
                }
                Ok(Self::Blur)
            }
            "fold" => Ok(Self::Fold {
                id: TangentId::parse(tail)?,
            }),
            "expand" => Ok(Self::Expand {
                id: TangentId::parse(tail)?,
            }),
            "conclude" => {
                let mut sub = tail.splitn(2, char::is_whitespace);
                let id_raw = sub.next().unwrap_or_default();
                let summary = sub
                    .next()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(|text| sanitize_and_redact(text, MAX_TRANSCRIPT_ENTRY_BYTES));
                Ok(Self::Conclude {
                    id: TangentId::parse(id_raw)?,
                    summary,
                })
            }
            "close" | "abandon" => Ok(Self::Abandon {
                id: TangentId::parse(tail)?,
            }),
            _ => {
                let prompt = rest
                    .parse::<Body>()
                    .map_err(|error| HubError::invalid("tangent prompt", error.to_string()))?;
                Ok(Self::Open { prompt })
            }
        }
    }
}

struct StoredTangent {
    id: TangentId,
    parent_session_id: SessionId,
    parent_branch_id: BranchId,
    branch_id: BranchId,
    anchor_turn_id: Option<TurnId>,
    topic: Label,
    status: TangentStatus,
    folded: bool,
    created_at_ms: u64,
    updated_at_ms: u64,
    next_seq: u64,
    messages: VecDeque<TranscriptEntry>,
    summary: Option<String>,
}

impl StoredTangent {
    fn snapshot(&self, focused_id: Option<&TangentId>) -> TangentSnapshot {
        TangentSnapshot {
            id: self.id.clone(),
            parent_session_id: self.parent_session_id,
            parent_branch_id: self.parent_branch_id,
            branch_id: self.branch_id,
            anchor_turn_id: self.anchor_turn_id,
            topic: self.topic.clone(),
            status: self.status,
            folded: self.folded,
            focused: focused_id == Some(&self.id),
            created_at_ms: self.created_at_ms,
            updated_at_ms: self.updated_at_ms,
            messages: self.messages.iter().cloned().collect(),
            summary: self.summary.clone(),
        }
    }
}

struct TangentState {
    next_seq: u64,
    next_branch: BranchId,
    focused: Option<TangentId>,
    tangents: BTreeMap<TangentId, StoredTangent>,
    closed_order: VecDeque<TangentId>,
}

impl TangentState {
    fn evict_closed_to(&mut self, max_closed: usize) {
        while self.closed_order.len() > max_closed {
            let Some(evict_id) = self.closed_order.pop_front() else {
                break;
            };
            if self.focused.as_ref() == Some(&evict_id) {
                self.focused = None;
            }
            self.tangents.remove(&evict_id);
        }
    }
}

/// Manages `/tan` side-conversation branches forked cleanly off a parent session branch.
#[derive(Clone)]
pub struct TangentManager {
    clock: Arc<dyn Clock>,
    state: Arc<Mutex<TangentState>>,
}

impl fmt::Debug for TangentManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock(&self.state);
        f.debug_struct("TangentManager")
            .field("tangents", &guard.tangents.len())
            .field("focused", &guard.focused)
            .finish_non_exhaustive()
    }
}

impl TangentManager {
    /// Create a new [`TangentManager`].
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            state: Arc::new(Mutex::new(TangentState {
                next_seq: 1,
                next_branch: BranchId::new(10_000),
                focused: None,
                tangents: BTreeMap::new(),
                closed_order: VecDeque::new(),
            })),
        }
    }

    /// Open and focus a new `/tan` side-conversation branch forked from `req.parent_branch_id`.
    pub fn open(&self, req: TangentOpenRequest) -> Result<TangentSnapshot, HubError> {
        let now_ms = self.clock.now_unix_ms();
        let mut guard = lock(&self.state);
        let active_count = guard
            .tangents
            .values()
            .filter(|item| item.status == TangentStatus::Active)
            .count();
        if active_count >= MAX_TANGENTS {
            return Err(HubError::LimitReached {
                what: "active tangents",
                limit: MAX_TANGENTS,
            });
        }
        let max_total = MAX_TANGENTS.saturating_add(MAX_CLOSED_TANGENTS);
        while guard.tangents.len() >= max_total {
            let Some(evict_id) = guard.closed_order.pop_front() else {
                break;
            };
            if guard.focused.as_ref() == Some(&evict_id) {
                guard.focused = None;
            }
            guard.tangents.remove(&evict_id);
        }
        let seq = guard.next_seq;
        guard.next_seq = guard
            .next_seq
            .checked_add(1)
            .ok_or(HubError::IdOverflow("tangent_id"))?;
        let mut branch_id = guard
            .next_branch
            .checked_next()
            .map_err(|_| HubError::IdOverflow("tangent_branch_id"))?;
        if branch_id == req.parent_branch_id {
            branch_id = branch_id
                .checked_next()
                .map_err(|_| HubError::IdOverflow("tangent_branch_id"))?;
        }
        guard.next_branch = branch_id;

        let id = TangentId(format!("tan-{seq}"));
        let mut messages = VecDeque::new();
        let mut next_seq = 1_u64;
        if let Some(prompt) = req.initial_prompt {
            messages.push_back(TranscriptEntry {
                seq: 1,
                timestamp_ms: now_ms,
                role: TranscriptRole::User,
                content: sanitize_and_redact(prompt.as_str(), MAX_TRANSCRIPT_ENTRY_BYTES),
            });
            next_seq = 2;
        }
        let sanitized_topic = sanitize_and_redact_label(&req.topic);
        let topic = if sanitized_topic.is_empty() {
            Label::shortened(&format!("tangent {seq}"))
        } else {
            sanitized_topic
        };
        let stored = StoredTangent {
            id: id.clone(),
            parent_session_id: req.parent_session_id,
            parent_branch_id: req.parent_branch_id,
            branch_id,
            anchor_turn_id: req.anchor_turn_id,
            topic,
            status: TangentStatus::Active,
            folded: false,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            next_seq,
            messages,
            summary: None,
        };
        guard.focused = Some(id.clone());
        let snap = stored.snapshot(guard.focused.as_ref());
        guard.tangents.insert(id, stored);
        Ok(snap)
    }

    /// Point composer focus at tangent `id`.
    pub fn focus(&self, id: &TangentId) -> Result<TangentSnapshot, HubError> {
        let mut guard = lock(&self.state);
        if !guard.tangents.contains_key(id) {
            return Err(HubError::NotFound {
                what: "tangent",
                name: id.to_string(),
            });
        }
        guard.focused = Some(id.clone());
        let focused = guard.focused.clone();
        let stored = guard.tangents.get(id).ok_or_else(|| HubError::NotFound {
            what: "tangent",
            name: id.to_string(),
        })?;
        Ok(stored.snapshot(focused.as_ref()))
    }

    /// Return composer focus back to the main session (`Esc` / `/tan back`).
    pub fn blur(&self) -> Option<TangentId> {
        lock(&self.state).focused.take()
    }

    /// Currently focused tangent ID, if any.
    pub fn focused(&self) -> Option<TangentId> {
        lock(&self.state).focused.clone()
    }

    /// Append a sanitized, redacted message to an active tangent branch (isolated from parent).
    pub fn append_message(
        &self,
        id: &TangentId,
        role: TranscriptRole,
        content: &str,
    ) -> Result<TranscriptEntry, HubError> {
        let now_ms = self.clock.now_unix_ms();
        let cleaned = sanitize_and_redact(content, MAX_TRANSCRIPT_ENTRY_BYTES);
        let mut guard = lock(&self.state);
        let stored = guard
            .tangents
            .get_mut(id)
            .ok_or_else(|| HubError::NotFound {
                what: "tangent",
                name: id.to_string(),
            })?;
        if stored.status != TangentStatus::Active {
            return Err(HubError::Closed {
                what: "tangent",
                name: id.to_string(),
            });
        }
        let seq = stored.next_seq;
        stored.next_seq = stored.next_seq.saturating_add(1);
        stored.updated_at_ms = now_ms;
        let entry = TranscriptEntry {
            seq,
            timestamp_ms: now_ms,
            role,
            content: cleaned,
        };
        if stored.messages.len() >= MAX_TANGENT_MESSAGES {
            stored.messages.pop_front();
        }
        stored.messages.push_back(entry.clone());
        Ok(entry)
    }

    /// Toggle whether a tangent card is folded in the UI.
    pub fn set_folded(&self, id: &TangentId, folded: bool) -> Result<TangentSnapshot, HubError> {
        let mut guard = lock(&self.state);
        let focused = guard.focused.clone();
        let stored = guard
            .tangents
            .get_mut(id)
            .ok_or_else(|| HubError::NotFound {
                what: "tangent",
                name: id.to_string(),
            })?;
        stored.folded = folded;
        Ok(stored.snapshot(focused.as_ref()))
    }

    /// Conclude an active tangent and emit a display-only [`TangentSummaryCard`] breadcrumb.
    pub fn conclude(
        &self,
        id: &TangentId,
        summary: Option<&str>,
    ) -> Result<TangentSummaryCard, HubError> {
        let now_ms = self.clock.now_unix_ms();
        let mut guard = lock(&self.state);
        let stored = guard
            .tangents
            .get_mut(id)
            .ok_or_else(|| HubError::NotFound {
                what: "tangent",
                name: id.to_string(),
            })?;
        if stored.status != TangentStatus::Active {
            return Err(HubError::Closed {
                what: "tangent",
                name: id.to_string(),
            });
        }
        let resolved_summary = summary
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(|text| sanitize_and_redact(text, MAX_TRANSCRIPT_ENTRY_BYTES))
            .or_else(|| stored.messages.back().map(|last| last.content.clone()))
            .unwrap_or_else(|| format!("Concluded tangent `{}`.", stored.topic));
        let preview = build_preview(&resolved_summary);
        stored.status = TangentStatus::Concluded;
        stored.updated_at_ms = now_ms;
        stored.summary = Some(resolved_summary.clone());
        let card = TangentSummaryCard {
            tangent_id: stored.id.clone(),
            branch_id: stored.branch_id,
            topic: stored.topic.clone(),
            summary: resolved_summary,
            message_count: stored.messages.len(),
            preview,
        };
        if guard.focused.as_ref() == Some(id) {
            guard.focused = None;
        }
        guard.closed_order.push_back(id.clone());
        guard.evict_closed_to(MAX_CLOSED_TANGENTS);
        Ok(card)
    }

    /// Abandon an active tangent without promoting a summary card.
    pub fn abandon(&self, id: &TangentId) -> Result<TangentSnapshot, HubError> {
        let now_ms = self.clock.now_unix_ms();
        let mut guard = lock(&self.state);
        let stored = guard
            .tangents
            .get_mut(id)
            .ok_or_else(|| HubError::NotFound {
                what: "tangent",
                name: id.to_string(),
            })?;
        if stored.status != TangentStatus::Active {
            return Err(HubError::Closed {
                what: "tangent",
                name: id.to_string(),
            });
        }
        stored.status = TangentStatus::Abandoned;
        stored.updated_at_ms = now_ms;
        if guard.focused.as_ref() == Some(id) {
            guard.focused = None;
        }
        guard.closed_order.push_back(id.clone());
        guard.evict_closed_to(MAX_CLOSED_TANGENTS);
        let focused = guard.focused.clone();
        let snap = guard
            .tangents
            .get(id)
            .map(|item| item.snapshot(focused.as_ref()))
            .ok_or_else(|| HubError::NotFound {
                what: "tangent",
                name: id.to_string(),
            })?;
        Ok(snap)
    }

    /// Look up one tangent snapshot.
    pub fn get(&self, id: &TangentId) -> Option<TangentSnapshot> {
        let guard = lock(&self.state);
        let focused = guard.focused.as_ref();
        guard.tangents.get(id).map(|item| item.snapshot(focused))
    }

    /// List all tracked tangents in deterministic ID order.
    pub fn list(&self) -> Vec<TangentSnapshot> {
        let guard = lock(&self.state);
        let focused = guard.focused.as_ref();
        guard
            .tangents
            .values()
            .map(|item| item.snapshot(focused))
            .collect()
    }
}

fn build_preview(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = flat.chars();
    let kept: String = chars.by_ref().take(TANGENT_PREVIEW_CHARS).collect();
    if chars.next().is_some() {
        format!("{kept}…")
    } else {
        kept
    }
}
