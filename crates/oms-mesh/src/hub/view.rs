//! `/hub` live subagent transcript focus registry ([`AgentHubView`]).
//!
//! Tracks active, parked, completed, and killed subagents alongside bounded ring-buffered
//! transcript snapshots, supports focus switching across subagents (and returning to `main`),
//! and broadcasts real-time [`HubEvent`] notifications to subscribers.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    sync::{Arc, Mutex},
};

use oms_sdk::Clock;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::{
    address::MemberId,
    hub::{HubError, TranscriptEntry, TranscriptRole, TranscriptSnapshot, strip_command_prefix},
    lifecycle::{SubagentLifecycleManager, SubagentLifecycleState, SubagentManifest},
    profiles::AgentProfileName,
    runtime::lock,
    structured::{sanitize_and_redact, sanitize_and_redact_label},
    text::Label,
};

/// Maximum number of subagents retained in one [`AgentHubView`] (`CS-37`).
pub const MAX_HUB_AGENTS: usize = 512;
/// Default ring-buffer capacity (entries per subagent).
pub const DEFAULT_RING_CAPACITY: usize = 256;
/// Hard ceiling on ring-buffer capacity per subagent (`CS-37`).
pub const MAX_RING_CAPACITY: usize = 2_048;
/// Maximum UTF-8 bytes stored per transcript entry (`CS-37`).
pub const MAX_TRANSCRIPT_ENTRY_BYTES: usize = 8 * 1024;
const HUB_EVENT_BACKLOG: usize = 512;

/// Filter controlling which subagents [`AgentHubView::list`] returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubFilter {
    #[default]
    All,
    /// `Running`, `Idle`, or `Revived`.
    Active,
    /// `ParkedIdle`.
    Parked,
    /// Active plus parked (`Running`, `Idle`, `Revived`, `ParkedIdle`).
    ActiveAndParked,
    /// `Completed`.
    Completed,
    /// `Killed`.
    Killed,
}

impl HubFilter {
    fn matches(self, state: SubagentLifecycleState) -> bool {
        match self {
            Self::All => true,
            Self::Active => state.is_active(),
            Self::Parked => state.is_parked(),
            Self::ActiveAndParked => state.is_active() || state.is_parked(),
            Self::Completed => state == SubagentLifecycleState::Completed,
            Self::Killed => state == SubagentLifecycleState::Killed,
        }
    }
}

/// Summary row representing a subagent inside [`AgentHubView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubAgentSummary {
    pub agent_id: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<AgentProfileName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Label>,
    pub state: SubagentLifecycleState,
    pub read_only: bool,
    pub task_summary: Label,
    pub updated_at_ms: u64,
    pub revival_count: u32,
    pub transcript_len: usize,
    pub dropped_entries: u64,
}

impl HubAgentSummary {
    /// Construct a [`HubAgentSummary`] directly from a [`SubagentManifest`].
    pub fn from_manifest(manifest: &SubagentManifest) -> Self {
        Self {
            agent_id: manifest.agent_id.clone(),
            parent_id: manifest.parent_id.clone(),
            profile: manifest.profile.clone(),
            model: manifest.model.as_ref().map(sanitize_and_redact_label),
            state: manifest.state,
            read_only: manifest.read_only,
            task_summary: sanitize_and_redact_label(&manifest.task_summary),
            updated_at_ms: manifest.updated_at_ms,
            revival_count: manifest.revival_count,
            transcript_len: manifest.transcript_tail.len(),
            dropped_entries: 0,
        }
    }
}

/// Combined summary and ring-buffered transcript returned when focusing an agent in `/hub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusedAgentSnapshot {
    pub agent: HubAgentSummary,
    pub transcript: TranscriptSnapshot,
}

/// Live events emitted by [`AgentHubView::subscribe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HubEvent {
    AgentUpserted(HubAgentSummary),
    StateChanged {
        agent_id: MemberId,
        from: SubagentLifecycleState,
        to: SubagentLifecycleState,
    },
    TranscriptAppended {
        agent_id: MemberId,
        entry: TranscriptEntry,
    },
    FocusChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<MemberId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current: Option<MemberId>,
    },
    AgentRemoved {
        agent_id: MemberId,
    },
}

/// Parsed `/hub` slash-command operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubCommand {
    List {
        filter: HubFilter,
    },
    Focus {
        agent_id: MemberId,
    },
    Unfocus,
    Transcript {
        agent_id: MemberId,
        limit: Option<usize>,
    },
    Revive {
        agent_id: MemberId,
    },
}

impl HubCommand {
    /// Parse a `/hub` command line (with or without leading `/hub`).
    pub fn parse(input: &str) -> Result<Self, HubError> {
        let rest = strip_command_prefix(input, "hub")?;
        if rest.is_empty() {
            return Ok(Self::List {
                filter: HubFilter::ActiveAndParked,
            });
        }
        let mut parts = rest.split_whitespace();
        let verb = parts.next().unwrap_or_default().to_ascii_lowercase();
        match verb.as_str() {
            "list" | "ls" => {
                let filter = match parts.next() {
                    None => HubFilter::ActiveAndParked,
                    Some(raw) => match raw.trim_start_matches("--").to_ascii_lowercase().as_str() {
                        "all" => HubFilter::All,
                        "active" => HubFilter::Active,
                        "parked" => HubFilter::Parked,
                        "active-parked" | "active_parked" => HubFilter::ActiveAndParked,
                        "completed" => HubFilter::Completed,
                        "killed" => HubFilter::Killed,
                        other => {
                            return Err(HubError::invalid(
                                "hub filter",
                                format!("unknown filter `{other}`"),
                            ));
                        }
                    },
                };
                if parts.next().is_some() {
                    return Err(HubError::invalid(
                        "hub command",
                        "unexpected trailing arguments after `list`",
                    ));
                }
                Ok(Self::List { filter })
            }
            "focus" => {
                let Some(raw_id) = parts.next() else {
                    return Err(HubError::invalid(
                        "hub focus",
                        "expected `<agent_id>` after `focus`",
                    ));
                };
                if parts.next().is_some() {
                    return Err(HubError::invalid(
                        "hub focus",
                        "unexpected trailing arguments",
                    ));
                }
                let agent_id = raw_id
                    .parse::<MemberId>()
                    .map_err(|error| HubError::invalid("agent_id", error.to_string()))?;
                Ok(Self::Focus { agent_id })
            }
            "unfocus" | "main" | "back" => {
                if parts.next().is_some() {
                    return Err(HubError::invalid(
                        "hub unfocus",
                        "unexpected trailing arguments",
                    ));
                }
                Ok(Self::Unfocus)
            }
            "transcript" | "logs" => {
                let Some(raw_id) = parts.next() else {
                    return Err(HubError::invalid(
                        "hub transcript",
                        "expected `<agent_id>` after `transcript`",
                    ));
                };
                let agent_id = raw_id
                    .parse::<MemberId>()
                    .map_err(|error| HubError::invalid("agent_id", error.to_string()))?;
                let limit = match parts.next() {
                    None => None,
                    Some("--limit") => {
                        let Some(val) = parts.next() else {
                            return Err(HubError::invalid(
                                "limit",
                                "`--limit` requires an integer value",
                            ));
                        };
                        Some(parse_positive_limit(val)?)
                    }
                    Some(val) => Some(parse_positive_limit(val)?),
                };
                if parts.next().is_some() {
                    return Err(HubError::invalid(
                        "hub transcript",
                        "unexpected trailing arguments",
                    ));
                }
                Ok(Self::Transcript { agent_id, limit })
            }
            "revive" => {
                let Some(raw_id) = parts.next() else {
                    return Err(HubError::invalid(
                        "hub revive",
                        "expected `<agent_id>` after `revive`",
                    ));
                };
                if parts.next().is_some() {
                    return Err(HubError::invalid(
                        "hub revive",
                        "unexpected trailing arguments",
                    ));
                }
                let agent_id = raw_id
                    .parse::<MemberId>()
                    .map_err(|error| HubError::invalid("agent_id", error.to_string()))?;
                Ok(Self::Revive { agent_id })
            }
            other => Err(HubError::invalid(
                "hub command",
                format!("unknown `/hub` subcommand `{other}`"),
            )),
        }
    }
}

fn parse_positive_limit(raw: &str) -> Result<usize, HubError> {
    let parsed: usize = raw
        .parse()
        .map_err(|_| HubError::invalid("limit", format!("invalid integer `{raw}`")))?;
    if parsed == 0 || parsed > MAX_RING_CAPACITY {
        return Err(HubError::invalid(
            "limit",
            format!("must be in 1..={MAX_RING_CAPACITY}"),
        ));
    }
    Ok(parsed)
}

struct HubAgentEntry {
    summary: HubAgentSummary,
    ring: VecDeque<TranscriptEntry>,
    next_seq: u64,
    total_seen: u64,
    dropped_entries: u64,
}

impl HubAgentEntry {
    fn snapshot(&self, limit: Option<usize>) -> TranscriptSnapshot {
        let count = limit.map_or(self.ring.len(), |lim| lim.min(self.ring.len()));
        let skip = self.ring.len().saturating_sub(count);
        let entries = self.ring.iter().skip(skip).cloned().collect();
        TranscriptSnapshot {
            agent_id: self.summary.agent_id.clone(),
            total_seen: self.total_seen,
            dropped_entries: self.dropped_entries,
            entries,
        }
    }

    fn summary_with_counts(&self) -> HubAgentSummary {
        let mut summary = self.summary.clone();
        summary.transcript_len = self.ring.len();
        summary.dropped_entries = self.dropped_entries;
        summary
    }
}

struct HubState {
    agents: BTreeMap<String, HubAgentEntry>,
    focused_key: Option<String>,
}

/// Live `/hub` subagent transcript focus registry.
#[derive(Clone)]
pub struct AgentHubView {
    clock: Arc<dyn Clock>,
    ring_capacity: usize,
    state: Arc<Mutex<HubState>>,
    events: broadcast::Sender<HubEvent>,
}

impl fmt::Debug for AgentHubView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock(&self.state);
        f.debug_struct("AgentHubView")
            .field("ring_capacity", &self.ring_capacity)
            .field("agents", &guard.agents.len())
            .field("focused", &guard.focused_key)
            .finish_non_exhaustive()
    }
}

impl AgentHubView {
    /// Create an [`AgentHubView`] with [`DEFAULT_RING_CAPACITY`] transcript entries per agent.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let (events, _) = broadcast::channel(HUB_EVENT_BACKLOG);
        Self {
            clock,
            ring_capacity: DEFAULT_RING_CAPACITY,
            state: Arc::new(Mutex::new(HubState {
                agents: BTreeMap::new(),
                focused_key: None,
            })),
            events,
        }
    }

    /// Create an [`AgentHubView`] with a custom bounded ring-buffer capacity (`1..=MAX_RING_CAPACITY`).
    pub fn with_ring_capacity(
        clock: Arc<dyn Clock>,
        ring_capacity: usize,
    ) -> Result<Self, HubError> {
        if ring_capacity == 0 || ring_capacity > MAX_RING_CAPACITY {
            return Err(HubError::invalid(
                "ring_capacity",
                format!("must be in 1..={MAX_RING_CAPACITY}"),
            ));
        }
        let (events, _) = broadcast::channel(HUB_EVENT_BACKLOG);
        Ok(Self {
            clock,
            ring_capacity,
            state: Arc::new(Mutex::new(HubState {
                agents: BTreeMap::new(),
                focused_key: None,
            })),
            events,
        })
    }

    /// Subscribe to live [`HubEvent`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<HubEvent> {
        self.events.subscribe()
    }

    /// Register or update a subagent summary row in the hub.
    pub fn upsert_agent(&self, mut summary: HubAgentSummary) -> Result<(), HubError> {
        summary.task_summary = sanitize_and_redact_label(&summary.task_summary);
        summary.model = summary.model.as_ref().map(sanitize_and_redact_label);
        let key = normalized_key(&summary.agent_id);
        let (state_change, emitted_summary) = {
            let mut guard = lock(&self.state);
            if let Some(existing) = guard.agents.get_mut(&key) {
                let prev_state = existing.summary.state;
                let new_state = summary.state;
                existing.summary = summary;
                let snap = existing.summary_with_counts();
                let changed = (prev_state != new_state).then_some((prev_state, new_state));
                (changed, snap)
            } else {
                if guard.agents.len() >= MAX_HUB_AGENTS {
                    return Err(HubError::LimitReached {
                        what: "hub agents",
                        limit: MAX_HUB_AGENTS,
                    });
                }
                let entry = HubAgentEntry {
                    summary,
                    ring: VecDeque::with_capacity(self.ring_capacity.min(64)),
                    next_seq: 1,
                    total_seen: 0,
                    dropped_entries: 0,
                };
                let snap = entry.summary_with_counts();
                guard.agents.insert(key, entry);
                (None, snap)
            }
        };

        if let Some((from, to)) = state_change {
            self.emit(HubEvent::StateChanged {
                agent_id: emitted_summary.agent_id.clone(),
                from,
                to,
            });
        }
        self.emit(HubEvent::AgentUpserted(emitted_summary));
        Ok(())
    }

    /// Synchronize all subagents and their persisted transcript tails from a
    /// [`SubagentLifecycleManager`].
    pub fn sync_from_lifecycle(
        &self,
        lifecycle: &SubagentLifecycleManager,
    ) -> Result<usize, HubError> {
        let manifests = lifecycle.list();
        let count = manifests.len();
        for manifest in manifests {
            let summary = HubAgentSummary::from_manifest(&manifest);
            self.upsert_agent(summary)?;
            let key = normalized_key(&manifest.agent_id);
            let mut guard = lock(&self.state);
            if let Some(entry) = guard.agents.get_mut(&key) {
                for rec in &manifest.transcript_tail {
                    if rec.seq < entry.next_seq {
                        continue;
                    }
                    let role = rec
                        .role
                        .parse::<TranscriptRole>()
                        .unwrap_or(TranscriptRole::System);
                    let item = TranscriptEntry {
                        seq: rec.seq,
                        timestamp_ms: rec.timestamp_ms,
                        role,
                        content: sanitize_and_redact(&rec.content, MAX_TRANSCRIPT_ENTRY_BYTES),
                    };
                    if entry.ring.len() >= self.ring_capacity {
                        entry.ring.pop_front();
                        entry.dropped_entries = entry.dropped_entries.saturating_add(1);
                    }
                    entry.ring.push_back(item);
                    entry.total_seen = entry.total_seen.saturating_add(1);
                    entry.next_seq = rec.seq.saturating_add(1);
                }
            }
        }
        Ok(count)
    }

    /// Update only the [`SubagentLifecycleState`] of an existing hub agent.
    pub fn update_state(
        &self,
        agent_id: &MemberId,
        state: SubagentLifecycleState,
    ) -> Result<(), HubError> {
        let key = normalized_key(agent_id);
        let now_ms = self.clock.now_unix_ms();
        let transition = {
            let mut guard = lock(&self.state);
            let entry = guard
                .agents
                .get_mut(&key)
                .ok_or_else(|| HubError::NotFound {
                    what: "hub agent",
                    name: agent_id.to_string(),
                })?;
            let from = entry.summary.state;
            entry.summary.state = state;
            entry.summary.updated_at_ms = now_ms;
            (entry.summary.agent_id.clone(), from, state)
        };
        if transition.1 != transition.2 {
            self.emit(HubEvent::StateChanged {
                agent_id: transition.0,
                from: transition.1,
                to: transition.2,
            });
        }
        Ok(())
    }

    /// Append a sanitized, redacted transcript entry to `agent_id`'s bounded ring buffer.
    pub fn append_transcript(
        &self,
        agent_id: &MemberId,
        role: TranscriptRole,
        content: &str,
    ) -> Result<TranscriptEntry, HubError> {
        let key = normalized_key(agent_id);
        let now_ms = self.clock.now_unix_ms();
        let cleaned = sanitize_and_redact(content, MAX_TRANSCRIPT_ENTRY_BYTES);
        let (canonical_id, entry_out) = {
            let mut guard = lock(&self.state);
            let entry = guard
                .agents
                .get_mut(&key)
                .ok_or_else(|| HubError::NotFound {
                    what: "hub agent",
                    name: agent_id.to_string(),
                })?;
            let seq = entry.next_seq;
            entry.next_seq = entry.next_seq.saturating_add(1);
            entry.total_seen = entry.total_seen.saturating_add(1);
            entry.summary.updated_at_ms = now_ms;
            let item = TranscriptEntry {
                seq,
                timestamp_ms: now_ms,
                role,
                content: cleaned,
            };
            if entry.ring.len() >= self.ring_capacity {
                entry.ring.pop_front();
                entry.dropped_entries = entry.dropped_entries.saturating_add(1);
            }
            entry.ring.push_back(item.clone());
            (entry.summary.agent_id.clone(), item)
        };

        self.emit(HubEvent::TranscriptAppended {
            agent_id: canonical_id,
            entry: entry_out.clone(),
        });
        Ok(entry_out)
    }

    /// Switch live focus to `agent_id` and return its current summary and transcript snapshot.
    pub fn focus(&self, agent_id: &MemberId) -> Result<FocusedAgentSnapshot, HubError> {
        let key = normalized_key(agent_id);
        let (previous, snapshot) = {
            let mut guard = lock(&self.state);
            let Some(entry) = guard.agents.get(&key) else {
                return Err(HubError::NotFound {
                    what: "hub agent",
                    name: agent_id.to_string(),
                });
            };
            let snap = FocusedAgentSnapshot {
                agent: entry.summary_with_counts(),
                transcript: entry.snapshot(None),
            };
            let previous = guard
                .focused_key
                .as_ref()
                .and_then(|prev_key| guard.agents.get(prev_key))
                .map(|prev| prev.summary.agent_id.clone());
            guard.focused_key = Some(key);
            (previous, snap)
        };

        if previous.as_ref() != Some(&snapshot.agent.agent_id) {
            self.emit(HubEvent::FocusChanged {
                previous,
                current: Some(snapshot.agent.agent_id.clone()),
            });
        }
        Ok(snapshot)
    }

    /// Clear subagent focus, returning to the main session. Returns the previously focused ID.
    pub fn unfocus(&self) -> Option<MemberId> {
        let previous = {
            let mut guard = lock(&self.state);
            let prev_key = guard.focused_key.take()?;
            guard
                .agents
                .get(&prev_key)
                .map(|entry| entry.summary.agent_id.clone())
        };
        if previous.is_some() {
            self.emit(HubEvent::FocusChanged {
                previous: previous.clone(),
                current: None,
            });
        }
        previous
    }

    /// Currently focused subagent ID, or `None` when viewing the main session.
    pub fn focused(&self) -> Option<MemberId> {
        let guard = lock(&self.state);
        let key = guard.focused_key.as_ref()?;
        guard
            .agents
            .get(key)
            .map(|entry| entry.summary.agent_id.clone())
    }

    /// Snapshot of the currently focused subagent and its ring-buffered transcript, if any.
    pub fn focused_snapshot(&self) -> Option<FocusedAgentSnapshot> {
        let guard = lock(&self.state);
        let key = guard.focused_key.as_ref()?;
        let entry = guard.agents.get(key)?;
        Some(FocusedAgentSnapshot {
            agent: entry.summary_with_counts(),
            transcript: entry.snapshot(None),
        })
    }

    /// List subagents matching `filter`, ordered deterministically by canonical ID.
    pub fn list(&self, filter: HubFilter) -> Vec<HubAgentSummary> {
        lock(&self.state)
            .agents
            .values()
            .filter(|entry| filter.matches(entry.summary.state))
            .map(HubAgentEntry::summary_with_counts)
            .collect()
    }

    /// Retrieve summary metadata for a single subagent.
    pub fn get(&self, agent_id: &MemberId) -> Option<HubAgentSummary> {
        let key = normalized_key(agent_id);
        lock(&self.state)
            .agents
            .get(&key)
            .map(HubAgentEntry::summary_with_counts)
    }

    /// Read the ring-buffered [`TranscriptSnapshot`] for `agent_id` (optionally limited to the
    /// newest `limit` entries).
    pub fn transcript_snapshot(
        &self,
        agent_id: &MemberId,
        limit: Option<usize>,
    ) -> Result<TranscriptSnapshot, HubError> {
        let key = normalized_key(agent_id);
        let guard = lock(&self.state);
        let entry = guard.agents.get(&key).ok_or_else(|| HubError::NotFound {
            what: "hub agent",
            name: agent_id.to_string(),
        })?;
        Ok(entry.snapshot(limit))
    }

    /// Remove an agent from the hub, automatically unfocusing it if it currently held focus.
    pub fn remove_agent(&self, agent_id: &MemberId) -> bool {
        let key = normalized_key(agent_id);
        let (removed_id, was_focused) = {
            let mut guard = lock(&self.state);
            let Some(removed) = guard.agents.remove(&key) else {
                return false;
            };
            let was_focused = guard.focused_key.as_deref() == Some(key.as_str());
            if was_focused {
                guard.focused_key = None;
            }
            (removed.summary.agent_id, was_focused)
        };
        if was_focused {
            self.emit(HubEvent::FocusChanged {
                previous: Some(removed_id.clone()),
                current: None,
            });
        }
        self.emit(HubEvent::AgentRemoved {
            agent_id: removed_id,
        });
        true
    }

    fn emit(&self, event: HubEvent) {
        if self.events.receiver_count() > 0 {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "all subscribers may have dropped since receiver_count check"
            )]
            let _ = self.events.send(event);
        }
    }
}

fn normalized_key(id: &MemberId) -> String {
    id.as_str().to_ascii_lowercase()
}
