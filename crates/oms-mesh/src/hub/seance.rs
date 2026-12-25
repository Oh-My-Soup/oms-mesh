//! `/seance` read-only follow-up inspection of completed (or parked) subagent sessions.
//!
//! Re-opens a completed subagent's persisted manifest and transcript snapshot onto a fresh,
//! strictly read-only inspection [`BranchId`] without mutating the original subagent's state,
//! transcript, or final output.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    str::FromStr,
    sync::{Arc, Mutex},
};

use oms_contracts::{BranchId, SessionId};
use oms_sdk::Clock;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    address::{MemberId, serde_as_text},
    hub::{HubError, TranscriptEntry, TranscriptRole, strip_command_prefix},
    lifecycle::{SubagentLifecycleManager, SubagentLifecycleState, SubagentManifest},
    runtime::lock,
    structured::{sanitize_and_redact, sanitize_and_redact_json_value, sanitize_and_redact_label},
    text::Label,
};

/// Maximum concurrent open `/seance` sessions managed at once (`CS-37`).
pub const MAX_ACTIVE_SEANCES: usize = 64;
/// Maximum closed `/seance` sessions retained for read-only lookup before evicting oldest (`CS-37`).
pub const MAX_CLOSED_SEANCES: usize = 64;
/// Maximum follow-up Q&A exchanges recorded per `/seance` session (`CS-37`).
pub const MAX_SEANCE_EXCHANGES: usize = 64;
/// Maximum UTF-8 bytes retained per question or answer (`CS-37`).
pub const MAX_SEANCE_TEXT_BYTES: usize = 16 * 1024;
const MAX_SEANCE_ID_BYTES: usize = 64;

/// Validated typed identifier for a `/seance` inspection session (`seance-<seq>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeanceId(String);

impl SeanceId {
    /// Validate and parse a [`SeanceId`].
    pub fn parse(raw: &str) -> Result<Self, HubError> {
        if raw.is_empty() || raw.len() > MAX_SEANCE_ID_BYTES {
            return Err(HubError::invalid(
                "seance_id",
                format!("must be 1..={MAX_SEANCE_ID_BYTES} bytes"),
            ));
        }
        if !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(HubError::invalid(
                "seance_id",
                "must contain only ASCII letters, digits, `-`, or `_`",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the underlying identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SeanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SeanceId {
    type Err = HubError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

serde_as_text!(SeanceId);

/// One follow-up Q&A exchange recorded inside an open [`SeanceSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeanceExchange {
    pub index: u32,
    pub timestamp_ms: u64,
    pub question: String,
    pub answer: String,
}

/// Read-only inspection session re-opening a completed subagent's transcript and output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeanceSession {
    pub seance_id: SeanceId,
    pub source_agent_id: MemberId,
    pub source_session_id: SessionId,
    /// Freshly allocated read-only inspection branch distinct from the source branch.
    pub inspection_branch_id: BranchId,
    /// Effective model selector used for inspection follow-ups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Label>,
    /// Always `true`: seance sessions are strictly read-only (`R13`).
    pub read_only: bool,
    pub opened_at_ms: u64,
    /// Immutable copy of the completed subagent's final output, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_final_output: Option<Value>,
    /// Immutable snapshot of the source subagent's persisted transcript tail.
    pub source_transcript: Vec<TranscriptEntry>,
    /// Follow-up inspection exchanges recorded during this seance.
    pub exchanges: Vec<SeanceExchange>,
    pub closed: bool,
}

/// Parsed `/seance` slash-command operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeanceCommand {
    List,
    Open {
        agent_id: MemberId,
        model: Option<Label>,
        initial_question: Option<String>,
    },
    Ask {
        seance_id: SeanceId,
        question: String,
    },
    Close {
        seance_id: SeanceId,
    },
}

impl SeanceCommand {
    /// Parse a `/seance` command line (with or without leading `/seance`).
    pub fn parse(input: &str) -> Result<Self, HubError> {
        let rest = strip_command_prefix(input, "seance")?;
        if rest.is_empty() || rest.eq_ignore_ascii_case("list") {
            return Ok(Self::List);
        }
        let mut parts = rest.splitn(2, char::is_whitespace);
        let first = parts.next().unwrap_or_default();
        let tail = parts.next().map_or("", str::trim);
        match first.to_ascii_lowercase().as_str() {
            "open" => parse_open(tail),
            "ask" => {
                let mut ask_parts = tail.splitn(2, char::is_whitespace);
                let Some(raw_id) = ask_parts.next().filter(|seg| !seg.is_empty()) else {
                    return Err(HubError::invalid(
                        "seance ask",
                        "expected `<seance_id> <question>`",
                    ));
                };
                let Some(question) = ask_parts
                    .next()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                else {
                    return Err(HubError::invalid(
                        "seance ask",
                        "expected a non-empty follow-up question",
                    ));
                };
                Ok(Self::Ask {
                    seance_id: SeanceId::parse(raw_id)?,
                    question: sanitize_and_redact(question, MAX_SEANCE_TEXT_BYTES),
                })
            }
            "close" => {
                if tail.is_empty() || tail.split_whitespace().count() != 1 {
                    return Err(HubError::invalid("seance close", "expected `<seance_id>`"));
                }
                Ok(Self::Close {
                    seance_id: SeanceId::parse(tail)?,
                })
            }
            // Shorthand: `/seance <agent_id> [--model <m>] [question...]`
            _ => parse_open(rest),
        }
    }
}

fn parse_open(args: &str) -> Result<SeanceCommand, HubError> {
    let mut tokens = args.split_whitespace();
    let Some(raw_agent) = tokens.next() else {
        return Err(HubError::invalid("seance open", "expected `<agent_id>`"));
    };
    let agent_id = raw_agent
        .parse::<MemberId>()
        .map_err(|error| HubError::invalid("agent_id", error.to_string()))?;
    let mut model = None;
    let mut question_words = Vec::new();
    while let Some(tok) = tokens.next() {
        if tok == "--model" && model.is_none() && question_words.is_empty() {
            let Some(model_val) = tokens.next() else {
                return Err(HubError::invalid(
                    "model",
                    "`--model` requires a model selector",
                ));
            };
            let parsed_model = model_val
                .parse::<Label>()
                .map_err(|error| HubError::invalid("model", error.to_string()))?;
            model = Some(sanitize_and_redact_label(&parsed_model));
        } else {
            question_words.push(tok);
        }
    }
    let initial_question = if question_words.is_empty() {
        None
    } else {
        Some(sanitize_and_redact(
            &question_words.join(" "),
            MAX_SEANCE_TEXT_BYTES,
        ))
    };
    Ok(SeanceCommand::Open {
        agent_id,
        model,
        initial_question,
    })
}

struct SeanceState {
    next_seq: u64,
    next_branch: BranchId,
    sessions: BTreeMap<SeanceId, SeanceSession>,
    closed_order: VecDeque<SeanceId>,
}

/// Manages read-only `/seance` follow-up inspection sessions for completed subagents.
#[derive(Clone)]
pub struct SeanceManager {
    clock: Arc<dyn Clock>,
    state: Arc<Mutex<SeanceState>>,
}

impl fmt::Debug for SeanceManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock(&self.state);
        f.debug_struct("SeanceManager")
            .field("sessions", &guard.sessions.len())
            .finish_non_exhaustive()
    }
}

impl SeanceManager {
    /// Create a new [`SeanceManager`].
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            state: Arc::new(Mutex::new(SeanceState {
                next_seq: 1,
                next_branch: BranchId::new(1_000),
                sessions: BTreeMap::new(),
                closed_order: VecDeque::new(),
            })),
        }
    }

    /// Open a read-only `/seance` session for `agent_id` resolved through
    /// [`SubagentLifecycleManager`] (memory or persisted manifest store).
    pub fn open_from_lifecycle(
        &self,
        lifecycle: &SubagentLifecycleManager,
        agent_id: &MemberId,
        model_override: Option<Label>,
    ) -> Result<SeanceSession, HubError> {
        let manifest = lifecycle.get(agent_id).ok_or_else(|| HubError::NotFound {
            what: "subagent",
            name: agent_id.to_string(),
        })?;
        self.open_from_manifest(&manifest, model_override)
    }

    /// Open a read-only `/seance` inspection session directly from a persisted
    /// [`SubagentManifest`] (supports cold inspection across process restarts).
    ///
    /// Accepts `Completed` or `ParkedIdle` manifests; fails closed on still-active (`Running`,
    /// `Idle`, `Revived`) or tombstoned `Killed` manifests (`CS-34`).
    pub fn open_from_manifest(
        &self,
        manifest: &SubagentManifest,
        model_override: Option<Label>,
    ) -> Result<SeanceSession, HubError> {
        if manifest.tombstoned || manifest.state == SubagentLifecycleState::Killed {
            return Err(HubError::InvalidState {
                agent_id: manifest.agent_id.clone(),
                state: SubagentLifecycleState::Killed,
                action: "seance",
            });
        }
        if !matches!(
            manifest.state,
            SubagentLifecycleState::Completed | SubagentLifecycleState::ParkedIdle
        ) {
            return Err(HubError::InvalidState {
                agent_id: manifest.agent_id.clone(),
                state: manifest.state,
                action: "seance",
            });
        }

        let now_ms = self.clock.now_unix_ms();
        let source_transcript: Vec<TranscriptEntry> = manifest
            .transcript_tail
            .iter()
            .map(|rec| TranscriptEntry {
                seq: rec.seq,
                timestamp_ms: rec.timestamp_ms,
                role: rec
                    .role
                    .parse::<TranscriptRole>()
                    .unwrap_or(TranscriptRole::System),
                content: sanitize_and_redact(&rec.content, MAX_SEANCE_TEXT_BYTES),
            })
            .collect();

        let mut guard = lock(&self.state);
        let active_count = guard.sessions.values().filter(|sess| !sess.closed).count();
        if active_count >= MAX_ACTIVE_SEANCES {
            return Err(HubError::LimitReached {
                what: "active seance sessions",
                limit: MAX_ACTIVE_SEANCES,
            });
        }
        let max_total = MAX_ACTIVE_SEANCES.saturating_add(MAX_CLOSED_SEANCES);
        while guard.sessions.len() >= max_total {
            let Some(evict_id) = guard.closed_order.pop_front() else {
                break;
            };
            guard.sessions.remove(&evict_id);
        }
        let seq = guard.next_seq;
        guard.next_seq = guard
            .next_seq
            .checked_add(1)
            .ok_or(HubError::IdOverflow("seance_id"))?;
        let mut branch_id = guard
            .next_branch
            .checked_next()
            .map_err(|_| HubError::IdOverflow("inspection_branch_id"))?;
        if branch_id == manifest.branch_id {
            branch_id = branch_id
                .checked_next()
                .map_err(|_| HubError::IdOverflow("inspection_branch_id"))?;
        }
        guard.next_branch = branch_id;

        let seance_id = SeanceId(format!("seance-{seq}"));
        let effective_model = model_override
            .or_else(|| manifest.model.clone())
            .as_ref()
            .map(sanitize_and_redact_label);
        let source_final_output = manifest.final_output.clone().map(|mut value| {
            sanitize_and_redact_json_value(&mut value, MAX_SEANCE_TEXT_BYTES);
            value
        });
        let session = SeanceSession {
            seance_id: seance_id.clone(),
            source_agent_id: manifest.agent_id.clone(),
            source_session_id: manifest.root_session_id,
            inspection_branch_id: branch_id,
            model: effective_model,
            read_only: true,
            opened_at_ms: now_ms,
            source_final_output,
            source_transcript,
            exchanges: Vec::new(),
            closed: false,
        };
        guard.sessions.insert(seance_id, session.clone());
        Ok(session)
    }

    /// Record a follow-up question and answer inside an open [`SeanceSession`].
    pub fn record_exchange(
        &self,
        seance_id: &SeanceId,
        question: &str,
        answer: &str,
    ) -> Result<SeanceExchange, HubError> {
        let trimmed_q = question.trim();
        if trimmed_q.is_empty() {
            return Err(HubError::invalid(
                "question",
                "follow-up question must not be empty",
            ));
        }
        let now_ms = self.clock.now_unix_ms();
        let mut guard = lock(&self.state);
        let session = guard
            .sessions
            .get_mut(seance_id)
            .ok_or_else(|| HubError::NotFound {
                what: "seance session",
                name: seance_id.to_string(),
            })?;
        if session.closed {
            return Err(HubError::Closed {
                what: "seance session",
                name: seance_id.to_string(),
            });
        }
        if session.exchanges.len() >= MAX_SEANCE_EXCHANGES {
            return Err(HubError::LimitReached {
                what: "seance exchanges",
                limit: MAX_SEANCE_EXCHANGES,
            });
        }
        let next_idx = u32::try_from(session.exchanges.len().saturating_add(1))
            .map_err(|_| HubError::IdOverflow("seance_exchange"))?;
        let exchange = SeanceExchange {
            index: next_idx,
            timestamp_ms: now_ms,
            question: sanitize_and_redact(trimmed_q, MAX_SEANCE_TEXT_BYTES),
            answer: sanitize_and_redact(answer.trim(), MAX_SEANCE_TEXT_BYTES),
        };
        session.exchanges.push(exchange.clone());
        Ok(exchange)
    }

    /// Close an open [`SeanceSession`], keeping up to [`MAX_CLOSED_SEANCES`] recently closed
    /// sessions readable and evicting the oldest closed session when over capacity (`CS-37`).
    pub fn close(&self, seance_id: &SeanceId) -> Result<SeanceSession, HubError> {
        let mut guard = lock(&self.state);
        let (was_closed, snapshot) = {
            let session = guard
                .sessions
                .get_mut(seance_id)
                .ok_or_else(|| HubError::NotFound {
                    what: "seance session",
                    name: seance_id.to_string(),
                })?;
            let was_closed = session.closed;
            session.closed = true;
            (was_closed, session.clone())
        };
        if !was_closed {
            guard.closed_order.push_back(seance_id.clone());
            while guard.closed_order.len() > MAX_CLOSED_SEANCES {
                let Some(evict_id) = guard.closed_order.pop_front() else {
                    break;
                };
                guard.sessions.remove(&evict_id);
            }
        }
        Ok(snapshot)
    }

    /// Look up one [`SeanceSession`] by [`SeanceId`].
    pub fn get(&self, seance_id: &SeanceId) -> Option<SeanceSession> {
        lock(&self.state).sessions.get(seance_id).cloned()
    }

    /// List all tracked [`SeanceSession`]s in deterministic ID order.
    pub fn list(&self) -> Vec<SeanceSession> {
        lock(&self.state).sessions.values().cloned().collect()
    }
}
