//! Subagent lifecycle manager: TTL idle parking, live-idle capping, cross-restart cold revival,
//! and parent model/mode change isolation.

use std::{
    collections::BTreeMap,
    fmt,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{BranchId, RelativeResourcePath, SessionId};
use oms_sdk::Clock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

use crate::{
    address::MemberId,
    lifecycle::{
        LifecycleError, LifecycleEvent, ParentChangeReport, ParentSessionChange,
        PersistedTranscriptRecord, SUBAGENT_MANIFEST_SCHEMA_VERSION, SubagentLifecycleState,
        SubagentManifest, SubagentManifestStore,
    },
    profiles::AgentProfileName,
    runtime::lock,
    structured::{BudgetSnapshot, OutputSchemaSpec, StepProgress},
    text::Label,
};

/// Default idle TTL before an idle subagent is parked to disk (5 minutes).
pub const DEFAULT_IDLE_TTL_MS: u64 = 5 * 60 * 1_000;
/// Default cap on live idle subagents retained in memory before parking the longest-idle one.
pub const DEFAULT_MAX_LIVE_IDLE: usize = 8;
/// Hard cap on total managed subagents tracked by one [`SubagentLifecycleManager`] (`CS-37`).
pub const MAX_MANAGED_AGENTS: usize = 512;
const EVENT_CHANNEL_CAPACITY: usize = 256;

/// Configuration for [`SubagentLifecycleManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleConfig {
    /// Idle TTL in milliseconds before parking (`0` disables automatic TTL parking).
    pub idle_ttl_ms: u64,
    /// Maximum live idle subagents kept warm in memory (`0` disables the live-idle cap).
    pub max_live_idle: usize,
    /// Maximum total managed subagents tracked in memory (`1..=MAX_MANAGED_AGENTS`).
    pub max_managed_agents: usize,
    /// When `true`, [`SubagentLifecycleManager::sweep_idle_ttl`] also parks quiescent `Running`
    /// subagents whose last activity exceeds `idle_ttl_ms` (`Running -> ParkedIdle`).
    #[serde(default)]
    pub park_inactive_running: bool,
    /// Optional private directory persisting [`SubagentManifest`] files for cold revival across
    /// process restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_dir: Option<PathBuf>,
}

impl Default for LifecycleConfig {
    fn default() -> Self {
        Self {
            idle_ttl_ms: DEFAULT_IDLE_TTL_MS,
            max_live_idle: DEFAULT_MAX_LIVE_IDLE,
            max_managed_agents: MAX_MANAGED_AGENTS,
            park_inactive_running: false,
            manifest_dir: None,
        }
    }
}

impl LifecycleConfig {
    /// Validate configuration bounds fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), LifecycleError> {
        if self.max_managed_agents == 0 || self.max_managed_agents > MAX_MANAGED_AGENTS {
            return Err(LifecycleError::invalid(
                "max_managed_agents",
                format!("must be in 1..={MAX_MANAGED_AGENTS}"),
            ));
        }
        Ok(())
    }
}

/// Registration parameters for a newly launched subagent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegisterSubagentRequest {
    pub agent_id: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<MemberId>,
    pub root_session_id: SessionId,
    pub branch_id: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<AgentProfileName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Label>,
    pub read_only: bool,
    pub task_summary: Label,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<OutputSchemaSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_ref: Option<RelativeResourcePath>,
}

/// Restored runtime handle metadata returned by [`ColdReviver::revive`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevivedSessionContext {
    /// Model selector restored for the revived subagent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Label>,
    /// Number of transcript entries restored into context.
    pub restored_transcript_entries: usize,
    /// Informational revival note (e.g. cold restart vs warm reopen).
    pub note: String,
}

/// Result returned by [`SubagentLifecycleManager::revive`] or
/// [`SubagentLifecycleManager::reopen_killed`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RevivedSubagent {
    pub manifest: SubagentManifest,
    pub context: RevivedSessionContext,
    /// `true` when the manifest was loaded cold from disk (not previously in memory).
    pub loaded_from_disk: bool,
}

/// Hook invoked during `ParkedIdle -> Revived` to reconstruct a live subagent runtime session
/// from its persisted [`SubagentManifest`].
#[async_trait]
pub trait ColdReviver: Send + Sync {
    async fn revive(
        &self,
        manifest: &SubagentManifest,
    ) -> Result<RevivedSessionContext, LifecycleError>;
}

/// Default [`ColdReviver`] that reconstructs session context directly from [`SubagentManifest`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ManifestColdReviver;

#[async_trait]
impl ColdReviver for ManifestColdReviver {
    async fn revive(
        &self,
        manifest: &SubagentManifest,
    ) -> Result<RevivedSessionContext, LifecycleError> {
        Ok(RevivedSessionContext {
            model: manifest.model.clone(),
            restored_transcript_entries: manifest.transcript_tail.len(),
            note: format!(
                "revived subagent `{}` (revival #{})",
                manifest.agent_id,
                manifest.revival_count.saturating_add(1)
            ),
        })
    }
}

struct ManagedEntry {
    manifest: SubagentManifest,
    idle_since_ms: Option<u64>,
    last_activity_ms: u64,
    /// Monotonic tie-breaker for ordering idle eviction deterministically.
    idle_order: u64,
}

struct ManagerState {
    entries: BTreeMap<String, ManagedEntry>,
    idle_clock: u64,
    parent_change_history: Vec<ParentSessionChange>,
}

/// Persistent lifecycle controller for subagents across `Running`, `Idle`, `ParkedIdle`,
/// `Revived`, `Completed`, and `Killed` states.
#[derive(Clone)]
pub struct SubagentLifecycleManager {
    config: LifecycleConfig,
    clock: Arc<dyn Clock>,
    store: Option<SubagentManifestStore>,
    state: Arc<Mutex<ManagerState>>,
    events: broadcast::Sender<LifecycleEvent>,
}

impl fmt::Debug for SubagentLifecycleManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock(&self.state);
        f.debug_struct("SubagentLifecycleManager")
            .field("idle_ttl_ms", &self.config.idle_ttl_ms)
            .field("max_live_idle", &self.config.max_live_idle)
            .field("has_store", &self.store.is_some())
            .field("managed_agents", &guard.entries.len())
            .finish_non_exhaustive()
    }
}

impl SubagentLifecycleManager {
    /// Construct a new [`SubagentLifecycleManager`], opening the private manifest store when
    /// `config.manifest_dir` is configured.
    pub fn new(config: LifecycleConfig, clock: Arc<dyn Clock>) -> Result<Self, LifecycleError> {
        config.validate()?;
        let store = match &config.manifest_dir {
            Some(dir) => Some(SubagentManifestStore::open(dir)?),
            None => None,
        };
        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Ok(Self {
            config,
            clock,
            store,
            state: Arc::new(Mutex::new(ManagerState {
                entries: BTreeMap::new(),
                idle_clock: 0,
                parent_change_history: Vec::new(),
            })),
            events,
        })
    }

    /// Borrow the underlying persisted manifest store, if configured.
    pub fn manifest_store(&self) -> Option<&SubagentManifestStore> {
        self.store.as_ref()
    }

    /// Subscribe to [`LifecycleEvent`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<LifecycleEvent> {
        self.events.subscribe()
    }

    /// Load all persisted manifests from disk on startup/restart.
    ///
    /// Any manifest left in `Running`, `Idle`, or `Revived` by a prior process is recovered
    /// cleanly as `ParkedIdle` so it can be cold-revived on demand without phantom live handles.
    pub fn load_persisted(&self) -> Result<Vec<MemberId>, LifecycleError> {
        let Some(store) = &self.store else {
            return Ok(Vec::new());
        };
        let manifests = store.list_all()?;
        let now_ms = self.clock.now_unix_ms();
        let mut loaded = Vec::with_capacity(manifests.len());
        let mut to_resave = Vec::new();
        {
            let mut guard = lock(&self.state);
            for mut manifest in manifests {
                let key = normalized_key(&manifest.agent_id);
                if guard.entries.contains_key(&key) {
                    continue;
                }
                if guard.entries.len() >= self.config.max_managed_agents {
                    return Err(LifecycleError::LimitReached {
                        what: "managed subagents",
                        limit: self.config.max_managed_agents,
                    });
                }
                if manifest.state.is_active() {
                    manifest.state = SubagentLifecycleState::ParkedIdle;
                    manifest.parked_at_ms = Some(now_ms);
                    manifest.updated_at_ms = now_ms;
                    to_resave.push(manifest.clone());
                }
                let id = manifest.agent_id.clone();
                let updated = manifest.updated_at_ms;
                guard.entries.insert(
                    key,
                    ManagedEntry {
                        manifest,
                        idle_since_ms: None,
                        last_activity_ms: updated,
                        idle_order: 0,
                    },
                );
                loaded.push(id);
            }
        }
        for manifest in &to_resave {
            store.save(manifest)?;
        }
        Ok(loaded)
    }

    /// Register a newly started subagent in [`SubagentLifecycleState::Running`].
    pub fn register_running(
        &self,
        req: RegisterSubagentRequest,
    ) -> Result<SubagentManifest, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(&req.agent_id);
        let manifest = SubagentManifest {
            schema_version: SUBAGENT_MANIFEST_SCHEMA_VERSION,
            agent_id: req.agent_id.clone(),
            parent_id: req.parent_id,
            root_session_id: req.root_session_id,
            branch_id: req.branch_id,
            profile: req.profile,
            model: req.model,
            state: SubagentLifecycleState::Running,
            read_only: req.read_only,
            task_summary: req.task_summary,
            output_schema: req.output_schema,
            step_progress: None,
            budget_snapshot: None,
            transcript_ref: req.transcript_ref,
            transcript_tail: Vec::new(),
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            parked_at_ms: None,
            revival_count: 0,
            tombstoned: false,
            final_output: None,
        };
        {
            let mut guard = lock(&self.state);
            if guard.entries.contains_key(&key) {
                return Err(LifecycleError::AlreadyExists(req.agent_id));
            }
            if guard.entries.len() >= self.config.max_managed_agents {
                return Err(LifecycleError::LimitReached {
                    what: "managed subagents",
                    limit: self.config.max_managed_agents,
                });
            }
            guard.entries.insert(
                key,
                ManagedEntry {
                    manifest: manifest.clone(),
                    idle_since_ms: None,
                    last_activity_ms: now_ms,
                    idle_order: 0,
                },
            );
        }
        if let Some(store) = &self.store {
            store.save(&manifest)?;
        }
        self.emit(LifecycleEvent::Registered {
            agent_id: manifest.agent_id.clone(),
            state: manifest.state,
        });
        Ok(manifest)
    }

    /// Record live activity on a running subagent, refreshing its last-activity timestamp.
    pub fn record_activity(&self, agent_id: &MemberId) -> Result<(), LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let mut guard = lock(&self.state);
        let entry = guard
            .entries
            .get_mut(&key)
            .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
        entry.last_activity_ms = now_ms;
        entry.manifest.updated_at_ms = now_ms;
        Ok(())
    }

    /// Append a sanitized, redacted transcript record to `agent_id`'s persisted manifest tail.
    pub fn append_transcript(
        &self,
        agent_id: &MemberId,
        role: &str,
        content: &str,
    ) -> Result<PersistedTranscriptRecord, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let (record, manifest) = {
            let mut guard = lock(&self.state);
            let entry = guard
                .entries
                .get_mut(&key)
                .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
            let record = entry.manifest.push_transcript_record(now_ms, role, content);
            entry.last_activity_ms = now_ms;
            (record, entry.manifest.clone())
        };
        if let Some(store) = &self.store {
            store.save(&manifest)?;
        }
        Ok(record)
    }

    /// Update stored step progress and/or budget snapshot on a managed subagent's manifest.
    pub fn update_progress(
        &self,
        agent_id: &MemberId,
        step_progress: Option<StepProgress>,
        budget_snapshot: Option<BudgetSnapshot>,
    ) -> Result<SubagentManifest, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let manifest = {
            let mut guard = lock(&self.state);
            let entry = guard
                .entries
                .get_mut(&key)
                .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
            if let Some(progress) = step_progress {
                entry.manifest.step_progress = Some(progress);
            }
            if let Some(budget) = budget_snapshot {
                entry.manifest.budget_snapshot = Some(budget);
            }
            entry.manifest.updated_at_ms = now_ms;
            entry.last_activity_ms = now_ms;
            entry.manifest.clone()
        };
        if let Some(store) = &self.store {
            store.save(&manifest)?;
        }
        Ok(manifest)
    }

    /// Transition an active subagent (`Running` or `Revived`) to [`SubagentLifecycleState::Idle`]
    /// and enforce `max_live_idle`, returning any longest-idle agents evicted to `ParkedIdle`.
    pub fn mark_idle(&self, agent_id: &MemberId) -> Result<Vec<MemberId>, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let (from, updated, evicted) = {
            let mut guard = lock(&self.state);
            let next_order = guard.idle_clock.saturating_add(1);
            guard.idle_clock = next_order;
            let entry = guard
                .entries
                .get_mut(&key)
                .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
            let from = entry.manifest.state;
            if !from.can_transition_to(SubagentLifecycleState::Idle) {
                return Err(LifecycleError::InvalidTransition {
                    agent_id: agent_id.clone(),
                    from,
                    to: SubagentLifecycleState::Idle,
                });
            }
            entry.manifest.state = SubagentLifecycleState::Idle;
            entry.manifest.updated_at_ms = now_ms;
            entry.idle_since_ms = Some(now_ms);
            entry.idle_order = next_order;
            let updated = entry.manifest.clone();

            let evicted = enforce_live_idle_cap(&mut guard, self.config.max_live_idle, now_ms);
            (from, updated, evicted)
        };

        if let Some(store) = &self.store {
            store.save(&updated)?;
            for (_, manifest) in &evicted {
                store.save(manifest)?;
            }
        }
        self.emit(LifecycleEvent::Transitioned {
            agent_id: updated.agent_id,
            from,
            to: SubagentLifecycleState::Idle,
        });
        let mut parked_ids = Vec::with_capacity(evicted.len());
        for (prev, manifest) in evicted {
            self.emit(LifecycleEvent::Transitioned {
                agent_id: manifest.agent_id.clone(),
                from: prev,
                to: SubagentLifecycleState::ParkedIdle,
            });
            parked_ids.push(manifest.agent_id);
        }
        Ok(parked_ids)
    }

    /// Transition an idle or revived subagent back to [`SubagentLifecycleState::Running`].
    pub fn mark_running(&self, agent_id: &MemberId) -> Result<SubagentManifest, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let (from, manifest) = {
            let mut guard = lock(&self.state);
            let entry = guard
                .entries
                .get_mut(&key)
                .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
            let from = entry.manifest.state;
            if !from.can_transition_to(SubagentLifecycleState::Running) {
                return Err(LifecycleError::InvalidTransition {
                    agent_id: agent_id.clone(),
                    from,
                    to: SubagentLifecycleState::Running,
                });
            }
            entry.manifest.state = SubagentLifecycleState::Running;
            entry.manifest.updated_at_ms = now_ms;
            entry.idle_since_ms = None;
            entry.last_activity_ms = now_ms;
            (from, entry.manifest.clone())
        };
        if let Some(store) = &self.store {
            store.save(&manifest)?;
        }
        self.emit(LifecycleEvent::Transitioned {
            agent_id: manifest.agent_id.clone(),
            from,
            to: SubagentLifecycleState::Running,
        });
        Ok(manifest)
    }

    /// Explicitly park a `Running`, `Idle`, or `Revived` subagent into
    /// [`SubagentLifecycleState::ParkedIdle`] and persist its manifest for cold revival.
    pub fn park_idle(&self, agent_id: &MemberId) -> Result<SubagentManifest, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let (from, manifest) = {
            let mut guard = lock(&self.state);
            let entry = guard
                .entries
                .get_mut(&key)
                .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
            let from = entry.manifest.state;
            if !from.can_transition_to(SubagentLifecycleState::ParkedIdle) {
                return Err(LifecycleError::InvalidTransition {
                    agent_id: agent_id.clone(),
                    from,
                    to: SubagentLifecycleState::ParkedIdle,
                });
            }
            entry.manifest.state = SubagentLifecycleState::ParkedIdle;
            entry.manifest.parked_at_ms = Some(now_ms);
            entry.manifest.updated_at_ms = now_ms;
            entry.idle_since_ms = None;
            (from, entry.manifest.clone())
        };
        if let Some(store) = &self.store {
            store.save(&manifest)?;
        }
        self.emit(LifecycleEvent::Transitioned {
            agent_id: manifest.agent_id.clone(),
            from,
            to: SubagentLifecycleState::ParkedIdle,
        });
        Ok(manifest)
    }

    /// Sweep all idle subagents whose idle age `>= config.idle_ttl_ms` into
    /// [`SubagentLifecycleState::ParkedIdle`] and persist their manifests.
    ///
    /// When `config.park_inactive_running` is `true`, quiescent `Running` subagents whose
    /// `last_activity_ms` exceeds `idle_ttl_ms` are also parked (`Running -> ParkedIdle`).
    pub fn sweep_idle_ttl(&self) -> Result<Vec<MemberId>, LifecycleError> {
        let ttl = self.config.idle_ttl_ms;
        if ttl == 0 {
            return Ok(Vec::new());
        }
        let now_ms = self.clock.now_unix_ms();
        let park_running = self.config.park_inactive_running;
        let parked: Vec<(SubagentLifecycleState, SubagentManifest)> = {
            let mut guard = lock(&self.state);
            let mut due = Vec::new();
            for entry in guard.entries.values_mut() {
                let expired = match entry.manifest.state {
                    SubagentLifecycleState::Idle => {
                        let since = entry.idle_since_ms.unwrap_or(entry.last_activity_ms);
                        now_ms.saturating_sub(since) >= ttl
                    }
                    SubagentLifecycleState::Running if park_running => {
                        now_ms.saturating_sub(entry.last_activity_ms) >= ttl
                    }
                    _ => false,
                };
                if expired {
                    let from = entry.manifest.state;
                    entry.manifest.state = SubagentLifecycleState::ParkedIdle;
                    entry.manifest.parked_at_ms = Some(now_ms);
                    entry.manifest.updated_at_ms = now_ms;
                    entry.idle_since_ms = None;
                    due.push((from, entry.manifest.clone()));
                }
            }
            due
        };

        let mut parked_ids = Vec::with_capacity(parked.len());
        for (from, manifest) in parked {
            if let Some(store) = &self.store {
                store.save(&manifest)?;
            }
            self.emit(LifecycleEvent::Transitioned {
                agent_id: manifest.agent_id.clone(),
                from,
                to: SubagentLifecycleState::ParkedIdle,
            });
            parked_ids.push(manifest.agent_id);
        }
        Ok(parked_ids)
    }

    /// Revive a [`SubagentLifecycleState::ParkedIdle`] subagent (`ParkedIdle -> Revived`),
    /// loading its persisted manifest cold from disk if it is not yet in memory (e.g. after a
    /// process restart).
    ///
    /// Refuses tombstoned/killed subagents fail-closed (`CS-34`); use [`Self::reopen_killed`] to
    /// explicitly reopen a killed subagent.
    pub async fn revive(
        &self,
        agent_id: &MemberId,
        reviver: &dyn ColdReviver,
    ) -> Result<RevivedSubagent, LifecycleError> {
        self.revive_inner(agent_id, reviver, false).await
    }

    /// Explicitly clear the kill tombstone on a [`SubagentLifecycleState::Killed`] subagent and
    /// cold-revive it from its persisted manifest (`Killed -> Revived`).
    pub async fn reopen_killed(
        &self,
        agent_id: &MemberId,
        reviver: &dyn ColdReviver,
    ) -> Result<RevivedSubagent, LifecycleError> {
        self.revive_inner(agent_id, reviver, true).await
    }

    async fn revive_inner(
        &self,
        agent_id: &MemberId,
        reviver: &dyn ColdReviver,
        allow_killed: bool,
    ) -> Result<RevivedSubagent, LifecycleError> {
        let key = normalized_key(agent_id);
        let (candidate, loaded_from_disk) = {
            let guard = lock(&self.state);
            if let Some(entry) = guard.entries.get(&key) {
                (entry.manifest.clone(), false)
            } else {
                drop(guard);
                let Some(store) = &self.store else {
                    return Err(LifecycleError::NotFound(agent_id.clone()));
                };
                let Some(mut disk_manifest) = store.load(agent_id)? else {
                    return Err(LifecycleError::NotFound(agent_id.clone()));
                };
                // A manifest left active by a previous crashed process is eligible for cold revival.
                if disk_manifest.state.is_active() {
                    disk_manifest.state = SubagentLifecycleState::ParkedIdle;
                }
                (disk_manifest, true)
            }
        };

        if candidate.tombstoned || candidate.state == SubagentLifecycleState::Killed {
            if !allow_killed {
                return Err(LifecycleError::Tombstoned(agent_id.clone()));
            }
        } else if !candidate
            .state
            .can_transition_to(SubagentLifecycleState::Revived)
        {
            return Err(LifecycleError::InvalidTransition {
                agent_id: agent_id.clone(),
                from: candidate.state,
                to: SubagentLifecycleState::Revived,
            });
        }

        let context = reviver.revive(&candidate).await?;
        let now_ms = self.clock.now_unix_ms();
        let from = candidate.state;
        let updated = {
            let mut guard = lock(&self.state);
            if !guard.entries.contains_key(&key)
                && guard.entries.len() >= self.config.max_managed_agents
            {
                return Err(LifecycleError::LimitReached {
                    what: "managed subagents",
                    limit: self.config.max_managed_agents,
                });
            }
            let mut manifest = candidate;
            manifest.state = SubagentLifecycleState::Revived;
            manifest.tombstoned = false;
            manifest.parked_at_ms = None;
            manifest.updated_at_ms = now_ms;
            manifest.revival_count = manifest.revival_count.saturating_add(1);
            if let Some(restored_model) = &context.model {
                manifest.model = Some(restored_model.clone());
            }
            guard.entries.insert(
                key,
                ManagedEntry {
                    manifest: manifest.clone(),
                    idle_since_ms: None,
                    last_activity_ms: now_ms,
                    idle_order: 0,
                },
            );
            manifest
        };

        if let Some(store) = &self.store {
            store.save(&updated)?;
        }
        self.emit(LifecycleEvent::Transitioned {
            agent_id: updated.agent_id.clone(),
            from,
            to: SubagentLifecycleState::Revived,
        });
        self.emit(LifecycleEvent::ColdRevived {
            agent_id: updated.agent_id.clone(),
            revival_count: updated.revival_count,
            from_disk: loaded_from_disk,
        });

        Ok(RevivedSubagent {
            manifest: updated,
            context,
            loaded_from_disk,
        })
    }

    /// Mark a subagent [`SubagentLifecycleState::Completed`] and persist its optional final
    /// structured output so `/seance` can inspect it later.
    pub fn complete(
        &self,
        agent_id: &MemberId,
        final_output: Option<Value>,
    ) -> Result<SubagentManifest, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let (from, manifest) = {
            let mut guard = lock(&self.state);
            let entry = guard
                .entries
                .get_mut(&key)
                .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
            let from = entry.manifest.state;
            if !from.can_transition_to(SubagentLifecycleState::Completed) {
                return Err(LifecycleError::InvalidTransition {
                    agent_id: agent_id.clone(),
                    from,
                    to: SubagentLifecycleState::Completed,
                });
            }
            entry.manifest.state = SubagentLifecycleState::Completed;
            entry.manifest.updated_at_ms = now_ms;
            entry.manifest.final_output = final_output;
            entry.idle_since_ms = None;
            (from, entry.manifest.clone())
        };
        if let Some(store) = &self.store {
            store.save(&manifest)?;
        }
        self.emit(LifecycleEvent::Transitioned {
            agent_id: manifest.agent_id.clone(),
            from,
            to: SubagentLifecycleState::Completed,
        });
        Ok(manifest)
    }

    /// Explicitly kill a subagent and persist a tombstone preventing accidental auto-revival.
    pub fn kill(
        &self,
        agent_id: &MemberId,
        reason: &Label,
    ) -> Result<SubagentManifest, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let (from, manifest) = {
            let mut guard = lock(&self.state);
            let entry = guard
                .entries
                .get_mut(&key)
                .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
            let from = entry.manifest.state;
            if !from.can_transition_to(SubagentLifecycleState::Killed) {
                return Err(LifecycleError::InvalidTransition {
                    agent_id: agent_id.clone(),
                    from,
                    to: SubagentLifecycleState::Killed,
                });
            }
            entry.manifest.state = SubagentLifecycleState::Killed;
            entry.manifest.tombstoned = true;
            entry.manifest.updated_at_ms = now_ms;
            entry.idle_since_ms = None;
            if !reason.is_empty() {
                entry.manifest.push_transcript_record(
                    now_ms,
                    "system",
                    &format!("killed: {reason}"),
                );
            }
            (from, entry.manifest.clone())
        };
        if let Some(store) = &self.store {
            store.save(&manifest)?;
        }
        self.emit(LifecycleEvent::Transitioned {
            agent_id: manifest.agent_id.clone(),
            from,
            to: SubagentLifecycleState::Killed,
        });
        Ok(manifest)
    }

    /// Handle a parent model or mode change without killing any running, idle, parked, or revived
    /// subagents.
    pub fn notify_parent_change(&self, change: ParentSessionChange) -> ParentChangeReport {
        let (preserved_running, preserved_idle, preserved_parked, preserved_revived) = {
            let mut guard = lock(&self.state);
            if guard.parent_change_history.len() >= MAX_MANAGED_AGENTS {
                guard.parent_change_history.remove(0);
            }
            guard.parent_change_history.push(change.clone());
            let mut running = 0_usize;
            let mut idle = 0_usize;
            let mut parked = 0_usize;
            let mut revived = 0_usize;
            for entry in guard.entries.values() {
                match entry.manifest.state {
                    SubagentLifecycleState::Running => running = running.saturating_add(1),
                    SubagentLifecycleState::Idle => idle = idle.saturating_add(1),
                    SubagentLifecycleState::ParkedIdle => parked = parked.saturating_add(1),
                    SubagentLifecycleState::Revived => revived = revived.saturating_add(1),
                    SubagentLifecycleState::Completed | SubagentLifecycleState::Killed => {}
                }
            }
            (running, idle, parked, revived)
        };

        let preserved_active = preserved_running
            .saturating_add(preserved_idle)
            .saturating_add(preserved_revived);
        self.emit(LifecycleEvent::ParentSessionChanged {
            change: change.clone(),
            preserved_active,
            preserved_parked,
        });

        ParentChangeReport {
            change,
            preserved_running,
            preserved_idle,
            preserved_parked,
            preserved_revived,
            killed: 0,
        }
    }

    /// Look up the current [`SubagentManifest`] of `agent_id` in memory (falling back to the
    /// persisted store when configured).
    pub fn get(&self, agent_id: &MemberId) -> Option<SubagentManifest> {
        let key = normalized_key(agent_id);
        if let Some(entry) = lock(&self.state).entries.get(&key) {
            return Some(entry.manifest.clone());
        }
        self.store
            .as_ref()
            .and_then(|store| store.load(agent_id).ok().flatten())
    }

    /// List all managed subagents currently loaded in memory, sorted deterministically by ID.
    pub fn list(&self) -> Vec<SubagentManifest> {
        lock(&self.state)
            .entries
            .values()
            .map(|entry| entry.manifest.clone())
            .collect()
    }

    fn emit(&self, event: LifecycleEvent) {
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

fn enforce_live_idle_cap(
    guard: &mut ManagerState,
    max_live_idle: usize,
    now_ms: u64,
) -> Vec<(SubagentLifecycleState, SubagentManifest)> {
    if max_live_idle == 0 {
        return Vec::new();
    }
    let mut idle_keys: Vec<(u64, String)> = guard
        .entries
        .iter()
        .filter(|(_, entry)| entry.manifest.state == SubagentLifecycleState::Idle)
        .map(|(key, entry)| (entry.idle_order, key.clone()))
        .collect();
    if idle_keys.len() <= max_live_idle {
        return Vec::new();
    }
    idle_keys.sort_by_key(|(order, _)| *order);
    let excess = idle_keys.len().saturating_sub(max_live_idle);
    let mut evicted = Vec::with_capacity(excess);
    for (_, key) in idle_keys.into_iter().take(excess) {
        if let Some(entry) = guard.entries.get_mut(&key) {
            let from = entry.manifest.state;
            entry.manifest.state = SubagentLifecycleState::ParkedIdle;
            entry.manifest.parked_at_ms = Some(now_ms);
            entry.manifest.updated_at_ms = now_ms;
            entry.idle_since_ms = None;
            evicted.push((from, entry.manifest.clone()));
        }
    }
    evicted
}
