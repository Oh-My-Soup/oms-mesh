//! Subagent lifecycle manager: TTL idle parking, live-idle capping, cross-restart cold revival,
//! and parent model/mode change isolation.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{Arc, Mutex},
};

use oms_sdk::Clock;
use serde_json::Value;
use tokio::sync::broadcast;

use crate::{
    address::MemberId,
    lifecycle::{
        ColdReviver, LifecycleConfig, LifecycleError, LifecycleEvent, MAX_MANAGED_AGENTS,
        ParentChangeReport, ParentSessionChange, PersistedTranscriptRecord,
        RegisterSubagentRequest, RevivedSubagent, SUBAGENT_MANIFEST_SCHEMA_VERSION,
        SubagentLifecycleState, SubagentManifest, SubagentManifestStore,
    },
    runtime::lock,
    structured::{BudgetSnapshot, StepProgress, sanitize_and_redact, sanitize_and_redact_label},
    text::Label,
};

const EVENT_CHANNEL_CAPACITY: usize = 256;

struct ManagedEntry {
    manifest: SubagentManifest,
    idle_since_ms: Option<u64>,
    last_activity_ms: u64,
    /// Monotonic tie-breaker for ordering idle eviction deterministically.
    idle_order: u64,
    /// Monotonic per-entry revision incremented on every state or metadata mutation so
    /// asynchronous revivals detect concurrent mutations fail-closed.
    revision: u64,
}

struct ManagerState {
    entries: BTreeMap<String, ManagedEntry>,
    reviving: BTreeSet<String>,
    idle_clock: u64,
    parent_change_history: Vec<ParentSessionChange>,
}

/// Ensures an in-flight revival reservation is always cleared on error, cancellation, or panic.
struct ReviveInFlightGuard {
    state: Arc<Mutex<ManagerState>>,
    key: String,
    active: bool,
}

impl Drop for ReviveInFlightGuard {
    fn drop(&mut self) {
        if self.active {
            lock(&self.state).reviving.remove(&self.key);
        }
    }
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
                reviving: BTreeSet::new(),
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
        let now_ms = self.clock.now_unix_ms();
        let mut guard = lock(&self.state);
        let manifests = store.list_all()?;
        let new_count = manifests
            .iter()
            .filter(|manifest| {
                !guard
                    .entries
                    .contains_key(&normalized_key(&manifest.agent_id))
            })
            .count();
        if guard.entries.len().saturating_add(new_count) > self.config.max_managed_agents {
            return Err(LifecycleError::LimitReached {
                what: "managed subagents",
                limit: self.config.max_managed_agents,
            });
        }
        let mut loaded = Vec::with_capacity(new_count);
        for mut manifest in manifests {
            let key = normalized_key(&manifest.agent_id);
            if guard.entries.contains_key(&key) {
                continue;
            }
            manifest.sanitize_metadata();
            if manifest.state.is_active() {
                manifest.state = SubagentLifecycleState::ParkedIdle;
                manifest.parked_at_ms = Some(now_ms);
                manifest.updated_at_ms = now_ms;
                store.save(&manifest)?;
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
                    revision: 1,
                },
            );
            loaded.push(id);
        }
        Ok(loaded)
    }

    /// Register a newly started subagent in [`SubagentLifecycleState::Running`].
    ///
    /// Checks both in-memory entries and the persisted manifest store so a post-restart
    /// registration cannot silently erase an existing manifest or kill tombstone (`CS-34`).
    pub fn register_running(
        &self,
        req: RegisterSubagentRequest,
    ) -> Result<SubagentManifest, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(&req.agent_id);
        let mut manifest = SubagentManifest {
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
        manifest.sanitize_metadata();

        {
            let mut guard = lock(&self.state);
            if let Some(existing) = guard.entries.get(&key) {
                if existing.manifest.tombstoned
                    || existing.manifest.state == SubagentLifecycleState::Killed
                {
                    return Err(LifecycleError::Tombstoned(req.agent_id));
                }
                return Err(LifecycleError::AlreadyExists(req.agent_id));
            }
            if guard.reviving.contains(&key) {
                return Err(LifecycleError::AlreadyExists(req.agent_id));
            }
            if let Some(store) = &self.store {
                if let Some(persisted) = store.load(&req.agent_id)? {
                    if persisted.tombstoned || persisted.state == SubagentLifecycleState::Killed {
                        return Err(LifecycleError::Tombstoned(req.agent_id));
                    }
                    return Err(LifecycleError::AlreadyExists(req.agent_id));
                }
            }
            if guard.entries.len() >= self.config.max_managed_agents {
                return Err(LifecycleError::LimitReached {
                    what: "managed subagents",
                    limit: self.config.max_managed_agents,
                });
            }
            persist_manifest(self.store.as_ref(), &manifest)?;
            guard.entries.insert(
                key,
                ManagedEntry {
                    manifest: manifest.clone(),
                    idle_since_ms: None,
                    last_activity_ms: now_ms,
                    idle_order: 0,
                    revision: 1,
                },
            );
        }

        self.emit(LifecycleEvent::Registered {
            agent_id: manifest.agent_id.clone(),
            state: manifest.state,
        });
        Ok(manifest)
    }

    /// Record live activity on an active subagent, refreshing its last-activity timestamp.
    pub fn record_activity(&self, agent_id: &MemberId) -> Result<(), LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let mut guard = lock(&self.state);
        let entry = guard
            .entries
            .get_mut(&key)
            .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
        ensure_mutable_active(agent_id, &entry.manifest)?;
        entry.last_activity_ms = now_ms;
        entry.manifest.updated_at_ms = now_ms;
        entry.revision = entry.revision.wrapping_add(1);
        Ok(())
    }

    /// Append a sanitized, redacted transcript record to an active subagent's manifest tail.
    pub fn append_transcript(
        &self,
        agent_id: &MemberId,
        role: &str,
        content: &str,
    ) -> Result<PersistedTranscriptRecord, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let mut guard = lock(&self.state);
        let entry = guard
            .entries
            .get_mut(&key)
            .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
        ensure_mutable_active(agent_id, &entry.manifest)?;
        let mut candidate = entry.manifest.clone();
        let record = candidate.push_transcript_record(now_ms, role, content);
        persist_manifest(self.store.as_ref(), &candidate)?;
        entry.manifest = candidate;
        entry.last_activity_ms = now_ms;
        entry.revision = entry.revision.wrapping_add(1);
        Ok(record)
    }

    /// Update stored step progress and/or budget snapshot on an active subagent's manifest.
    pub fn update_progress(
        &self,
        agent_id: &MemberId,
        step_progress: Option<StepProgress>,
        budget_snapshot: Option<BudgetSnapshot>,
    ) -> Result<SubagentManifest, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let mut guard = lock(&self.state);
        let entry = guard
            .entries
            .get_mut(&key)
            .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
        ensure_mutable_active(agent_id, &entry.manifest)?;
        let mut candidate = entry.manifest.clone();
        if let Some(progress) = step_progress {
            candidate.step_progress = Some(progress);
        }
        if let Some(budget) = budget_snapshot {
            candidate.budget_snapshot = Some(budget);
        }
        candidate.updated_at_ms = now_ms;
        persist_manifest(self.store.as_ref(), &candidate)?;
        entry.manifest = candidate.clone();
        entry.last_activity_ms = now_ms;
        entry.revision = entry.revision.wrapping_add(1);
        Ok(candidate)
    }

    /// Transition an active subagent (`Running` or `Revived`) to [`SubagentLifecycleState::Idle`]
    /// and enforce `max_live_idle`, returning any longest-idle agents evicted to `ParkedIdle`.
    pub fn mark_idle(&self, agent_id: &MemberId) -> Result<Vec<MemberId>, LifecycleError> {
        let now_ms = self.clock.now_unix_ms();
        let key = normalized_key(agent_id);
        let mut events_to_emit = Vec::new();
        let mut parked_ids = Vec::new();
        let outcome: Result<(), LifecycleError> = (|| {
            let mut guard = lock(&self.state);
            let next_order = guard.idle_clock.saturating_add(1);
            let (from, candidate) = {
                let entry = guard
                    .entries
                    .get(&key)
                    .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
                let from = entry.manifest.state;
                if !from.can_transition_to(SubagentLifecycleState::Idle) {
                    return Err(LifecycleError::InvalidTransition {
                        agent_id: agent_id.clone(),
                        from,
                        to: SubagentLifecycleState::Idle,
                    });
                }
                let mut candidate = entry.manifest.clone();
                candidate.state = SubagentLifecycleState::Idle;
                candidate.updated_at_ms = now_ms;
                (from, candidate)
            };
            persist_manifest(self.store.as_ref(), &candidate)?;
            guard.idle_clock = next_order;
            if let Some(entry) = guard.entries.get_mut(&key) {
                entry.manifest = candidate.clone();
                entry.idle_since_ms = Some(now_ms);
                entry.idle_order = next_order;
                entry.revision = entry.revision.wrapping_add(1);
            }
            events_to_emit.push(LifecycleEvent::Transitioned {
                agent_id: candidate.agent_id,
                from,
                to: SubagentLifecycleState::Idle,
            });

            let victim_keys = select_live_idle_evictions(&guard, self.config.max_live_idle);
            for victim_key in victim_keys {
                let Some((prev_state, evict_candidate)) =
                    guard.entries.get(&victim_key).map(|entry| {
                        let prev = entry.manifest.state;
                        let mut next = entry.manifest.clone();
                        next.state = SubagentLifecycleState::ParkedIdle;
                        next.parked_at_ms = Some(now_ms);
                        next.updated_at_ms = now_ms;
                        (prev, next)
                    })
                else {
                    continue;
                };
                persist_manifest(self.store.as_ref(), &evict_candidate)?;
                if let Some(entry) = guard.entries.get_mut(&victim_key) {
                    entry.manifest = evict_candidate.clone();
                    entry.idle_since_ms = None;
                    entry.revision = entry.revision.wrapping_add(1);
                }
                events_to_emit.push(LifecycleEvent::Transitioned {
                    agent_id: evict_candidate.agent_id.clone(),
                    from: prev_state,
                    to: SubagentLifecycleState::ParkedIdle,
                });
                parked_ids.push(evict_candidate.agent_id);
            }
            Ok(())
        })();

        for event in events_to_emit {
            self.emit(event);
        }
        outcome?;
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
            let mut candidate = entry.manifest.clone();
            candidate.state = SubagentLifecycleState::Running;
            candidate.updated_at_ms = now_ms;
            persist_manifest(self.store.as_ref(), &candidate)?;
            entry.manifest = candidate.clone();
            entry.idle_since_ms = None;
            entry.last_activity_ms = now_ms;
            entry.revision = entry.revision.wrapping_add(1);
            (from, candidate)
        };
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
            let mut candidate = entry.manifest.clone();
            candidate.state = SubagentLifecycleState::ParkedIdle;
            candidate.parked_at_ms = Some(now_ms);
            candidate.updated_at_ms = now_ms;
            persist_manifest(self.store.as_ref(), &candidate)?;
            entry.manifest = candidate.clone();
            entry.idle_since_ms = None;
            entry.revision = entry.revision.wrapping_add(1);
            (from, candidate)
        };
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
        let mut committed = Vec::new();
        let outcome: Result<(), LifecycleError> = (|| {
            let mut guard = lock(&self.state);
            let due_keys: Vec<String> = guard
                .entries
                .iter()
                .filter(|(_, entry)| match entry.manifest.state {
                    SubagentLifecycleState::Idle => {
                        let since = entry.idle_since_ms.unwrap_or(entry.last_activity_ms);
                        now_ms.saturating_sub(since) >= ttl
                    }
                    SubagentLifecycleState::Running if park_running => {
                        now_ms.saturating_sub(entry.last_activity_ms) >= ttl
                    }
                    _ => false,
                })
                .map(|(key, _)| key.clone())
                .collect();

            for key in due_keys {
                let Some((from, candidate)) = guard.entries.get(&key).map(|entry| {
                    let prev = entry.manifest.state;
                    let mut next = entry.manifest.clone();
                    next.state = SubagentLifecycleState::ParkedIdle;
                    next.parked_at_ms = Some(now_ms);
                    next.updated_at_ms = now_ms;
                    (prev, next)
                }) else {
                    continue;
                };
                persist_manifest(self.store.as_ref(), &candidate)?;
                if let Some(entry) = guard.entries.get_mut(&key) {
                    entry.manifest = candidate.clone();
                    entry.idle_since_ms = None;
                    entry.revision = entry.revision.wrapping_add(1);
                }
                committed.push((from, candidate));
            }
            Ok(())
        })();

        let mut parked_ids = Vec::with_capacity(committed.len());
        for (from, manifest) in committed {
            self.emit(LifecycleEvent::Transitioned {
                agent_id: manifest.agent_id.clone(),
                from,
                to: SubagentLifecycleState::ParkedIdle,
            });
            parked_ids.push(manifest.agent_id);
        }
        outcome?;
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
        let (candidate, expected_revision, loaded_from_disk, mut in_flight) = {
            let mut guard = lock(&self.state);
            if guard.reviving.contains(&key) {
                return Err(LifecycleError::ReviveFailed {
                    agent_id: agent_id.clone(),
                    reason: "revival is already in progress".to_owned(),
                });
            }
            let (candidate, expected_revision, loaded_from_disk) =
                if let Some(entry) = guard.entries.get(&key) {
                    (entry.manifest.clone(), Some(entry.revision), false)
                } else {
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
                    (disk_manifest, None, true)
                };

            validate_revival_candidate(agent_id, &candidate, allow_killed)?;
            guard.reviving.insert(key.clone());
            let in_flight = ReviveInFlightGuard {
                state: Arc::clone(&self.state),
                key: key.clone(),
                active: true,
            };
            (candidate, expected_revision, loaded_from_disk, in_flight)
        };

        let mut context = reviver.revive(&candidate).await?;
        context.model = context.model.as_ref().map(sanitize_and_redact_label);
        context.note = sanitize_and_redact(&context.note, 2048);

        let now_ms = self.clock.now_unix_ms();
        let from = candidate.state;
        let updated = {
            let mut guard = lock(&self.state);
            let next_revision = if let Some(expected_rev) = expected_revision {
                let entry = guard
                    .entries
                    .get(&key)
                    .ok_or_else(|| LifecycleError::NotFound(agent_id.clone()))?;
                validate_revival_candidate(agent_id, &entry.manifest, allow_killed)?;
                if entry.revision != expected_rev {
                    return Err(LifecycleError::ReviveFailed {
                        agent_id: agent_id.clone(),
                        reason: "subagent state changed concurrently during revival".to_owned(),
                    });
                }
                entry.revision.wrapping_add(1)
            } else if let Some(entry) = guard.entries.get(&key) {
                validate_revival_candidate(agent_id, &entry.manifest, allow_killed)?;
                if entry.manifest != candidate {
                    return Err(LifecycleError::ReviveFailed {
                        agent_id: agent_id.clone(),
                        reason: "subagent manifest changed concurrently during revival".to_owned(),
                    });
                }
                entry.revision.wrapping_add(1)
            } else {
                let Some(store) = &self.store else {
                    return Err(LifecycleError::NotFound(agent_id.clone()));
                };
                let Some(mut disk_live) = store.load(agent_id)? else {
                    return Err(LifecycleError::NotFound(agent_id.clone()));
                };
                if disk_live.state.is_active() {
                    disk_live.state = SubagentLifecycleState::ParkedIdle;
                }
                validate_revival_candidate(agent_id, &disk_live, allow_killed)?;
                if disk_live != candidate {
                    return Err(LifecycleError::ReviveFailed {
                        agent_id: agent_id.clone(),
                        reason: "persisted manifest changed concurrently during revival".to_owned(),
                    });
                }
                if guard.entries.len() >= self.config.max_managed_agents {
                    return Err(LifecycleError::LimitReached {
                        what: "managed subagents",
                        limit: self.config.max_managed_agents,
                    });
                }
                1
            };

            let mut manifest = candidate;
            manifest.state = SubagentLifecycleState::Revived;
            manifest.tombstoned = false;
            manifest.parked_at_ms = None;
            manifest.updated_at_ms = now_ms;
            manifest.revival_count = manifest.revival_count.saturating_add(1);
            if let Some(restored_model) = &context.model {
                manifest.model = Some(restored_model.clone());
            }
            manifest.sanitize_metadata();
            persist_manifest(self.store.as_ref(), &manifest)?;
            guard.entries.insert(
                key.clone(),
                ManagedEntry {
                    manifest: manifest.clone(),
                    idle_since_ms: None,
                    last_activity_ms: now_ms,
                    idle_order: 0,
                    revision: next_revision,
                },
            );
            guard.reviving.remove(&key);
            in_flight.active = false;
            manifest
        };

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
            let mut candidate = entry.manifest.clone();
            candidate.state = SubagentLifecycleState::Completed;
            candidate.updated_at_ms = now_ms;
            candidate.final_output = final_output;
            persist_manifest(self.store.as_ref(), &candidate)?;
            entry.manifest = candidate.clone();
            entry.idle_since_ms = None;
            entry.revision = entry.revision.wrapping_add(1);
            (from, candidate)
        };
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
            let mut candidate = entry.manifest.clone();
            candidate.state = SubagentLifecycleState::Killed;
            candidate.tombstoned = true;
            candidate.updated_at_ms = now_ms;
            if !reason.is_empty() {
                candidate.push_transcript_record(now_ms, "system", &format!("killed: {reason}"));
            }
            persist_manifest(self.store.as_ref(), &candidate)?;
            entry.manifest = candidate.clone();
            entry.idle_since_ms = None;
            entry.revision = entry.revision.wrapping_add(1);
            (from, candidate)
        };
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
        let change = sanitize_parent_change(change);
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
        let guard = lock(&self.state);
        if let Some(entry) = guard.entries.get(&key) {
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

fn persist_manifest(
    store: Option<&SubagentManifestStore>,
    manifest: &SubagentManifest,
) -> Result<(), LifecycleError> {
    manifest.validate()?;
    if let Some(store) = store {
        store.save(manifest)?;
    }
    Ok(())
}

fn ensure_mutable_active(
    agent_id: &MemberId,
    manifest: &SubagentManifest,
) -> Result<(), LifecycleError> {
    if manifest.tombstoned || manifest.state == SubagentLifecycleState::Killed {
        return Err(LifecycleError::Tombstoned(agent_id.clone()));
    }
    if !manifest.state.is_active() {
        return Err(LifecycleError::InvalidTransition {
            agent_id: agent_id.clone(),
            from: manifest.state,
            to: SubagentLifecycleState::Running,
        });
    }
    Ok(())
}

fn validate_revival_candidate(
    agent_id: &MemberId,
    manifest: &SubagentManifest,
    allow_killed: bool,
) -> Result<(), LifecycleError> {
    if !manifest
        .state
        .can_transition_to(SubagentLifecycleState::Revived)
    {
        return Err(LifecycleError::InvalidTransition {
            agent_id: agent_id.clone(),
            from: manifest.state,
            to: SubagentLifecycleState::Revived,
        });
    }
    if (manifest.tombstoned || manifest.state == SubagentLifecycleState::Killed) && !allow_killed {
        return Err(LifecycleError::Tombstoned(agent_id.clone()));
    }
    Ok(())
}

fn sanitize_parent_change(change: ParentSessionChange) -> ParentSessionChange {
    match change {
        ParentSessionChange::ModelChanged { previous, current } => {
            ParentSessionChange::ModelChanged {
                previous: previous.as_ref().map(sanitize_and_redact_label),
                current: sanitize_and_redact_label(&current),
            }
        }
        ParentSessionChange::ModeChanged { previous, current } => {
            ParentSessionChange::ModeChanged {
                previous: sanitize_and_redact_label(&previous),
                current: sanitize_and_redact_label(&current),
            }
        }
    }
}

fn select_live_idle_evictions(guard: &ManagerState, max_live_idle: usize) -> Vec<String> {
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
    idle_keys
        .into_iter()
        .take(excess)
        .map(|(_, key)| key)
        .collect()
}
