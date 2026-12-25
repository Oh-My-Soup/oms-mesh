//! Private validation, revision, eviction, and persistence helpers for
//! [`super::SubagentLifecycleManager`].

use super::ManagerState;
use crate::{
    address::MemberId,
    lifecycle::{
        LifecycleError, ParentSessionChange, SubagentLifecycleState, SubagentManifest,
        SubagentManifestStore,
    },
    structured::sanitize_and_redact_label,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RevivalMode {
    /// Normal cold or warm revival: accepts only [`SubagentLifecycleState::ParkedIdle`].
    ParkedOnly,
    /// Explicit tombstone reopen: accepts only [`SubagentLifecycleState::Killed`].
    KilledOnly,
}

pub(super) fn normalized_key(id: &MemberId) -> String {
    id.as_str().to_ascii_lowercase()
}

pub(super) fn checked_next_revision(
    revision: u64,
    agent_id: &MemberId,
) -> Result<u64, LifecycleError> {
    revision
        .checked_add(1)
        .ok_or_else(|| LifecycleError::RevisionOverflow(agent_id.clone()))
}

pub(super) fn in_flight_cold_revivals(guard: &ManagerState) -> usize {
    guard
        .reviving
        .iter()
        .filter(|key| !guard.entries.contains_key(*key))
        .count()
}

pub(super) fn persist_manifest(
    store: Option<&SubagentManifestStore>,
    manifest: &SubagentManifest,
) -> Result<(), LifecycleError> {
    manifest.validate()?;
    if let Some(store) = store {
        store.save(manifest)?;
    }
    Ok(())
}

pub(super) fn ensure_mutable_active(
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

pub(super) fn validate_revival_candidate(
    agent_id: &MemberId,
    manifest: &SubagentManifest,
    mode: RevivalMode,
) -> Result<(), LifecycleError> {
    match mode {
        RevivalMode::ParkedOnly => {
            if manifest.tombstoned || manifest.state == SubagentLifecycleState::Killed {
                return Err(LifecycleError::Tombstoned(agent_id.clone()));
            }
            if manifest.state != SubagentLifecycleState::ParkedIdle {
                return Err(LifecycleError::InvalidTransition {
                    agent_id: agent_id.clone(),
                    from: manifest.state,
                    to: SubagentLifecycleState::Revived,
                });
            }
        }
        RevivalMode::KilledOnly => {
            if manifest.state != SubagentLifecycleState::Killed {
                return Err(LifecycleError::InvalidTransition {
                    agent_id: agent_id.clone(),
                    from: manifest.state,
                    to: SubagentLifecycleState::Revived,
                });
            }
        }
    }
    Ok(())
}

pub(super) fn sanitize_parent_change(change: ParentSessionChange) -> ParentSessionChange {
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

pub(super) fn select_live_idle_evictions(
    guard: &ManagerState,
    max_live_idle: usize,
) -> Vec<String> {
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
