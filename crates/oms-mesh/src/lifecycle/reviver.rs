//! Configuration, request/result types, and cold-revival traits for
//! [`super::SubagentLifecycleManager`].

use std::path::PathBuf;

use async_trait::async_trait;
use oms_contracts::{BranchId, RelativeResourcePath, SessionId};
use serde::{Deserialize, Serialize};

use crate::{
    address::MemberId,
    lifecycle::{LifecycleError, SubagentManifest},
    profiles::AgentProfileName,
    structured::OutputSchemaSpec,
    text::Label,
};

/// Default idle TTL before an idle subagent is parked to disk (5 minutes).
pub const DEFAULT_IDLE_TTL_MS: u64 = 5 * 60 * 1_000;
/// Default cap on live idle subagents retained in memory before parking the longest-idle one.
pub const DEFAULT_MAX_LIVE_IDLE: usize = 8;
/// Hard cap on total managed subagents tracked by one [`super::SubagentLifecycleManager`] (`CS-37`).
pub const MAX_MANAGED_AGENTS: usize = 512;

/// Configuration for [`super::SubagentLifecycleManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleConfig {
    /// Idle TTL in milliseconds before parking (`0` disables automatic TTL parking).
    pub idle_ttl_ms: u64,
    /// Maximum live idle subagents kept warm in memory (`0` disables the live-idle cap).
    pub max_live_idle: usize,
    /// Maximum total managed subagents tracked in memory (`1..=MAX_MANAGED_AGENTS`).
    pub max_managed_agents: usize,
    /// When `true`, [`super::SubagentLifecycleManager::sweep_idle_ttl`] also parks quiescent
    /// `Running` subagents whose last activity exceeds `idle_ttl_ms` (`Running -> ParkedIdle`).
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

/// Result returned by [`super::SubagentLifecycleManager::revive`] or
/// [`super::SubagentLifecycleManager::reopen_killed`].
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
