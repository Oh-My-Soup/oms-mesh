//! Registry of active OMS agent profiles with operator model overrides and disable lists.

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::ModelRole;
use serde::Serialize;

use super::discovery::{DiscoveredState, discover_profiles_with_baselines};
use crate::profiles::{
    AgentProfile, AgentProfileName, AgentProfileSource, AttenuatedSpawnRights, DiscoveryConfig,
    DiscoveryWarning, EscalationReason, MAX_REGISTRY_PROFILES, ModelOverride, ParentSpawnContext,
    ProfileError, SpawnDenial, attenuate_rights_for_profile, bundled_profiles,
    check_non_escalation, is_project_protected_profile,
};

/// Operator-supplied model selection override for a named agent profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ModelSelectionOverride {
    /// Route the profile to a logical OMS [`ModelRole`].
    Role(ModelRole),
    /// Pin the profile to an explicit [`ModelOverride`] selector.
    Model(ModelOverride),
}

impl ModelSelectionOverride {
    /// Parse `"@<role>"` as [`Self::Role`] or a concrete selector as [`Self::Model`].
    pub fn parse(raw: &str) -> Result<Self, ProfileError> {
        if let Some(role_text) = raw.strip_prefix('@') {
            ModelRole::parse(role_text)
                .map(Self::Role)
                .map_err(|error| ProfileError::InvalidField {
                    field: "model_selection_override",
                    reason: error.to_string(),
                })
        } else {
            ModelOverride::parse(raw).map(Self::Model)
        }
    }
}

/// Effective model resolution result for a profile after applying registry overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum EffectiveModel {
    /// Concrete model selector (from operator `agent_model_overrides` or profile `model_override`).
    Override(ModelOverride),
    /// Logical OMS [`ModelRole`] (from operator `agent_model_overrides` or profile `model_role`).
    Role(ModelRole),
    /// No profile-specific model preference; inherit session default.
    InheritDefault,
}

/// In-memory registry of bundled and discovered [`AgentProfile`]s, operator model overrides, and
/// disabled-agent controls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentProfileRegistry {
    profiles: BTreeMap<AgentProfileName, AgentProfile>,
    trusted_baselines: BTreeMap<AgentProfileName, AgentProfile>,
    failed_user_profiles: BTreeSet<AgentProfileName>,
    agent_model_overrides: BTreeMap<AgentProfileName, ModelSelectionOverride>,
    disabled_agents: BTreeSet<AgentProfileName>,
    discovery_warnings: Vec<DiscoveryWarning>,
}

impl Default for AgentProfileRegistry {
    fn default() -> Self {
        Self::with_bundled()
    }
}

impl AgentProfileRegistry {
    /// Construct a registry seeded with the 5 bundled OMS profiles and no overrides or disables.
    pub fn with_bundled() -> Self {
        let profiles: BTreeMap<AgentProfileName, AgentProfile> = bundled_profiles()
            .into_iter()
            .map(|profile| (profile.name.clone(), profile))
            .collect();
        let trusted_baselines = profiles.clone();
        Self {
            profiles,
            trusted_baselines,
            failed_user_profiles: BTreeSet::new(),
            agent_model_overrides: BTreeMap::new(),
            disabled_agents: BTreeSet::new(),
            discovery_warnings: Vec::new(),
        }
    }

    /// Discover profiles from Bundled, User, and Project tiers and apply `config`'s operator
    /// overrides and disabled-agent list.
    ///
    /// Fails closed (`Err`) when a profile directory is unreadable, a symlink, or exceeds scan
    /// bounds; any individual `<name>.md` profile that fails to load is disabled automatically.
    pub fn discover(config: &DiscoveryConfig) -> Result<Self, ProfileError> {
        if config.agent_model_overrides.len() > MAX_REGISTRY_PROFILES {
            return Err(ProfileError::LimitReached {
                what: "agent_model_overrides",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        if config.disabled_agents.len() > MAX_REGISTRY_PROFILES {
            return Err(ProfileError::LimitReached {
                what: "disabled_agents",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        let DiscoveredState {
            report,
            trusted_baselines,
            failed_user_profiles,
        } = discover_profiles_with_baselines(config)?;
        let mut disabled_agents = config.disabled_agents.clone();
        disabled_agents.extend(report.disabled_profiles);
        Ok(Self {
            profiles: report.profiles,
            trusted_baselines,
            failed_user_profiles,
            agent_model_overrides: config.agent_model_overrides.clone(),
            disabled_agents,
            discovery_warnings: report.warnings,
        })
    }

    /// Register or replace a profile in the registry with an explicit authoritative `source`.
    ///
    /// Ignores any pre-existing `profile.source` value (preventing deserialized payloads from
    /// forging a trusted tier), rejects [`AgentProfileSource::Bundled`], validates bounds, and
    /// enforces protected-profile and strict non-escalation checks whenever a `Project` profile
    /// shadows a retained `User` or `Bundled` trusted baseline.
    pub fn register(
        &mut self,
        mut profile: AgentProfile,
        source: AgentProfileSource,
    ) -> Result<(), ProfileError> {
        profile.validate()?;
        match source {
            AgentProfileSource::Bundled => {
                return Err(ProfileError::InvalidField {
                    field: "source",
                    reason: "bundled profiles are built-in and cannot be registered dynamically"
                        .to_owned(),
                });
            }
            AgentProfileSource::Project => {
                if is_project_protected_profile(&profile.name) {
                    return Err(ProfileError::PrivilegeEscalation {
                        profile: profile.name,
                        reason: EscalationReason::ProtectedProfileOverride,
                    });
                }
                if self.failed_user_profiles.contains(&profile.name) {
                    return Err(ProfileError::InvalidField {
                        field: "profile",
                        reason: format!(
                            "profile `{}` is disabled because its user-tier definition failed to load",
                            profile.name
                        ),
                    });
                }
                if let Some(baseline) = self.trusted_baselines.get(&profile.name) {
                    check_non_escalation(&profile, baseline).map_err(|reason| {
                        ProfileError::PrivilegeEscalation {
                            profile: profile.name.clone(),
                            reason,
                        }
                    })?;
                }
            }
            AgentProfileSource::User => {}
        }
        if !self.profiles.contains_key(&profile.name)
            && self.profiles.len() >= MAX_REGISTRY_PROFILES
        {
            return Err(ProfileError::LimitReached {
                what: "registered agent profiles",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        profile.source = source;
        if source == AgentProfileSource::User {
            self.failed_user_profiles.remove(&profile.name);
            self.trusted_baselines
                .insert(profile.name.clone(), profile.clone());
        }
        self.profiles.insert(profile.name.clone(), profile);
        Ok(())
    }

    /// Configure an operator model override for `name`. Operator overrides always take precedence
    /// over profile-declared `model_override` and `model_role` (including project profiles).
    pub fn set_model_override(
        &mut self,
        name: AgentProfileName,
        selection: ModelSelectionOverride,
    ) -> Result<(), ProfileError> {
        if !self.agent_model_overrides.contains_key(&name)
            && self.agent_model_overrides.len() >= MAX_REGISTRY_PROFILES
        {
            return Err(ProfileError::LimitReached {
                what: "agent_model_overrides",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        self.agent_model_overrides.insert(name, selection);
        Ok(())
    }

    /// Remove any operator model override for `name`.
    pub fn clear_model_override(
        &mut self,
        name: &AgentProfileName,
    ) -> Option<ModelSelectionOverride> {
        self.agent_model_overrides.remove(name)
    }

    /// Configured operator model overrides keyed by profile name.
    pub fn agent_model_overrides(&self) -> &BTreeMap<AgentProfileName, ModelSelectionOverride> {
        &self.agent_model_overrides
    }

    /// Disable an agent profile so it cannot be spawned or listed as active.
    pub fn disable_agent(&mut self, name: AgentProfileName) -> Result<(), ProfileError> {
        if !self.disabled_agents.contains(&name)
            && self.disabled_agents.len() >= MAX_REGISTRY_PROFILES
        {
            return Err(ProfileError::LimitReached {
                what: "disabled_agents",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        self.disabled_agents.insert(name);
        Ok(())
    }

    /// Re-enable a previously disabled agent profile.
    pub fn enable_agent(&mut self, name: &AgentProfileName) -> bool {
        self.disabled_agents.remove(name)
    }

    /// Configured set of disabled agent profile names.
    pub fn disabled_agents(&self) -> &BTreeSet<AgentProfileName> {
        &self.disabled_agents
    }

    /// Returns `true` if `name` is explicitly disabled.
    pub fn is_disabled(&self, name: &AgentProfileName) -> bool {
        self.disabled_agents.contains(name)
    }

    /// Returns `true` if `name` exists in the registry and is not disabled.
    pub fn is_enabled(&self, name: &AgentProfileName) -> bool {
        self.profiles.contains_key(name) && !self.is_disabled(name)
    }

    /// Look up a profile by name regardless of whether it is disabled.
    pub fn get(&self, name: &AgentProfileName) -> Option<&AgentProfile> {
        self.profiles.get(name)
    }

    /// Look up a profile by name only when it is enabled.
    pub fn get_enabled(&self, name: &AgentProfileName) -> Option<&AgentProfile> {
        if self.is_disabled(name) {
            None
        } else {
            self.profiles.get(name)
        }
    }

    /// Resolve the effective model selection for `name`:
    /// `agent_model_overrides > profile.model_override > profile.model_role > InheritDefault`.
    pub fn effective_model(&self, name: &AgentProfileName) -> Option<EffectiveModel> {
        let profile = self.profiles.get(name)?;
        if let Some(override_entry) = self.agent_model_overrides.get(name) {
            return Some(match override_entry {
                ModelSelectionOverride::Model(model) => EffectiveModel::Override(model.clone()),
                ModelSelectionOverride::Role(role) => EffectiveModel::Role(role.clone()),
            });
        }
        if let Some(model) = &profile.model_override {
            return Some(EffectiveModel::Override(model.clone()));
        }
        if let Some(role) = &profile.model_role {
            return Some(EffectiveModel::Role(role.clone()));
        }
        Some(EffectiveModel::InheritDefault)
    }

    /// Iterate over all registered profiles (including disabled ones) in deterministic name order.
    pub fn profiles(&self) -> impl Iterator<Item = &AgentProfile> {
        self.profiles.values()
    }

    /// Iterate over all enabled profiles in deterministic name order.
    pub fn enabled_profiles(&self) -> impl Iterator<Item = &AgentProfile> {
        self.profiles
            .values()
            .filter(|profile| !self.disabled_agents.contains(&profile.name))
    }

    /// Non-fatal diagnostics captured during the last [`Self::discover`] call.
    pub fn discovery_warnings(&self) -> &[DiscoveryWarning] {
        &self.discovery_warnings
    }

    /// Authorize and attenuate spawn rights for `target` under `parent`, failing closed if `target`
    /// is disabled, unknown, disallowed, cyclic, or over recursion depth.
    pub fn attenuate_spawn(
        &self,
        parent: &ParentSpawnContext,
        target: &AgentProfileName,
    ) -> Result<AttenuatedSpawnRights, SpawnDenial> {
        if self.is_disabled(target) {
            return Err(SpawnDenial::ProfileDisabled(target.clone()));
        }
        let profile = self
            .get(target)
            .ok_or_else(|| SpawnDenial::UnknownProfile(target.clone()))?;
        attenuate_rights_for_profile(parent, profile)
    }
}
