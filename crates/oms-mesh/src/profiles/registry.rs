//! Registry of active OMS agent profiles with operator model overrides and profile disable lists.

use std::collections::{BTreeMap, BTreeSet};

use super::discovery::{DiscoveredState, discover_profiles_with_baselines};
use crate::profiles::{
    AgentProfile, AgentProfileName, AgentProfileSource, AttenuatedSpawnRights, DiscoveryConfig,
    DiscoveryWarning, EscalationReason, MAX_REGISTRY_PROFILES, ModelSelection, ParentSpawnContext,
    ProfileError, SpawnDenial, attenuate_rights_for_profile, bundled_profiles,
    check_non_escalation, is_project_protected_profile,
};

/// In-memory registry of bundled and discovered [`AgentProfile`]s, operator model overrides, and
/// disabled-profile controls.
///
/// Profiles disabled because their on-disk definition failed to load are tracked separately from
/// operator-configured [`Self::disabled_profiles`] so registering a valid replacement restores
/// availability without erasing explicit operator disable choices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentProfileRegistry {
    profiles: BTreeMap<AgentProfileName, AgentProfile>,
    trusted_baselines: BTreeMap<AgentProfileName, AgentProfile>,
    failed_user_profiles: BTreeSet<AgentProfileName>,
    failed_project_profiles: BTreeSet<AgentProfileName>,
    model_overrides: BTreeMap<AgentProfileName, ModelSelection>,
    disabled_profiles: BTreeSet<AgentProfileName>,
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
            failed_project_profiles: BTreeSet::new(),
            model_overrides: BTreeMap::new(),
            disabled_profiles: BTreeSet::new(),
            discovery_warnings: Vec::new(),
        }
    }

    /// Discover profiles from Bundled, User, and Project tiers and apply `config`'s operator
    /// overrides and disabled-profile list.
    ///
    /// Fails closed (`Err(ProfileError::DiscoveryFailed { .. })`) when a profile directory is
    /// unreadable, a symlink, exceeds scan bounds, or contains an unparseable non-canonical user
    /// profile file; any individual profile that fails to load is recorded as failed without
    /// modifying operator [`Self::disabled_profiles`].
    pub fn discover(config: &DiscoveryConfig) -> Result<Self, ProfileError> {
        if config.model_overrides.len() > MAX_REGISTRY_PROFILES {
            return Err(ProfileError::LimitReached {
                what: "model_overrides",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        if config.disabled_profiles.len() > MAX_REGISTRY_PROFILES {
            return Err(ProfileError::LimitReached {
                what: "disabled_profiles",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        let DiscoveredState {
            report,
            trusted_baselines,
            failed_user_profiles,
            failed_project_profiles,
        } = discover_profiles_with_baselines(config)?;
        Ok(Self {
            profiles: report.profiles,
            trusted_baselines,
            failed_user_profiles,
            failed_project_profiles,
            model_overrides: config.model_overrides.clone(),
            disabled_profiles: config.disabled_profiles.clone(),
            discovery_warnings: report.warnings,
        })
    }

    /// Register or replace a profile in the registry with an explicit authoritative `source`.
    ///
    /// Ignores any pre-existing `profile.source` value, rejects [`AgentProfileSource::Bundled`],
    /// validates bounds, enforces protected-profile and strict non-escalation checks whenever a
    /// `Project` profile shadows a retained `User` or `Bundled` trusted baseline, and clears any
    /// prior load failure for that profile at the same or lower tier without modifying operator
    /// [`Self::disabled_profiles`].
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
        match source {
            AgentProfileSource::User => {
                self.failed_user_profiles.remove(&profile.name);
                self.failed_project_profiles.remove(&profile.name);
                self.trusted_baselines
                    .insert(profile.name.clone(), profile.clone());
            }
            AgentProfileSource::Project => {
                self.failed_project_profiles.remove(&profile.name);
            }
            AgentProfileSource::Bundled => {}
        }
        self.profiles.insert(profile.name.clone(), profile);
        Ok(())
    }

    /// Configure an operator model override for `name`. Operator overrides always take precedence
    /// over profile-declared `model` preferences (including project profiles).
    pub fn set_model_override(
        &mut self,
        name: AgentProfileName,
        selection: ModelSelection,
    ) -> Result<(), ProfileError> {
        if !self.model_overrides.contains_key(&name)
            && self.model_overrides.len() >= MAX_REGISTRY_PROFILES
        {
            return Err(ProfileError::LimitReached {
                what: "model_overrides",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        self.model_overrides.insert(name, selection);
        Ok(())
    }

    /// Remove any operator model override for `name`.
    pub fn clear_model_override(&mut self, name: &AgentProfileName) -> Option<ModelSelection> {
        self.model_overrides.remove(name)
    }

    /// Configured operator model overrides keyed by profile name.
    pub fn model_overrides(&self) -> &BTreeMap<AgentProfileName, ModelSelection> {
        &self.model_overrides
    }

    /// Disable a profile in operator configuration so it cannot be spawned or listed as active.
    pub fn disable_profile(&mut self, name: AgentProfileName) -> Result<(), ProfileError> {
        if !self.disabled_profiles.contains(&name)
            && self.disabled_profiles.len() >= MAX_REGISTRY_PROFILES
        {
            return Err(ProfileError::LimitReached {
                what: "disabled_profiles",
                limit: MAX_REGISTRY_PROFILES,
            });
        }
        self.disabled_profiles.insert(name);
        Ok(())
    }

    /// Re-enable a profile that was disabled in operator configuration.
    ///
    /// Does not clear on-disk load failures; register a valid profile via [`Self::register`] to
    /// recover a failed profile.
    pub fn enable_profile(&mut self, name: &AgentProfileName) -> bool {
        self.disabled_profiles.remove(name)
    }

    /// Profiles explicitly disabled by operator configuration.
    pub fn disabled_profiles(&self) -> &BTreeSet<AgentProfileName> {
        &self.disabled_profiles
    }

    /// Iterate over profile names disabled fail-closed due to on-disk load failures.
    pub fn failed_profiles(&self) -> impl Iterator<Item = &AgentProfileName> {
        self.failed_user_profiles
            .union(&self.failed_project_profiles)
    }

    /// Returns `true` if `name` is explicitly disabled in operator configuration.
    pub fn is_disabled(&self, name: &AgentProfileName) -> bool {
        self.disabled_profiles.contains(name)
    }

    /// Returns `true` if `name` failed to load during discovery and has not been replaced by a
    /// valid registration.
    pub fn is_failed(&self, name: &AgentProfileName) -> bool {
        self.failed_user_profiles.contains(name) || self.failed_project_profiles.contains(name)
    }

    /// Returns `true` if `name` exists in the registry and is neither operator-disabled nor failed.
    pub fn is_enabled(&self, name: &AgentProfileName) -> bool {
        self.profiles.contains_key(name) && !self.is_disabled(name) && !self.is_failed(name)
    }

    /// Look up a profile by name regardless of whether it is disabled.
    pub fn get(&self, name: &AgentProfileName) -> Option<&AgentProfile> {
        self.profiles.get(name)
    }

    /// Look up a profile by name only when it is enabled.
    pub fn get_enabled(&self, name: &AgentProfileName) -> Option<&AgentProfile> {
        if self.is_disabled(name) || self.is_failed(name) {
            None
        } else {
            self.profiles.get(name)
        }
    }

    /// Resolve the effective model selection for `name`:
    /// `model_overrides > profile.model > None` (inherit session default).
    ///
    /// Returns `None` if the profile is unknown or inherits the session default model.
    pub fn effective_model(&self, name: &AgentProfileName) -> Option<ModelSelection> {
        let profile = self.profiles.get(name)?;
        if let Some(override_entry) = self.model_overrides.get(name) {
            return Some(override_entry.clone());
        }
        profile.model.clone()
    }

    /// Iterate over all registered profiles (including disabled ones) in deterministic name order.
    pub fn profiles(&self) -> impl Iterator<Item = &AgentProfile> {
        self.profiles.values()
    }

    /// Iterate over all enabled profiles in deterministic name order.
    pub fn enabled_profiles(&self) -> impl Iterator<Item = &AgentProfile> {
        self.profiles
            .values()
            .filter(|profile| !self.is_disabled(&profile.name) && !self.is_failed(&profile.name))
    }

    /// Non-fatal diagnostics captured during the last [`Self::discover`] call.
    pub fn discovery_warnings(&self) -> &[DiscoveryWarning] {
        &self.discovery_warnings
    }

    /// Authorize and attenuate spawn rights for `target` under `parent`, failing closed if `target`
    /// is disabled, failed to load, unknown, disallowed, cyclic, or over recursion depth.
    pub fn attenuate_spawn(
        &self,
        parent: &ParentSpawnContext,
        target: &AgentProfileName,
    ) -> Result<AttenuatedSpawnRights, SpawnDenial> {
        if self.is_disabled(target) || self.is_failed(target) {
            return Err(SpawnDenial::ProfileDisabled(target.clone()));
        }
        let profile = self
            .get(target)
            .ok_or_else(|| SpawnDenial::UnknownProfile(target.clone()))?;
        attenuate_rights_for_profile(parent, profile)
    }
}
