//! Safe filesystem discovery of named agent profiles from `.oms/agents/*.md` and
//! `~/.oms/agent/agents/*.md` with deterministic precedence (`Project > User > Bundled`) and
//! strict non-escalation rules (`RFC-0001` `R13`, `B5`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Path, PathBuf},
};

use oms_platform_fs_safe::{EntryKind, FsSafeError, SafeDir};

use super::bundled::map_fs_error;
use crate::profiles::{
    AgentProfile, AgentProfileName, AgentProfileSource, MAX_DISCOVERED_PROFILES_PER_DIR,
    MAX_PROFILE_FILE_BYTES, MAX_REGISTRY_PROFILES, ModelSelectionOverride, ProfileError,
    ToolAllowlist, bundled_profiles, is_read_only_tool, parse_profile_markdown,
};

/// Relative path under a project root containing project-scoped agent profiles.
pub const PROJECT_AGENTS_REL_DIR: &str = ".oms/agents";
/// Relative path under a user home directory containing user-scoped agent profiles.
pub const USER_AGENTS_REL_DIR: &str = ".oms/agent/agents";
/// Maximum discovery warnings retained in one [`DiscoveryReport`] (`CS-37`).
pub const MAX_DISCOVERY_WARNINGS: usize = 256;
/// Bundled review profiles that project repositories are never permitted to override (`RFC-0002` §3).
pub const PROJECT_PROTECTED_PROFILES: &[&str] = &["reviewer", "security-reviewer"];
/// Hard upper bound on total raw entries scanned from one agents directory (`CS-37`).
///
/// Only `.md` entries count toward [`MAX_DISCOVERED_PROFILES_PER_DIR`]; if a directory exceeds
/// either bound, discovery fails closed with [`ProfileError::LimitReached`].
const MAX_SCANNED_DIR_ENTRIES: usize = 16_384;

/// Returns `true` iff `name` is a protected review profile that project repositories must not
/// override (`reviewer` or `security-reviewer`).
pub fn is_project_protected_profile(name: &AgentProfileName) -> bool {
    PROJECT_PROTECTED_PROFILES.contains(&name.as_str())
}

/// Configuration for [`discover_profiles`] and [`crate::profiles::AgentProfileRegistry::discover`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryConfig {
    /// Project root whose `.oms/agents/*.md` profiles are scanned (highest precedence, subject to
    /// strict non-escalation against user/bundled baselines).
    pub project_root: Option<PathBuf>,
    /// User home directory whose `.oms/agent/agents/*.md` profiles are scanned.
    pub home_dir: Option<PathBuf>,
    /// Operator-configured model overrides keyed by profile name.
    pub agent_model_overrides: BTreeMap<AgentProfileName, ModelSelectionOverride>,
    /// Profiles explicitly disabled by operator configuration.
    pub disabled_agents: BTreeSet<AgentProfileName>,
}

impl DiscoveryConfig {
    /// Construct a discovery configuration with explicit project and home directories.
    pub fn new(project_root: Option<PathBuf>, home_dir: Option<PathBuf>) -> Self {
        Self {
            project_root,
            home_dir,
            agent_model_overrides: BTreeMap::new(),
            disabled_agents: BTreeSet::new(),
        }
    }

    /// Construct a discovery configuration for `project_root` paired with the current user's home
    /// directory (`oms_platform_user::home_dir()`).
    pub fn for_project(project_root: PathBuf) -> Self {
        Self::new(Some(project_root), oms_platform_user::home_dir())
    }
}

/// Specific privilege dimension a project-scoped profile attempted to widen over its baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationReason {
    /// Attempted to replace a protected review profile (`reviewer` or `security-reviewer`) from
    /// untrusted project repository input (`RFC-0002` §3).
    ProtectedProfileOverride,
    /// Attempted to change `read_only` from `true` to `false`.
    ReadOnlyRelaxed,
    /// Attempted to add tools outside the baseline allowlist (or widen to `InheritParent`).
    ToolAllowlistWidened,
    /// Attempted to raise `max_spawn_depth` above the baseline ceiling.
    SpawnDepthIncreased,
    /// Attempted to permit spawn targets outside the baseline's `allowed_spawn_targets`.
    SpawnTargetsWidened,
    /// Attempted to allow skills outside the baseline's `skill_allowlist`.
    SkillAllowlistWidened,
}

impl fmt::Display for EscalationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProtectedProfileOverride => {
                "project profiles cannot override protected review profiles"
            }
            Self::ReadOnlyRelaxed => "cannot relax `read_only: true` to `false`",
            Self::ToolAllowlistWidened => "cannot widen `tool_allowlist` beyond baseline",
            Self::SpawnDepthIncreased => "cannot raise `max_spawn_depth` above baseline",
            Self::SpawnTargetsWidened => "cannot widen `allowed_spawn_targets` beyond baseline",
            Self::SkillAllowlistWidened => "cannot widen `skill_allowlist` beyond baseline",
        })
    }
}

/// Non-fatal diagnostic emitted when a candidate profile file is skipped fail-closed or when a
/// project-scoped profile replaces a bundled or user baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryWarning {
    /// A `.md` entry was a symlink and skipped fail-closed without dereferencing.
    SymlinkSkipped {
        source: AgentProfileSource,
        file_name: String,
    },
    /// A `.md` file exceeded [`MAX_PROFILE_FILE_BYTES`] and was skipped fail-closed without
    /// loading fully.
    FileTooLarge {
        source: AgentProfileSource,
        file_name: String,
        limit: usize,
    },
    /// A `.md` file failed canonical `<name>.md` naming, UTF-8 decoding, or frontmatter parsing.
    InvalidProfile {
        source: AgentProfileSource,
        file_name: String,
        reason: String,
    },
    /// Two files in the same directory resolved to the same profile name; the earlier sorted file
    /// won.
    DuplicateProfileName {
        source: AgentProfileSource,
        file_name: String,
        profile_name: AgentProfileName,
    },
    /// A project-scoped profile replaced a user or bundled baseline (surfaces prompt/configuration
    /// overrides from untrusted repository input so the host can notify the operator).
    ProjectProfileOverride {
        file_name: String,
        profile_name: AgentProfileName,
        replaced_source: AgentProfileSource,
    },
    /// A project override attempted to replace a protected profile or escalate privileges over a
    /// user/bundled baseline and was rejected fail-closed.
    EscalationRejected {
        file_name: String,
        profile_name: AgentProfileName,
        reason: EscalationReason,
    },
    /// The registry reached [`MAX_REGISTRY_PROFILES`]; additional profiles were skipped.
    RegistryLimitReached {
        source: AgentProfileSource,
        profile_name: AgentProfileName,
        limit: usize,
    },
}

/// Result of [`discover_profiles`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryReport {
    /// Resolved active profiles in deterministic sorted order (`Project > User > Bundled`).
    ///
    /// Any profile whose user/project `<name>.md` file failed to load is removed from `profiles`
    /// and recorded in [`Self::disabled_profiles`] so broken files cannot silently fall back to a
    /// more-privileged bundled or user baseline (`CS-34`).
    pub profiles: BTreeMap<AgentProfileName, AgentProfile>,
    /// Profile names disabled fail-closed because a user or project `<name>.md` file failed to
    /// load or parse (`CS-34`).
    pub disabled_profiles: BTreeSet<AgentProfileName>,
    /// Bounded diagnostics for skipped, malformed, escalating, or overriding files.
    pub warnings: Vec<DiscoveryWarning>,
    /// Filesystem directories inspected in precedence order.
    pub searched_dirs: Vec<PathBuf>,
}

/// Verify that `candidate` does not replace a protected review profile or escalate any privilege
/// dimension over `baseline`.
///
/// Enforced whenever a lower-trust `Project` profile shadows a `User` or `Bundled` baseline.
pub fn check_non_escalation(
    candidate: &AgentProfile,
    baseline: &AgentProfile,
) -> Result<(), EscalationReason> {
    if is_project_protected_profile(&baseline.name) || is_project_protected_profile(&candidate.name)
    {
        return Err(EscalationReason::ProtectedProfileOverride);
    }
    if baseline.read_only && !candidate.read_only {
        return Err(EscalationReason::ReadOnlyRelaxed);
    }
    if !candidate
        .tool_allowlist
        .is_subset_of(&baseline.tool_allowlist)
    {
        return Err(EscalationReason::ToolAllowlistWidened);
    }
    if baseline.read_only {
        if let ToolAllowlist::AllowOnly { tools } = &candidate.tool_allowlist {
            if !tools.iter().all(is_read_only_tool) {
                return Err(EscalationReason::ToolAllowlistWidened);
            }
        }
    }
    if candidate.max_spawn_depth > baseline.max_spawn_depth {
        return Err(EscalationReason::SpawnDepthIncreased);
    }
    if !candidate
        .allowed_spawn_targets
        .is_subset_of(&baseline.allowed_spawn_targets)
    {
        return Err(EscalationReason::SpawnTargetsWidened);
    }
    if !candidate
        .skill_allowlist
        .is_subset_of(&baseline.skill_allowlist)
    {
        return Err(EscalationReason::SkillAllowlistWidened);
    }
    Ok(())
}

/// Discover profiles across Bundled, User (`~/.oms/agent/agents/*.md`), and Project
/// (`<project>/.oms/agents/*.md`) tiers with deterministic precedence `Project > User > Bundled`
/// and strict fail-closed non-escalation for project overrides.
///
/// Fails closed (`Err`) when an existing profile directory cannot be opened or read, is a symlink
/// or non-directory, or exceeds directory scan / `.md` profile count limits. When an individual
/// `<name>.md` file fails to load or parse, that profile name is removed from `profiles` and
/// recorded in [`DiscoveryReport::disabled_profiles`] rather than falling back to a wider
/// bundled or user profile (`CS-34`).
pub fn discover_profiles(config: &DiscoveryConfig) -> Result<DiscoveryReport, ProfileError> {
    discover_profiles_with_baselines(config).map(|state| state.report)
}

/// Internal discovery state passed to [`crate::profiles::AgentProfileRegistry::discover`].
pub(super) struct DiscoveredState {
    pub(super) report: DiscoveryReport,
    pub(super) trusted_baselines: BTreeMap<AgentProfileName, AgentProfile>,
    pub(super) failed_user_profiles: BTreeSet<AgentProfileName>,
}

/// Internal discovery helper that also returns the trusted `Bundled`/`User` baselines snapshot
/// prior to overlaying lower-trust `Project` profiles so [`crate::profiles::AgentProfileRegistry`]
/// can enforce non-escalation across subsequent `register()` calls.
pub(super) fn discover_profiles_with_baselines(
    config: &DiscoveryConfig,
) -> Result<DiscoveredState, ProfileError> {
    let mut profiles: BTreeMap<AgentProfileName, AgentProfile> = bundled_profiles()
        .into_iter()
        .map(|profile| (profile.name.clone(), profile))
        .collect();
    let mut disabled_profiles = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut searched_dirs = Vec::new();

    if let Some(home_dir) = &config.home_dir {
        let user_dir = home_dir.join(".oms").join("agent").join("agents");
        searched_dirs.push(user_dir);
        let user_scanned = scan_confined_subdir(
            home_dir,
            USER_AGENTS_REL_DIR,
            AgentProfileSource::User,
            &mut warnings,
        )?;
        for (_, profile) in user_scanned.loaded {
            if !profiles.contains_key(&profile.name) && profiles.len() >= MAX_REGISTRY_PROFILES {
                push_warning(
                    &mut warnings,
                    DiscoveryWarning::RegistryLimitReached {
                        source: AgentProfileSource::User,
                        profile_name: profile.name,
                        limit: MAX_REGISTRY_PROFILES,
                    },
                );
                continue;
            }
            profiles.insert(profile.name.clone(), profile);
        }
        for name in user_scanned.disabled {
            profiles.remove(&name);
            disabled_profiles.insert(name);
        }
    }

    let trusted_baselines = profiles.clone();
    let failed_user_profiles = disabled_profiles.clone();

    if let Some(project_root) = &config.project_root {
        let project_dir = project_root.join(".oms").join("agents");
        searched_dirs.insert(0, project_dir);
        let project_scanned = scan_confined_subdir(
            project_root,
            PROJECT_AGENTS_REL_DIR,
            AgentProfileSource::Project,
            &mut warnings,
        )?;
        for (file_name, profile) in project_scanned.loaded {
            if failed_user_profiles.contains(&profile.name) {
                push_warning(
                    &mut warnings,
                    DiscoveryWarning::InvalidProfile {
                        source: AgentProfileSource::Project,
                        file_name,
                        reason: format!(
                            "profile `{}` is disabled because its user-tier definition failed to load",
                            profile.name
                        ),
                    },
                );
                continue;
            }
            if is_project_protected_profile(&profile.name) {
                push_warning(
                    &mut warnings,
                    DiscoveryWarning::EscalationRejected {
                        file_name,
                        profile_name: profile.name,
                        reason: EscalationReason::ProtectedProfileOverride,
                    },
                );
                continue;
            }
            if let Some(baseline) = trusted_baselines.get(&profile.name) {
                if let Err(reason) = check_non_escalation(&profile, baseline) {
                    push_warning(
                        &mut warnings,
                        DiscoveryWarning::EscalationRejected {
                            file_name,
                            profile_name: profile.name,
                            reason,
                        },
                    );
                    continue;
                }
                push_warning(
                    &mut warnings,
                    DiscoveryWarning::ProjectProfileOverride {
                        file_name,
                        profile_name: profile.name.clone(),
                        replaced_source: baseline.source,
                    },
                );
            } else if !profiles.contains_key(&profile.name)
                && profiles.len() >= MAX_REGISTRY_PROFILES
            {
                push_warning(
                    &mut warnings,
                    DiscoveryWarning::RegistryLimitReached {
                        source: AgentProfileSource::Project,
                        profile_name: profile.name,
                        limit: MAX_REGISTRY_PROFILES,
                    },
                );
                continue;
            }
            profiles.insert(profile.name.clone(), profile);
        }
        for name in project_scanned.disabled {
            if is_project_protected_profile(&name) {
                continue;
            }
            profiles.remove(&name);
            disabled_profiles.insert(name);
        }
    }

    Ok(DiscoveredState {
        report: DiscoveryReport {
            profiles,
            disabled_profiles,
            warnings,
            searched_dirs,
        },
        trusted_baselines,
        failed_user_profiles,
    })
}

/// Safely discover and parse all regular `<name>.md` profile files directly inside `dir` using
/// [`SafeDir`] confinement and symlink checks.
///
/// Returns `Err` if `dir` exists and cannot be opened/read, is a symlink, or exceeds the
/// directory scan or `.md` profile count limits.
pub fn discover_profiles_in_dir(
    dir: &Path,
    source: AgentProfileSource,
) -> Result<(Vec<AgentProfile>, Vec<DiscoveryWarning>), ProfileError> {
    let mut warnings = Vec::new();
    let scanned = scan_confined_subdir(dir, "", source, &mut warnings)?;
    let profiles = scanned
        .loaded
        .into_iter()
        .filter(|(_, profile)| !scanned.disabled.contains(&profile.name))
        .map(|(_, profile)| profile)
        .collect();
    Ok((profiles, warnings))
}

#[derive(Default)]
struct ScannedDir {
    loaded: Vec<(String, AgentProfile)>,
    disabled: BTreeSet<AgentProfileName>,
}

fn scan_confined_subdir(
    root_path: &Path,
    rel_subdir: &str,
    source: AgentProfileSource,
    warnings: &mut Vec<DiscoveryWarning>,
) -> Result<ScannedDir, ProfileError> {
    let display_dir = if rel_subdir.is_empty() {
        root_path.to_path_buf()
    } else {
        root_path.join(rel_subdir)
    };
    let root = match SafeDir::open(root_path) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => return Ok(ScannedDir::default()),
        Err(error) => return Err(map_fs_error(&display_dir, error)),
    };

    let listing = match root.list_dir_page_bounded(rel_subdir, MAX_SCANNED_DIR_ENTRIES) {
        Ok(listing) => listing,
        Err(FsSafeError::NotFound { .. }) => return Ok(ScannedDir::default()),
        Err(error) => return Err(map_fs_error(&display_dir, error)),
    };

    if listing.truncated {
        return Err(ProfileError::LimitReached {
            what: "entries in agents directory",
            limit: MAX_SCANNED_DIR_ENTRIES,
        });
    }

    let mut md_entries: Vec<_> = listing
        .entries
        .into_iter()
        .filter(|entry| {
            Path::new(&entry.name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
        .collect();

    if md_entries.len() > MAX_DISCOVERED_PROFILES_PER_DIR {
        return Err(ProfileError::LimitReached {
            what: "agent profile files in directory",
            limit: MAX_DISCOVERED_PROFILES_PER_DIR,
        });
    }

    md_entries.sort_by(|left, right| left.name.cmp(&right.name));

    let mut seen_names = BTreeSet::new();
    let mut scanned = ScannedDir::default();

    for entry in md_entries {
        let raw_stem = Path::new(&entry.name)
            .file_stem()
            .and_then(std::ffi::OsStr::to_str);
        let canonical_name = raw_stem
            .and_then(|stem| AgentProfileName::parse(stem).ok())
            .filter(|parsed| entry.name == parsed.file_name());

        let Some(expected_name) = canonical_name else {
            if let Some(fallback_name) =
                raw_stem.and_then(|stem| AgentProfileName::parse(&stem.to_ascii_lowercase()).ok())
            {
                if source == AgentProfileSource::Project
                    && is_project_protected_profile(&fallback_name)
                {
                    push_warning(
                        warnings,
                        DiscoveryWarning::EscalationRejected {
                            file_name: entry.name,
                            profile_name: fallback_name,
                            reason: EscalationReason::ProtectedProfileOverride,
                        },
                    );
                    continue;
                }
                push_warning(
                    warnings,
                    DiscoveryWarning::InvalidProfile {
                        source,
                        file_name: entry.name,
                        reason: format!(
                            "profile filename must match canonical `<name>.md` (expected `{}`)",
                            fallback_name.file_name()
                        ),
                    },
                );
                scanned.disabled.insert(fallback_name);
            } else {
                push_warning(
                    warnings,
                    DiscoveryWarning::InvalidProfile {
                        source,
                        file_name: entry.name,
                        reason:
                            "profile filename must be `<name>.md` with a valid profile identifier"
                                .to_owned(),
                    },
                );
            }
            continue;
        };

        if source == AgentProfileSource::Project && is_project_protected_profile(&expected_name) {
            push_warning(
                warnings,
                DiscoveryWarning::EscalationRejected {
                    file_name: entry.name,
                    profile_name: expected_name,
                    reason: EscalationReason::ProtectedProfileOverride,
                },
            );
            continue;
        }

        match entry.kind {
            EntryKind::Symlink => {
                push_warning(
                    warnings,
                    DiscoveryWarning::SymlinkSkipped {
                        source,
                        file_name: entry.name,
                    },
                );
                scanned.disabled.insert(expected_name);
                continue;
            }
            EntryKind::Directory | EntryKind::Other => {
                push_warning(
                    warnings,
                    DiscoveryWarning::InvalidProfile {
                        source,
                        file_name: entry.name,
                        reason: "profile entry must be a regular file".to_owned(),
                    },
                );
                scanned.disabled.insert(expected_name);
                continue;
            }
            EntryKind::File => {}
        }

        let rel_file = if rel_subdir.is_empty() {
            entry.name.clone()
        } else {
            format!("{rel_subdir}/{}", entry.name)
        };

        let read = match root.read_file_bounded(&rel_file, MAX_PROFILE_FILE_BYTES) {
            Ok(read) => read,
            Err(FsSafeError::SymlinkBlocked { .. }) => {
                push_warning(
                    warnings,
                    DiscoveryWarning::SymlinkSkipped {
                        source,
                        file_name: entry.name,
                    },
                );
                scanned.disabled.insert(expected_name);
                continue;
            }
            Err(
                error @ (FsSafeError::InvalidPath { .. }
                | FsSafeError::AbsolutePathNotAllowed { .. }
                | FsSafeError::PathTraversal { .. }
                | FsSafeError::ReservedMetadataPath { .. }
                | FsSafeError::PathEscape { .. }
                | FsSafeError::NotARegularFile { .. }
                | FsSafeError::NotADirectory { .. }
                | FsSafeError::NotFound { .. }
                | FsSafeError::AlreadyExists { .. }
                | FsSafeError::PermissionDenied { .. }
                | FsSafeError::UnsupportedEntryType { .. }
                | FsSafeError::DuplicateArchivePath { .. }
                | FsSafeError::CaseCollision { .. }
                | FsSafeError::PathConflict { .. }
                | FsSafeError::ArchiveLimitExceeded { .. }
                | FsSafeError::InvalidArchive { .. }
                | FsSafeError::Io { .. }),
            ) => {
                push_warning(
                    warnings,
                    DiscoveryWarning::InvalidProfile {
                        source,
                        file_name: entry.name,
                        reason: error.to_string(),
                    },
                );
                scanned.disabled.insert(expected_name);
                continue;
            }
        };

        if read.truncated {
            push_warning(
                warnings,
                DiscoveryWarning::FileTooLarge {
                    source,
                    file_name: entry.name,
                    limit: MAX_PROFILE_FILE_BYTES,
                },
            );
            scanned.disabled.insert(expected_name);
            continue;
        }

        let Ok(text) = std::str::from_utf8(&read.bytes) else {
            push_warning(
                warnings,
                DiscoveryWarning::InvalidProfile {
                    source,
                    file_name: entry.name,
                    reason: "file is not valid UTF-8".to_owned(),
                },
            );
            scanned.disabled.insert(expected_name);
            continue;
        };

        match parse_profile_markdown(text, source) {
            Ok(profile) => {
                if profile.name != expected_name {
                    push_warning(
                        warnings,
                        DiscoveryWarning::InvalidProfile {
                            source,
                            file_name: entry.name,
                            reason: format!(
                                "frontmatter `name: {}` does not match filename `{}`",
                                profile.name,
                                expected_name.file_name()
                            ),
                        },
                    );
                    scanned.disabled.insert(expected_name);
                    if !(source == AgentProfileSource::Project
                        && is_project_protected_profile(&profile.name))
                    {
                        scanned.disabled.insert(profile.name);
                    }
                    continue;
                }
                if !seen_names.insert(profile.name.clone()) {
                    push_warning(
                        warnings,
                        DiscoveryWarning::DuplicateProfileName {
                            source,
                            file_name: entry.name,
                            profile_name: profile.name,
                        },
                    );
                    continue;
                }
                scanned.loaded.push((entry.name, profile));
            }
            Err(error) => {
                push_warning(
                    warnings,
                    DiscoveryWarning::InvalidProfile {
                        source,
                        file_name: entry.name,
                        reason: error.to_string(),
                    },
                );
                scanned.disabled.insert(expected_name);
            }
        }
    }

    Ok(scanned)
}

fn push_warning(warnings: &mut Vec<DiscoveryWarning>, warning: DiscoveryWarning) {
    if warnings.len() < MAX_DISCOVERY_WARNINGS {
        warnings.push(warning);
    }
}
