//! Safe filesystem discovery of named agent profiles from `.oms/agents/*.md` and
//! `~/.oms/agent/agents/*.md` with deterministic precedence (`Project > User > Bundled`) and
//! strict non-escalation rules (`RFC-0001` `R13`, `B5`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Path, PathBuf},
};

use oms_platform_fs_safe::{EntryKind, FsSafeError, SafeDir};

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
            Self::ReadOnlyRelaxed => "cannot relax `read_only: true` to `false`",
            Self::ToolAllowlistWidened => "cannot widen `tool_allowlist` beyond baseline",
            Self::SpawnDepthIncreased => "cannot raise `max_spawn_depth` above baseline",
            Self::SpawnTargetsWidened => "cannot widen `allowed_spawn_targets` beyond baseline",
            Self::SkillAllowlistWidened => "cannot widen `skill_allowlist` beyond baseline",
        })
    }
}

/// Non-fatal diagnostic emitted when a candidate directory or profile file is skipped fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryWarning {
    /// A root or `.oms/.../agents` directory failed symlink or directory confinement checks.
    UnsafeDirectory {
        source: AgentProfileSource,
        path: PathBuf,
        reason: String,
    },
    /// A `.md` entry was a symlink and skipped without dereferencing.
    SymlinkSkipped {
        source: AgentProfileSource,
        file_name: String,
    },
    /// A `.md` file exceeded [`MAX_PROFILE_FILE_BYTES`] and was skipped without loading fully.
    FileTooLarge {
        source: AgentProfileSource,
        file_name: String,
        limit: usize,
    },
    /// A `.md` file failed UTF-8 decoding or frontmatter parsing.
    InvalidProfile {
        source: AgentProfileSource,
        file_name: String,
        reason: String,
    },
    /// Two files in the same directory declared the same profile name; the earlier sorted file won.
    DuplicateProfileName {
        source: AgentProfileSource,
        file_name: String,
        profile_name: AgentProfileName,
    },
    /// A directory held more than [`MAX_DISCOVERED_PROFILES_PER_DIR`] entries and was truncated.
    DirectoryTruncated {
        source: AgentProfileSource,
        path: PathBuf,
        limit: usize,
    },
    /// A project override attempted to escalate privileges over a user/bundled baseline and was
    /// rejected fail-closed.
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
    /// Resolved profiles in deterministic sorted order (`Project > User > Bundled`).
    pub profiles: BTreeMap<AgentProfileName, AgentProfile>,
    /// Bounded diagnostics for any skipped, malformed, unsafe, or escalating files.
    pub warnings: Vec<DiscoveryWarning>,
    /// Filesystem directories inspected in precedence order.
    pub searched_dirs: Vec<PathBuf>,
}

/// Verify that `candidate` does not escalate any privilege dimension over `baseline`.
///
/// Enforced whenever a lower-trust `Project` profile shadows a `User` or `Bundled` baseline.
pub fn check_non_escalation(
    candidate: &AgentProfile,
    baseline: &AgentProfile,
) -> Result<(), EscalationReason> {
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
/// and strict non-escalation for project overrides.
pub fn discover_profiles(config: &DiscoveryConfig) -> Result<DiscoveryReport, ProfileError> {
    Ok(discover_profiles_with_baselines(config).0)
}

/// Internal discovery helper that also returns the trusted `Bundled`/`User` baselines snapshot
/// prior to overlaying lower-trust `Project` profiles so [`crate::profiles::AgentProfileRegistry`]
/// can enforce non-escalation across subsequent `register()` calls.
pub(super) fn discover_profiles_with_baselines(
    config: &DiscoveryConfig,
) -> (DiscoveryReport, BTreeMap<AgentProfileName, AgentProfile>) {
    let mut profiles: BTreeMap<AgentProfileName, AgentProfile> = bundled_profiles()
        .into_iter()
        .map(|profile| (profile.name.clone(), profile))
        .collect();
    let mut warnings = Vec::new();
    let mut searched_dirs = Vec::new();

    if let Some(home_dir) = &config.home_dir {
        let user_dir = home_dir.join(".oms").join("agent").join("agents");
        searched_dirs.push(user_dir);
        let user_loaded = scan_confined_subdir(
            home_dir,
            USER_AGENTS_REL_DIR,
            AgentProfileSource::User,
            &mut warnings,
        );
        for (_, profile) in user_loaded {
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
    }

    let trusted_baselines = profiles.clone();

    if let Some(project_root) = &config.project_root {
        let project_dir = project_root.join(".oms").join("agents");
        searched_dirs.insert(0, project_dir);
        let project_loaded = scan_confined_subdir(
            project_root,
            PROJECT_AGENTS_REL_DIR,
            AgentProfileSource::Project,
            &mut warnings,
        );
        for (file_name, profile) in project_loaded {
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
            } else if profiles.len() >= MAX_REGISTRY_PROFILES {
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
    }

    (
        DiscoveryReport {
            profiles,
            warnings,
            searched_dirs,
        },
        trusted_baselines,
    )
}

/// Safely discover and parse all regular `*.md` profile files directly inside `dir` using
/// [`SafeDir`] confinement and symlink checks.
pub fn discover_profiles_in_dir(
    dir: &Path,
    source: AgentProfileSource,
) -> Result<(Vec<AgentProfile>, Vec<DiscoveryWarning>), ProfileError> {
    let mut warnings = Vec::new();
    let loaded = scan_confined_subdir(dir, "", source, &mut warnings);
    let profiles = loaded.into_iter().map(|(_, profile)| profile).collect();
    Ok((profiles, warnings))
}

fn scan_confined_subdir(
    root_path: &Path,
    rel_subdir: &str,
    source: AgentProfileSource,
    warnings: &mut Vec<DiscoveryWarning>,
) -> Vec<(String, AgentProfile)> {
    let display_dir = if rel_subdir.is_empty() {
        root_path.to_path_buf()
    } else {
        root_path.join(rel_subdir)
    };
    let root = match SafeDir::open(root_path) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => return Vec::new(),
        Err(error) => {
            push_warning(
                warnings,
                DiscoveryWarning::UnsafeDirectory {
                    source,
                    path: display_dir,
                    reason: error.to_string(),
                },
            );
            return Vec::new();
        }
    };

    let listing = match root.list_dir_page_bounded(rel_subdir, MAX_DISCOVERED_PROFILES_PER_DIR) {
        Ok(listing) => listing,
        Err(FsSafeError::NotFound { .. }) => return Vec::new(),
        Err(error) => {
            push_warning(
                warnings,
                DiscoveryWarning::UnsafeDirectory {
                    source,
                    path: display_dir,
                    reason: error.to_string(),
                },
            );
            return Vec::new();
        }
    };

    if listing.truncated {
        push_warning(
            warnings,
            DiscoveryWarning::DirectoryTruncated {
                source,
                path: display_dir,
                limit: MAX_DISCOVERED_PROFILES_PER_DIR,
            },
        );
    }

    let mut entries = listing.entries;
    entries.sort_by(|left, right| left.name.cmp(&right.name));

    let mut seen_names = BTreeSet::new();
    let mut loaded = Vec::new();

    for entry in entries {
        if !Path::new(&entry.name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        {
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
                continue;
            }
            EntryKind::Directory | EntryKind::Other => continue,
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
                continue;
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
            continue;
        };

        match parse_profile_markdown(text, source) {
            Ok(profile) => {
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
                loaded.push((entry.name, profile));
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
            }
        }
    }

    loaded
}

fn push_warning(warnings: &mut Vec<DiscoveryWarning>, warning: DiscoveryWarning) {
    if warnings.len() < MAX_DISCOVERY_WARNINGS {
        warnings.push(warning);
    }
}
