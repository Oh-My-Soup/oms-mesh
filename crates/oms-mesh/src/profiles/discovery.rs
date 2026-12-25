//! Safe filesystem discovery of named agent profiles from `<project>/.oms/agents/*.md` and
//! `<agent_dir>/agents/*.md` (`$OMS_AGENT_DIR/agents` or `~/.oms/agent/agents`) with deterministic
//! precedence (`Project > User > Bundled`) and strict non-escalation rules (`RFC-0001` `R13`,
//! `B5`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs, io,
    path::{Path, PathBuf},
};

use oms_platform_fs_safe::{DirEntryInfo, EntryKind, FsSafeError, SafeDir};

use super::bundled::{map_fs_error, resolve_fs_error_path};
use crate::profiles::{
    AgentProfile, AgentProfileName, AgentProfileSource, MAX_DISCOVERED_PROFILES_PER_DIR,
    MAX_PROFILE_FILE_BYTES, MAX_REGISTRY_PROFILES, ModelSelection, ProfileError, bundled_profiles,
    parse_profile_markdown,
};

/// Relative path under a project root containing project-scoped agent profiles.
pub const PROJECT_AGENTS_REL_DIR: &str = ".oms/agents";
/// Relative path under a user agent directory (`$OMS_AGENT_DIR` or `~/.oms/agent`) containing
/// user-scoped agent profiles.
pub const USER_AGENTS_REL_DIR: &str = "agents";
/// Maximum discovery warnings retained in one [`DiscoveryReport`] (`CS-37`), not counting
/// [`DiscoveryWarning::ProjectProfileOverride`]. There is at most one of those per profile file.
pub const MAX_DISCOVERY_WARNINGS: usize = 256;
/// Bundled review profiles that project repositories are never permitted to override (`RFC-0002` §3).
pub const PROJECT_PROTECTED_PROFILES: &[&str] = &["reviewer", "security-reviewer"];
/// Hard upper bound on total raw entries scanned from one agents directory (`CS-37`).
///
/// Only `.md` entries count toward [`MAX_DISCOVERED_PROFILES_PER_DIR`]; if a directory exceeds
/// either bound, discovery fails closed with [`ProfileError::DiscoveryFailed`].
const MAX_SCANNED_DIR_ENTRIES: usize = 16_384;

/// Resolve the default user OMS agent directory (`$OMS_AGENT_DIR` if set and non-empty, otherwise
/// `~/.oms/agent`).
pub fn default_agent_dir() -> Option<PathBuf> {
    resolve_agent_dir(
        std::env::var_os("OMS_AGENT_DIR"),
        oms_platform_user::home_dir(),
    )
}

fn resolve_agent_dir(
    env_override: Option<std::ffi::OsString>,
    home_dir: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(custom) = env_override {
        if let Some(text) = custom.to_str() {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        } else if !custom.is_empty() {
            return Some(PathBuf::from(custom));
        }
    }
    home_dir.map(|home| home.join(".oms").join("agent"))
}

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
    /// User agent directory (`$OMS_AGENT_DIR` or `~/.oms/agent`) whose `agents/*.md` profiles are
    /// scanned.
    pub agent_dir: Option<PathBuf>,
    /// Operator-configured model overrides keyed by profile name.
    pub model_overrides: BTreeMap<AgentProfileName, ModelSelection>,
    /// Profiles explicitly disabled by operator configuration.
    pub disabled_profiles: BTreeSet<AgentProfileName>,
}

impl DiscoveryConfig {
    /// Construct a discovery configuration with explicit project and user agent directories.
    pub fn new(project_root: Option<PathBuf>, agent_dir: Option<PathBuf>) -> Self {
        Self {
            project_root,
            agent_dir,
            model_overrides: BTreeMap::new(),
            disabled_profiles: BTreeSet::new(),
        }
    }

    /// Construct a discovery configuration for `project_root` paired with [`default_agent_dir`].
    pub fn for_project(project_root: PathBuf) -> Self {
        Self::new(Some(project_root), default_agent_dir())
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
    /// Attempted to add tools outside the baseline allowlist (or widen to `All`).
    ToolAllowlistWidened,
    /// Attempted to raise `max_generations_below` above the baseline ceiling.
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
            Self::SpawnDepthIncreased => "cannot raise `max_generations_below` above baseline",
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
    /// Any profile whose user/project profile file failed to load is removed from `profiles` and
    /// recorded in [`Self::failed_profiles`] so broken or misnamed files cannot silently fall back
    /// to a more-privileged bundled or user baseline (`CS-34`).
    pub profiles: BTreeMap<AgentProfileName, AgentProfile>,
    /// Profile names disabled fail-closed because a user or project profile file failed to load or
    /// used a non-canonical filename (`CS-34`).
    pub failed_profiles: BTreeSet<AgentProfileName>,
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
    if candidate.max_generations_below > baseline.max_generations_below {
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

/// Discover profiles across Bundled, User (`<agent_dir>/agents/*.md`), and Project
/// (`<project>/.oms/agents/*.md`) tiers with deterministic precedence `Project > User > Bundled`
/// and strict fail-closed non-escalation for project overrides.
///
/// Canonicalizes `agent_dir` and `project_root` via [`oms_platform_user::canonicalize`] before
/// opening them with [`SafeDir`], so symlinked home, agent, or project root paths work while
/// symlinks beneath them are refused fail-closed.
///
/// Fails closed (`Err(ProfileError::DiscoveryFailed { origin, path, cause })`) when an existing
/// profile directory cannot be opened or read, is a symlink or non-directory, exceeds directory
/// scan or `.md` profile count limits, or contains an unparseable non-canonical user `.md` file
/// whose target profile name cannot be determined (`CS-34`).
pub fn discover_profiles(config: &DiscoveryConfig) -> Result<DiscoveryReport, ProfileError> {
    discover_profiles_with_baselines(config).map(|state| state.report)
}

/// Internal discovery state passed to [`crate::profiles::AgentProfileRegistry::discover`].
pub(super) struct DiscoveredState {
    pub(super) report: DiscoveryReport,
    pub(super) trusted_baselines: BTreeMap<AgentProfileName, AgentProfile>,
    pub(super) failed_user_profiles: BTreeSet<AgentProfileName>,
    pub(super) failed_project_profiles: BTreeSet<AgentProfileName>,
}

/// Internal discovery helper that also returns the trusted `Bundled`/`User` baselines snapshot
/// and per-tier failed sets prior to overlaying lower-trust `Project` profiles so
/// [`crate::profiles::AgentProfileRegistry`] can enforce non-escalation and cleanly separate
/// load failures from operator-disabled profiles across subsequent `register()` calls.
pub(super) fn discover_profiles_with_baselines(
    config: &DiscoveryConfig,
) -> Result<DiscoveredState, ProfileError> {
    let mut profiles: BTreeMap<AgentProfileName, AgentProfile> = bundled_profiles()
        .into_iter()
        .map(|profile| (profile.name.clone(), profile))
        .collect();
    let mut failed_user_profiles = BTreeSet::new();
    let mut failed_project_profiles = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut searched_dirs = Vec::new();

    if let Some(agent_dir) = &config.agent_dir {
        let user_dir = agent_dir.join(USER_AGENTS_REL_DIR);
        searched_dirs.push(user_dir);
        let user_scanned = scan_confined_subdir(
            agent_dir,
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
        for name in user_scanned.failed {
            profiles.remove(&name);
            failed_user_profiles.insert(name);
        }
    }

    let trusted_baselines = profiles.clone();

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
                // Always kept, or a repository could hide it behind many broken files.
                warnings.push(DiscoveryWarning::ProjectProfileOverride {
                    file_name,
                    profile_name: profile.name.clone(),
                    replaced_source: baseline.source,
                });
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
        for name in project_scanned.failed {
            profiles.remove(&name);
            failed_project_profiles.insert(name);
        }
    }

    let failed_profiles: BTreeSet<AgentProfileName> = failed_user_profiles
        .union(&failed_project_profiles)
        .cloned()
        .collect();

    Ok(DiscoveredState {
        report: DiscoveryReport {
            profiles,
            failed_profiles,
            warnings,
            searched_dirs,
        },
        trusted_baselines,
        failed_user_profiles,
        failed_project_profiles,
    })
}

#[derive(Default)]
struct ScannedDir {
    loaded: Vec<(String, AgentProfile)>,
    failed: BTreeSet<AgentProfileName>,
}

enum EntryReadFailure {
    Symlink,
    NotRegularFile,
    FsError(FsSafeError),
    TooLarge,
    InvalidUtf8,
    ParseError(ProfileError),
}

impl EntryReadFailure {
    fn into_warning(self, source: AgentProfileSource, file_name: String) -> DiscoveryWarning {
        match self {
            Self::Symlink => DiscoveryWarning::SymlinkSkipped { source, file_name },
            Self::NotRegularFile => DiscoveryWarning::InvalidProfile {
                source,
                file_name,
                reason: "profile entry must be a regular file".to_owned(),
            },
            Self::FsError(error) => DiscoveryWarning::InvalidProfile {
                source,
                file_name,
                reason: error.to_string(),
            },
            Self::TooLarge => DiscoveryWarning::FileTooLarge {
                source,
                file_name,
                limit: MAX_PROFILE_FILE_BYTES,
            },
            Self::InvalidUtf8 => DiscoveryWarning::InvalidProfile {
                source,
                file_name,
                reason: "file is not valid UTF-8".to_owned(),
            },
            Self::ParseError(error) => DiscoveryWarning::InvalidProfile {
                source,
                file_name,
                reason: error.to_string(),
            },
        }
    }

    fn into_profile_error(self, root_dir: &Path, full_path: &Path) -> ProfileError {
        match self {
            Self::Symlink => ProfileError::UnsafePath {
                path: full_path.to_path_buf(),
                reason: "symlink blocked".to_owned(),
            },
            Self::NotRegularFile => ProfileError::UnsafePath {
                path: full_path.to_path_buf(),
                reason: "profile entry must be a regular file".to_owned(),
            },
            Self::FsError(error) => map_fs_error(root_dir, full_path, error),
            Self::TooLarge => ProfileError::TooLarge {
                what: "agent profile file",
                size: MAX_PROFILE_FILE_BYTES.saturating_add(1),
                limit: MAX_PROFILE_FILE_BYTES,
            },
            Self::InvalidUtf8 => ProfileError::InvalidField {
                field: "agent profile file",
                reason: "file is not valid UTF-8".to_owned(),
            },
            Self::ParseError(error) => error,
        }
    }
}

fn read_and_parse_profile_entry(
    root: &SafeDir,
    rel_subdir: &str,
    entry: &DirEntryInfo,
    source: AgentProfileSource,
) -> Result<AgentProfile, EntryReadFailure> {
    match entry.kind {
        EntryKind::Symlink => return Err(EntryReadFailure::Symlink),
        EntryKind::Directory | EntryKind::Other => return Err(EntryReadFailure::NotRegularFile),
        EntryKind::File => {}
    }

    let rel_file = if rel_subdir.is_empty() {
        entry.name.clone()
    } else {
        format!("{rel_subdir}/{}", entry.name)
    };

    let read = match root.read_file_bounded(&rel_file, MAX_PROFILE_FILE_BYTES) {
        Ok(read) => read,
        Err(FsSafeError::SymlinkBlocked { .. }) => return Err(EntryReadFailure::Symlink),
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
        ) => return Err(EntryReadFailure::FsError(error)),
    };

    if read.truncated {
        return Err(EntryReadFailure::TooLarge);
    }

    let Ok(text) = std::str::from_utf8(&read.bytes) else {
        return Err(EntryReadFailure::InvalidUtf8);
    };

    parse_profile_markdown(text, source).map_err(EntryReadFailure::ParseError)
}

fn record_failed(scanned: &mut ScannedDir, source: AgentProfileSource, name: AgentProfileName) {
    if !(source == AgentProfileSource::Project && is_project_protected_profile(&name)) {
        scanned.failed.insert(name);
    }
}

fn scan_confined_subdir(
    root_path: &Path,
    rel_subdir: &str,
    source: AgentProfileSource,
    warnings: &mut Vec<DiscoveryWarning>,
) -> Result<ScannedDir, ProfileError> {
    let raw_display_dir = if rel_subdir.is_empty() {
        root_path.to_path_buf()
    } else {
        root_path.join(rel_subdir)
    };
    let canonical_root = match oms_platform_user::canonicalize(root_path) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if fs::symlink_metadata(root_path).is_ok() {
                return Err(ProfileError::DiscoveryFailed {
                    origin: source,
                    path: raw_display_dir,
                    cause: Box::new(ProfileError::UnsafePath {
                        path: root_path.to_path_buf(),
                        reason: "broken symlink".to_owned(),
                    }),
                });
            }
            return Ok(ScannedDir::default());
        }
        Err(error) => {
            return Err(ProfileError::DiscoveryFailed {
                origin: source,
                path: raw_display_dir,
                cause: Box::new(ProfileError::Io(error)),
            });
        }
    };

    let display_dir = if rel_subdir.is_empty() {
        canonical_root.clone()
    } else {
        canonical_root.join(rel_subdir)
    };
    let root = match SafeDir::open(&canonical_root) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => return Ok(ScannedDir::default()),
        Err(error) => {
            let full_path = resolve_fs_error_path(&canonical_root, &display_dir, &error);
            let cause = map_fs_error(&canonical_root, &full_path, error);
            return Err(ProfileError::DiscoveryFailed {
                origin: source,
                path: full_path,
                cause: Box::new(cause),
            });
        }
    };

    let listing = match root.list_dir_page_bounded(rel_subdir, MAX_SCANNED_DIR_ENTRIES) {
        Ok(listing) => listing,
        Err(FsSafeError::NotFound { .. }) => return Ok(ScannedDir::default()),
        Err(error) => {
            let full_path = resolve_fs_error_path(&canonical_root, &display_dir, &error);
            let cause = map_fs_error(&canonical_root, &full_path, error);
            return Err(ProfileError::DiscoveryFailed {
                origin: source,
                path: full_path,
                cause: Box::new(cause),
            });
        }
    };

    if listing.truncated {
        return Err(ProfileError::DiscoveryFailed {
            origin: source,
            path: display_dir,
            cause: Box::new(ProfileError::LimitReached {
                what: "entries in agents directory",
                limit: MAX_SCANNED_DIR_ENTRIES,
            }),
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
        return Err(ProfileError::DiscoveryFailed {
            origin: source,
            path: display_dir,
            cause: Box::new(ProfileError::LimitReached {
                what: "agent profile files in directory",
                limit: MAX_DISCOVERED_PROFILES_PER_DIR,
            }),
        });
    }

    md_entries.sort_by(|left, right| left.name.cmp(&right.name));

    let mut scanned = ScannedDir::default();

    for entry in md_entries {
        let raw_stem = Path::new(&entry.name)
            .file_stem()
            .and_then(std::ffi::OsStr::to_str);
        let canonical_name = raw_stem
            .and_then(|stem| AgentProfileName::parse(stem).ok())
            .filter(|parsed| entry.name == parsed.file_name());

        let Some(expected_name) = canonical_name else {
            let fallback_name =
                raw_stem.and_then(|stem| AgentProfileName::parse(&stem.to_ascii_lowercase()).ok());
            let full_file_path = display_dir.join(&entry.name);
            match read_and_parse_profile_entry(&root, rel_subdir, &entry, source) {
                Ok(profile) => {
                    if source == AgentProfileSource::Project
                        && is_project_protected_profile(&profile.name)
                    {
                        push_warning(
                            warnings,
                            DiscoveryWarning::EscalationRejected {
                                file_name: entry.name,
                                profile_name: profile.name,
                                reason: EscalationReason::ProtectedProfileOverride,
                            },
                        );
                    } else {
                        push_warning(
                            warnings,
                            DiscoveryWarning::InvalidProfile {
                                source,
                                file_name: entry.name,
                                reason: format!(
                                    "profile filename must match canonical `<name>.md` (expected `{}`)",
                                    profile.name.file_name()
                                ),
                            },
                        );
                        record_failed(&mut scanned, source, profile.name);
                    }
                    if let Some(fallback) = fallback_name {
                        record_failed(&mut scanned, source, fallback);
                    }
                }
                Err(failure) => {
                    if source == AgentProfileSource::User {
                        return Err(ProfileError::DiscoveryFailed {
                            origin: AgentProfileSource::User,
                            path: full_file_path.clone(),
                            cause: Box::new(
                                failure.into_profile_error(&canonical_root, &full_file_path),
                            ),
                        });
                    }
                    if let Some(fallback) = fallback_name {
                        if is_project_protected_profile(&fallback) {
                            push_warning(
                                warnings,
                                DiscoveryWarning::EscalationRejected {
                                    file_name: entry.name,
                                    profile_name: fallback,
                                    reason: EscalationReason::ProtectedProfileOverride,
                                },
                            );
                        } else {
                            push_warning(warnings, failure.into_warning(source, entry.name));
                            record_failed(&mut scanned, source, fallback);
                        }
                    } else {
                        push_warning(warnings, failure.into_warning(source, entry.name));
                    }
                }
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

        match read_and_parse_profile_entry(&root, rel_subdir, &entry, source) {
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
                    record_failed(&mut scanned, source, expected_name);
                    record_failed(&mut scanned, source, profile.name);
                    continue;
                }
                scanned.loaded.push((entry.name, profile));
            }
            Err(failure) => {
                push_warning(warnings, failure.into_warning(source, entry.name));
                record_failed(&mut scanned, source, expected_name);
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

#[cfg(test)]
mod tests {
    use std::{ffi::OsString, path::PathBuf};

    use super::resolve_agent_dir;

    #[test]
    fn oms_agent_dir_env_overrides_home_and_falls_back_when_blank() {
        let home = Some(PathBuf::from("/home/alice"));
        assert_eq!(
            resolve_agent_dir(Some(OsString::from("  /srv/custom-agent  ")), home.clone()),
            Some(PathBuf::from("/srv/custom-agent"))
        );
        assert_eq!(
            resolve_agent_dir(Some(OsString::from("   ")), home.clone()),
            Some(PathBuf::from("/home/alice/.oms/agent"))
        );
        assert_eq!(
            resolve_agent_dir(None, home),
            Some(PathBuf::from("/home/alice/.oms/agent"))
        );
        assert_eq!(resolve_agent_dir(None, None), None);
    }
}
