//! Named subagent profiles, safe Markdown discovery, and strictly attenuating spawn policy.
//!
//! Profiles define specialized subagent roles (bundled `scout`, `reviewer`, `security-reviewer`,
//! `task`, `sonic`, plus user- and project-defined `.md` files). [`attenuate_rights_for_profile`]
//! and [`AgentProfileRegistry::attenuate_spawn`] compute attenuated child rights satisfying
//! `G_subagent ⊆ G_parent` (`RFC-0001` `R13`) across capabilities, tools, skills, mesh
//! capabilities, spawn depth, and spawn targets.
//!
//! **Integration status**: [`crate::channels::ChannelBus::spawn`] does **not** invoke this policy
//! yet; no live spawn path in `oms-mesh` calls [`attenuate_rights_for_profile`] today. Wiring
//! profile lookup and attenuated rights enforcement into `SpawnRequest`, `ChannelBus::spawn`, and
//! host execution is tracked in `Oh-My-Soup/oms-mesh#5`.

mod bundled;
mod discovery;
mod frontmatter;
mod registry;
mod selectors;
mod spawn_policy;
mod yaml;

use std::{
    collections::{BTreeSet, btree_set},
    fmt,
    path::PathBuf,
};

use oms_contracts::ModelRole;
use oms_platform_fs_safe::FsSafeError;
use oms_sdk::is_bidi_control;
use thiserror::Error;

pub use self::{
    bundled::{
        BUNDLED_PROFILE_NAMES, UnpackOptions, UnpackReport, bundled_profile, bundled_profiles,
        render_profile_markdown, unpack_bundled_profiles,
    },
    discovery::{
        DiscoveryConfig, DiscoveryReport, DiscoveryWarning, EscalationReason,
        MAX_DISCOVERY_WARNINGS, PROJECT_AGENTS_REL_DIR, PROJECT_PROTECTED_PROFILES,
        USER_AGENTS_REL_DIR, check_non_escalation, default_agent_dir, discover_profiles,
        is_project_protected_profile,
    },
    frontmatter::parse_profile_markdown,
    registry::AgentProfileRegistry,
    selectors::{AgentProfileName, ModelOverride, SkillName, SkillSelector, ToolName},
    spawn_policy::{
        AttenuatedSpawnRights, ParentSpawnContext, SpawnDenial, attenuate_rights_for_profile,
        is_read_only_capability,
    },
};

/// Maximum UTF-8 byte length of a single agent profile Markdown file (`CS-37`).
pub const MAX_PROFILE_FILE_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 byte length of a YAML frontmatter block (`CS-37`).
pub const MAX_FRONTMATTER_BYTES: usize = 16 * 1024;
/// Maximum number of lines permitted inside a YAML frontmatter block (`CS-37`).
pub const MAX_FRONTMATTER_LINES: usize = 256;
/// Maximum UTF-8 byte length of an agent profile system prompt (`CS-37`).
pub const MAX_SYSTEM_PROMPT_BYTES: usize = 48 * 1024;
/// Maximum UTF-8 byte length of an [`AgentProfileName`].
pub const MAX_PROFILE_NAME_BYTES: usize = 64;
/// Maximum UTF-8 byte length of an [`AgentProfile::description`].
pub const MAX_DESCRIPTION_BYTES: usize = 512;
/// Maximum UTF-8 byte length of a [`ToolName`], [`SkillName`], or [`SkillSelector`].
pub const MAX_SELECTOR_BYTES: usize = 128;
/// Maximum UTF-8 byte length of a [`ModelOverride`].
pub const MAX_MODEL_OVERRIDE_BYTES: usize = 256;
/// Maximum number of tools declared in one [`ToolAllowlist`] (`CS-37`).
pub const MAX_TOOL_ALLOWLIST_LEN: usize = 128;
/// Maximum number of targets declared in one [`SpawnTargets`] list (`CS-37`).
pub const MAX_SPAWN_TARGETS_LEN: usize = 64;
/// Maximum number of patterns declared in one [`SkillAllowlist`] (`CS-37`).
pub const MAX_SKILL_ALLOWLIST_LEN: usize = 128;
/// Maximum number of `.md` files scanned in a single agents directory (`CS-37`).
pub const MAX_DISCOVERED_PROFILES_PER_DIR: usize = 256;
/// Maximum total profiles stored in one [`AgentProfileRegistry`] (`CS-37`).
pub const MAX_REGISTRY_PROFILES: usize = 512;
/// Hard upper ceiling on spawn recursion depth (`CS-37`).
pub const MAX_SPAWN_DEPTH_CAP: u8 = 16;
/// Default number of child generations allowed when a profile permits spawning without setting
/// `max_generations_below`.
pub const DEFAULT_MAX_GENERATIONS_BELOW: u8 = 1;

/// Errors returned while validating, parsing, discovering, or unpacking agent profiles.
#[derive(Debug, Error)]
pub enum ProfileError {
    /// A profile identifier, selector, description, or numeric field is invalid.
    #[error("invalid {field}: {reason}")]
    InvalidField { field: &'static str, reason: String },

    /// The Markdown file does not begin with a YAML frontmatter delimiter (`---`).
    #[error("agent profile is missing opening YAML frontmatter delimiter `---`")]
    MissingFrontmatter,

    /// The opening YAML frontmatter delimiter was never closed by a matching `---` line.
    #[error("agent profile YAML frontmatter is unterminated")]
    UnterminatedFrontmatter,

    /// The YAML frontmatter syntax is malformed or uses unsupported/unsafe YAML constructs.
    #[error("malformed YAML frontmatter on line {line}: {reason}")]
    MalformedFrontmatter { line: usize, reason: String },

    /// A required frontmatter key is absent.
    #[error("missing required frontmatter field `{0}`")]
    MissingField(&'static str),

    /// An unrecognized frontmatter key was encountered (fail closed per `CS-34`).
    #[error("unknown frontmatter field `{0}`")]
    UnknownField(String),

    /// The same logical field was specified more than once in frontmatter.
    #[error("duplicate frontmatter field `{0}`")]
    DuplicateField(&'static str),

    /// The Markdown body after frontmatter is empty or whitespace-only.
    #[error("agent profile system prompt must not be empty")]
    EmptySystemPrompt,

    /// A file, frontmatter block, or prompt exceeds its configured byte limit (`CS-37`).
    #[error("{what} is {size} bytes, exceeding limit of {limit} bytes")]
    TooLarge {
        what: &'static str,
        size: usize,
        limit: usize,
    },

    /// A collection or registry reached its configured item bound (`CS-37`).
    #[error("limit reached for {what}: at most {limit} entries are allowed")]
    LimitReached { what: &'static str, limit: usize },

    /// A project-scoped profile attempted to escalate privileges over a user or bundled baseline.
    #[error("project profile `{profile}` attempted privilege escalation: {reason}")]
    PrivilegeEscalation {
        profile: AgentProfileName,
        reason: EscalationReason,
    },

    /// A target directory or file failed symlink/containment safety checks.
    #[error("unsafe profile path `{}`: {reason}", path.display())]
    UnsafePath { path: PathBuf, reason: String },

    /// Safe discovery failed for a specific tier (`User` or `Project`) and full filesystem path.
    #[error("failed to discover {origin} profiles at `{}`: {cause}", path.display())]
    DiscoveryFailed {
        origin: AgentProfileSource,
        path: PathBuf,
        #[source]
        cause: Box<ProfileError>,
    },

    /// Confined filesystem access failed.
    #[error(transparent)]
    FsSafe(#[from] FsSafeError),

    /// Underlying OS I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Origin tier of an [`AgentProfile`], ordered by discovery precedence (`Project > User > Bundled`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentProfileSource {
    /// Embedded in the `oms-mesh` crate.
    Bundled,
    /// Loaded from `<agent_dir>/agents/*.md` (`$OMS_AGENT_DIR/agents` or `~/.oms/agent/agents`).
    User,
    /// Loaded from `<project>/.oms/agents/*.md`.
    Project,
}

impl AgentProfileSource {
    /// Canonical snake-case label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

impl fmt::Display for AgentProfileSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Model selection preference declared by an [`AgentProfile`] or operator override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelSelection {
    /// Route the profile to a logical OMS [`ModelRole`].
    Role(ModelRole),
    /// Pin the profile to an explicit [`ModelOverride`] selector.
    Model(ModelOverride),
}

impl ModelSelection {
    /// Parse `"@<role>"` as [`Self::Role`] or a concrete selector as [`Self::Model`].
    pub fn parse(raw: &str) -> Result<Self, ProfileError> {
        if let Some(role_text) = raw.strip_prefix('@') {
            ModelRole::parse(role_text)
                .map(Self::Role)
                .map_err(|error| ProfileError::InvalidField {
                    field: "model",
                    reason: error.to_string(),
                })
        } else {
            ModelOverride::parse(raw).map(Self::Model)
        }
    }
}

/// Sorted set enforcing a compile-time `CS-37` upper bound on construction so oversized allowlists
/// are unrepresentable (`CS-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedSet<T, const MAX: usize>(BTreeSet<T>);

impl<T, const MAX: usize> Default for BoundedSet<T, MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const MAX: usize> BoundedSet<T, MAX> {
    /// Construct an empty [`BoundedSet`].
    pub const fn new() -> Self {
        Self(BTreeSet::new())
    }

    /// Construct from a statically verified bundled set.
    pub(super) fn from_trusted_set(set: BTreeSet<T>) -> Self {
        debug_assert!(set.len() <= MAX);
        Self(set)
    }

    /// Number of entries currently stored.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when the set has no entries.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrow the underlying sorted set.
    pub fn as_set(&self) -> &BTreeSet<T> {
        &self.0
    }

    /// Iterate over entries in deterministic sorted order.
    pub fn iter(&self) -> btree_set::Iter<'_, T> {
        self.0.iter()
    }
}

impl<T: Ord, const MAX: usize> BoundedSet<T, MAX> {
    /// Collect entries from `items`, failing closed with [`ProfileError::LimitReached`] if more
    /// than `MAX` unique items are provided.
    pub fn try_from_iter(
        what: &'static str,
        items: impl IntoIterator<Item = T>,
    ) -> Result<Self, ProfileError> {
        let mut set = Self::new();
        for item in items {
            let _ = set.insert(what, item)?;
        }
        Ok(set)
    }

    /// Insert `item` if space remains within `MAX`.
    pub fn insert(&mut self, what: &'static str, item: T) -> Result<bool, ProfileError> {
        if !self.0.contains(&item) && self.0.len() >= MAX {
            return Err(ProfileError::LimitReached { what, limit: MAX });
        }
        Ok(self.0.insert(item))
    }

    /// Returns `true` if `item` is a member of this set.
    pub fn contains(&self, item: &T) -> bool {
        self.0.contains(item)
    }
}

impl<'a, T, const MAX: usize> IntoIterator for &'a BoundedSet<T, MAX> {
    type IntoIter = btree_set::Iter<'a, T>;
    type Item = &'a T;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Subset-containment semantics for elements stored in an [`Allowlist`].
pub trait AllowlistItem: sealed::Sealed + Ord + Sized {
    /// Returns `true` iff `self` is covered by `baseline` without widening privileges.
    fn is_covered_by(&self, baseline: &BTreeSet<Self>) -> bool;
}

impl sealed::Sealed for ToolName {}
impl AllowlistItem for ToolName {
    fn is_covered_by(&self, baseline: &BTreeSet<Self>) -> bool {
        baseline.contains(self)
    }
}

impl sealed::Sealed for AgentProfileName {}
impl AllowlistItem for AgentProfileName {
    fn is_covered_by(&self, baseline: &BTreeSet<Self>) -> bool {
        baseline.contains(self)
    }
}

impl sealed::Sealed for SkillSelector {}
impl AllowlistItem for SkillSelector {
    fn is_covered_by(&self, baseline: &BTreeSet<Self>) -> bool {
        baseline.contains(self)
            || (!self.is_glob()
                && baseline
                    .iter()
                    .any(|base_pattern| base_pattern.matches_str(self.as_str())))
    }
}

/// Unified bounded allowlist policy shared by tools, spawn targets, and skills (`CS-83`).
///
/// An empty [`Self::Only`] set represents "none" for all three domains, eliminating duplicate
/// representations of an empty allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allowlist<T, const MAX: usize> {
    /// Permit everything granted by the parent (subject to downstream policy attenuation).
    All,
    /// Permit only the bounded set of entries (an empty set permits nothing).
    Only(BoundedSet<T, MAX>),
}

impl<T, const MAX: usize> Allowlist<T, MAX> {
    /// Construct an allowlist that permits nothing (`Only(empty)`).
    pub const fn none() -> Self {
        Self::Only(BoundedSet::new())
    }

    /// Returns `true` iff this allowlist permits nothing (`Only(empty)`).
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Only(set) if set.is_empty())
    }
}

impl<T: Ord, const MAX: usize> Allowlist<T, MAX> {
    /// Construct an explicit allowlist from `items`, enforcing the compile-time `MAX` bound.
    pub fn only(items: impl IntoIterator<Item = T>) -> Result<Self, ProfileError> {
        Self::only_for("allowlist", items)
    }

    pub(super) fn only_for(
        what: &'static str,
        items: impl IntoIterator<Item = T>,
    ) -> Result<Self, ProfileError> {
        BoundedSet::try_from_iter(what, items).map(Self::Only)
    }

    /// Returns `true` if `item` is explicitly allowed by this exact-match policy.
    pub fn allows(&self, item: &T) -> bool {
        match self {
            Self::All => true,
            Self::Only(set) => set.contains(item),
        }
    }

    /// Intersect two allowlists so the result permits only entries admitted by both.
    pub fn intersect(&self, other: &Self) -> Self
    where
        T: Clone,
    {
        match (self, other) {
            (Self::All, rhs) => rhs.clone(),
            (lhs, Self::All) => lhs.clone(),
            (Self::Only(left), Self::Only(right)) => {
                let common: BTreeSet<T> = left
                    .as_set()
                    .intersection(right.as_set())
                    .cloned()
                    .collect();
                Self::Only(BoundedSet::from_trusted_set(common))
            }
        }
    }
}

impl<T: AllowlistItem, const MAX: usize> Allowlist<T, MAX> {
    /// Returns `true` iff every entry admitted by `self` is provably no wider than `baseline`
    /// (fail-closed on arbitrary wildcard comparison for [`SkillSelector`]).
    pub fn is_subset_of(&self, baseline: &Self) -> bool {
        match (self, baseline) {
            (_, Self::All) => true,
            (Self::All, Self::Only(_)) => false,
            (Self::Only(child), Self::Only(parent)) => {
                child.iter().all(|item| item.is_covered_by(parent.as_set()))
            }
        }
    }
}

/// Tool allowlist policy declared by an [`AgentProfile`].
pub type ToolAllowlist = Allowlist<ToolName, MAX_TOOL_ALLOWLIST_LEN>;
/// Child profile targets that an [`AgentProfile`] is permitted to spawn.
pub type SpawnTargets = Allowlist<AgentProfileName, MAX_SPAWN_TARGETS_LEN>;
/// Skill allowlist policy declared by an [`AgentProfile`].
pub type SkillAllowlist = Allowlist<SkillSelector, MAX_SKILL_ALLOWLIST_LEN>;

impl SkillAllowlist {
    /// Narrow concrete `parent_skills` according to this allowlist (`result ⊆ parent_skills`).
    pub fn attenuate_skills(&self, parent_skills: &BTreeSet<SkillName>) -> BTreeSet<SkillName> {
        match self {
            Self::All => parent_skills.clone(),
            Self::Only(patterns) => parent_skills
                .iter()
                .filter(|skill| patterns.iter().any(|pattern| pattern.matches(skill)))
                .cloned()
                .collect(),
        }
    }
}

/// Typed definition of a named OMS subagent profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentProfile {
    /// Canonical lowercase profile identifier.
    pub name: AgentProfileName,
    /// Concise single-line summary of the specialist's purpose.
    pub description: String,
    /// High-signal system prompt injected for turns of this subagent.
    pub system_prompt: String,
    /// Optional model preference (role or concrete model selector; outranked by operator
    /// `model_overrides` in [`AgentProfileRegistry`]).
    pub model: Option<ModelSelection>,
    /// Tool allowlist intersected with the parent's granted tools at spawn time.
    pub tool_allowlist: ToolAllowlist,
    /// When `true`, only `SchedulingClass::Read` tools are retained and all write, exec, network,
    /// secret, and session-append capabilities are stripped.
    pub read_only: bool,
    /// Maximum number of child generations permitted beneath an agent running this profile.
    pub max_generations_below: u8,
    /// Child profile targets this profile may spawn (intersected with parent targets).
    pub allowed_spawn_targets: SpawnTargets,
    /// Parent skills visible to this profile.
    pub skill_allowlist: SkillAllowlist,
    /// Discovery origin tier (`Bundled`, `User`, or `Project`).
    pub source: AgentProfileSource,
}

impl AgentProfile {
    /// Re-validate field bounds and invariants on this profile (`CS-34`, `CS-37`).
    ///
    /// Allowlist lengths are enforced on construction by [`BoundedSet`].
    pub fn validate(&self) -> Result<(), ProfileError> {
        validate_description(&self.description)?;
        validate_system_prompt(&self.system_prompt)?;
        if self.max_generations_below > MAX_SPAWN_DEPTH_CAP {
            return Err(ProfileError::InvalidField {
                field: "max_generations_below",
                reason: format!(
                    "{} exceeds maximum allowed depth {MAX_SPAWN_DEPTH_CAP}",
                    self.max_generations_below
                ),
            });
        }
        Ok(())
    }
}

/// Validate a profile description: non-empty, single-line, bounded, no control or bidi chars.
///
/// Validates raw byte length and control/bidi characters before trimming so leading/trailing
/// control characters and oversized whitespace padding cannot bypass bounds (`CS-34`, `CS-37`).
fn validate_description(description: &str) -> Result<(), ProfileError> {
    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(ProfileError::TooLarge {
            what: "description",
            size: description.len(),
            limit: MAX_DESCRIPTION_BYTES,
        });
    }
    if description
        .chars()
        .any(|ch| ch.is_control() || is_bidi_control(ch) || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return Err(ProfileError::InvalidField {
            field: "description",
            reason: "must not contain control or bidi-override characters".to_owned(),
        });
    }
    if description.trim().is_empty() {
        return Err(ProfileError::InvalidField {
            field: "description",
            reason: "must not be empty".to_owned(),
        });
    }
    Ok(())
}

/// Validate a profile system prompt: non-empty, bounded, no NUL bytes.
///
/// Validates raw byte length and NUL bytes before trimming so oversized whitespace padding cannot
/// bypass `MAX_SYSTEM_PROMPT_BYTES` (`CS-34`, `CS-37`).
fn validate_system_prompt(prompt: &str) -> Result<(), ProfileError> {
    if prompt.len() > MAX_SYSTEM_PROMPT_BYTES {
        return Err(ProfileError::TooLarge {
            what: "system_prompt",
            size: prompt.len(),
            limit: MAX_SYSTEM_PROMPT_BYTES,
        });
    }
    if prompt.bytes().any(|byte| byte == 0) {
        return Err(ProfileError::InvalidField {
            field: "system_prompt",
            reason: "must not contain NUL bytes".to_owned(),
        });
    }
    if prompt.trim().is_empty() {
        return Err(ProfileError::EmptySystemPrompt);
    }
    Ok(())
}
