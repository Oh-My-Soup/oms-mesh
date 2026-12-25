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
//! profile lookup and attenuated rights enforcement into worker spawning and host tool/capability
//! execution is deferred to the follow-up `oms-next` host integration pull request.

mod bundled;
mod discovery;
mod frontmatter;
mod registry;
mod selectors;
mod serde_de;
mod spawn_policy;
mod yaml;

use std::{collections::BTreeSet, fmt, path::PathBuf};

use oms_contracts::ModelRole;
use oms_platform_fs_safe::FsSafeError;
use oms_sdk::is_bidi_control;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::{
    bundled::{
        BUNDLED_PROFILE_NAMES, UnpackOptions, UnpackReport, bundled_profile, bundled_profiles,
        render_profile_markdown, unpack_bundled_profiles,
    },
    discovery::{
        DiscoveryConfig, DiscoveryReport, DiscoveryWarning, EscalationReason,
        MAX_DISCOVERY_WARNINGS, PROJECT_AGENTS_REL_DIR, PROJECT_PROTECTED_PROFILES,
        USER_AGENTS_REL_DIR, check_non_escalation, discover_profiles, discover_profiles_in_dir,
        is_project_protected_profile,
    },
    frontmatter::parse_profile_markdown,
    registry::{AgentProfileRegistry, EffectiveModel, ModelSelectionOverride},
    selectors::{AgentProfileName, ModelOverride, SkillSelector, ToolName},
    spawn_policy::{
        AttenuatedSpawnRights, ParentSpawnContext, READ_ONLY_TOOL_NAMES, SpawnDenial,
        attenuate_rights_for_profile, is_read_only_capability, is_read_only_tool,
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
/// Maximum UTF-8 byte length of a [`ToolName`] or [`SkillSelector`].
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
/// Default recursion depth when a profile permits spawning without setting `max_spawn_depth`.
pub const DEFAULT_MAX_SPAWN_DEPTH: u8 = 1;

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

    /// Confined filesystem access failed.
    #[error(transparent)]
    FsSafe(#[from] FsSafeError),

    /// Underlying OS I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Origin tier of an [`AgentProfile`], ordered by discovery precedence (`Project > User > Bundled`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentProfileSource {
    /// Embedded in the `oms-mesh` crate.
    Bundled,
    /// Loaded from `~/.oms/agent/agents/*.md`.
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

/// Tool allowlist policy declared by an [`AgentProfile`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ToolAllowlist {
    /// Inherit the parent's granted tool set (still narrowed by `read_only` and spawn policy).
    #[default]
    InheritParent,
    /// Permit only the explicitly named tools (intersected with the parent's granted tools).
    AllowOnly { tools: BTreeSet<ToolName> },
}

impl ToolAllowlist {
    /// Construct an explicit allowlist from an iterator of [`ToolName`]s, checking `CS-37` bounds.
    pub fn allow_only(tools: impl IntoIterator<Item = ToolName>) -> Result<Self, ProfileError> {
        let mut set = BTreeSet::new();
        for tool in tools {
            if !set.contains(&tool) && set.len() >= MAX_TOOL_ALLOWLIST_LEN {
                return Err(ProfileError::LimitReached {
                    what: "tool_allowlist",
                    limit: MAX_TOOL_ALLOWLIST_LEN,
                });
            }
            set.insert(tool);
        }
        Ok(Self::AllowOnly { tools: set })
    }

    /// Returns `true` when every tool admitted by `self` is also admitted by `baseline`.
    pub fn is_subset_of(&self, baseline: &Self) -> bool {
        match (self, baseline) {
            (_, Self::InheritParent) => true,
            (Self::InheritParent, Self::AllowOnly { .. }) => false,
            (Self::AllowOnly { tools: child }, Self::AllowOnly { tools: parent }) => {
                child.is_subset(parent)
            }
        }
    }
}

/// Child profile targets that an [`AgentProfile`] is permitted to spawn.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SpawnTargets {
    /// Spawning child agents is disabled.
    #[default]
    None,
    /// Only the listed profiles may be spawned.
    AllowOnly { targets: BTreeSet<AgentProfileName> },
    /// Any enabled profile may be spawned (subject to depth, cycle, and parent constraints).
    Any,
}

impl SpawnTargets {
    /// Construct an explicit target allowlist, normalizing an empty set to [`Self::None`].
    pub fn allow_only(
        targets: impl IntoIterator<Item = AgentProfileName>,
    ) -> Result<Self, ProfileError> {
        let mut set = BTreeSet::new();
        for target in targets {
            if !set.contains(&target) && set.len() >= MAX_SPAWN_TARGETS_LEN {
                return Err(ProfileError::LimitReached {
                    what: "allowed_spawn_targets",
                    limit: MAX_SPAWN_TARGETS_LEN,
                });
            }
            set.insert(target);
        }
        if set.is_empty() {
            Ok(Self::None)
        } else {
            Ok(Self::AllowOnly { targets: set })
        }
    }

    /// Returns `true` if spawning `target` is allowed by this target policy.
    pub fn allows(&self, target: &AgentProfileName) -> bool {
        match self {
            Self::None => false,
            Self::AllowOnly { targets } => targets.contains(target),
            Self::Any => true,
        }
    }

    /// Returns `true` if no target can be spawned under this policy.
    pub fn is_none(&self) -> bool {
        match self {
            Self::None => true,
            Self::AllowOnly { targets } => targets.is_empty(),
            Self::Any => false,
        }
    }

    /// Intersect two spawn target policies so the result permits only targets allowed by both.
    pub fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::None, _) | (_, Self::None) => Self::None,
            (Self::Any, rhs) => rhs.clone(),
            (lhs, Self::Any) => lhs.clone(),
            (Self::AllowOnly { targets: left }, Self::AllowOnly { targets: right }) => {
                let common: BTreeSet<AgentProfileName> =
                    left.intersection(right).cloned().collect();
                if common.is_empty() {
                    Self::None
                } else {
                    Self::AllowOnly { targets: common }
                }
            }
        }
    }

    /// Returns `true` iff every target allowed by `self` is also allowed by `baseline`.
    pub fn is_subset_of(&self, baseline: &Self) -> bool {
        match (self, baseline) {
            (Self::None, _) | (_, Self::Any) => true,
            (Self::AllowOnly { targets: child }, Self::None) => child.is_empty(),
            (Self::AllowOnly { targets: child }, Self::AllowOnly { targets: parent }) => {
                child.is_subset(parent)
            }
            (Self::Any, Self::None | Self::AllowOnly { .. }) => false,
        }
    }
}

/// Skill allowlist policy declared by an [`AgentProfile`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SkillAllowlist {
    /// Inherit all skills granted to the parent.
    #[default]
    InheritParent,
    /// Permit only parent skills matching at least one selector in `patterns`.
    /// An empty `patterns` set grants zero skills.
    AllowOnly { patterns: BTreeSet<SkillSelector> },
}

impl SkillAllowlist {
    /// Construct an explicit skill allowlist, enforcing `CS-37` bounds.
    pub fn allow_only(
        patterns: impl IntoIterator<Item = SkillSelector>,
    ) -> Result<Self, ProfileError> {
        let mut set = BTreeSet::new();
        for pattern in patterns {
            if !set.contains(&pattern) && set.len() >= MAX_SKILL_ALLOWLIST_LEN {
                return Err(ProfileError::LimitReached {
                    what: "skill_allowlist",
                    limit: MAX_SKILL_ALLOWLIST_LEN,
                });
            }
            set.insert(pattern);
        }
        Ok(Self::AllowOnly { patterns: set })
    }

    /// Returns `true` when `self` is provably no wider than `baseline` (fail-closed on arbitrary
    /// wildcard comparison).
    pub fn is_subset_of(&self, baseline: &Self) -> bool {
        match (self, baseline) {
            (_, Self::InheritParent) => true,
            (Self::InheritParent, Self::AllowOnly { .. }) => false,
            (Self::AllowOnly { patterns: child }, Self::AllowOnly { patterns: parent }) => {
                child.iter().all(|selector| {
                    parent.contains(selector)
                        || (!selector.is_glob()
                            && parent
                                .iter()
                                .any(|base_pattern| base_pattern.matches(selector.as_str())))
                })
            }
        }
    }

    /// Narrow `parent_skills` according to this allowlist (`result ⊆ parent_skills`).
    pub fn attenuate(&self, parent_skills: &BTreeSet<SkillSelector>) -> BTreeSet<SkillSelector> {
        match self {
            Self::InheritParent => parent_skills.clone(),
            Self::AllowOnly { patterns } => parent_skills
                .iter()
                .filter(|skill| {
                    patterns
                        .iter()
                        .any(|pattern| pattern.matches(skill.as_str()))
                })
                .cloned()
                .collect(),
        }
    }
}

/// Typed definition of a named OMS subagent profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentProfile {
    /// Canonical lowercase profile identifier.
    pub name: AgentProfileName,
    /// Concise single-line summary of the specialist's purpose.
    pub description: String,
    /// High-signal system prompt injected for turns of this subagent.
    pub system_prompt: String,
    /// Optional logical OMS [`ModelRole`] preferred by this profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_role: Option<ModelRole>,
    /// Optional explicit model selector overriding `model_role` (still outranked by operator
    /// `agent_model_overrides`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_override: Option<ModelOverride>,
    /// Tool allowlist intersected with the parent's granted tools at spawn time.
    #[serde(default)]
    pub tool_allowlist: ToolAllowlist,
    /// When `true`, all write/shell/mutate capabilities and non-read-only tools are stripped.
    #[serde(default)]
    pub read_only: bool,
    /// Maximum additional spawn depth permitted beneath an agent running this profile.
    #[serde(default)]
    pub max_spawn_depth: u8,
    /// Child profile targets this profile may spawn (intersected with parent targets).
    #[serde(default)]
    pub allowed_spawn_targets: SpawnTargets,
    /// Parent skills visible to this profile.
    #[serde(default)]
    pub skill_allowlist: SkillAllowlist,
    /// Discovery origin tier (`Bundled`, `User`, or `Project`).
    ///
    /// Excluded from serialization/deserialization so untrusted JSON cannot forge a trusted
    /// origin tier; deserialized profiles always start as [`AgentProfileSource::Project`], and
    /// [`AgentProfileRegistry::register`] takes the authoritative source as an explicit argument.
    #[serde(skip)]
    pub source: AgentProfileSource,
}

impl AgentProfile {
    /// Re-validate every field bound and invariant on this profile (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), ProfileError> {
        validate_description(&self.description)?;
        validate_system_prompt(&self.system_prompt)?;
        if self.max_spawn_depth > MAX_SPAWN_DEPTH_CAP {
            return Err(ProfileError::InvalidField {
                field: "max_spawn_depth",
                reason: format!(
                    "{} exceeds maximum allowed depth {MAX_SPAWN_DEPTH_CAP}",
                    self.max_spawn_depth
                ),
            });
        }
        if let ToolAllowlist::AllowOnly { tools } = &self.tool_allowlist {
            if tools.len() > MAX_TOOL_ALLOWLIST_LEN {
                return Err(ProfileError::LimitReached {
                    what: "tool_allowlist",
                    limit: MAX_TOOL_ALLOWLIST_LEN,
                });
            }
        }
        if let SpawnTargets::AllowOnly { targets } = &self.allowed_spawn_targets {
            if targets.len() > MAX_SPAWN_TARGETS_LEN {
                return Err(ProfileError::LimitReached {
                    what: "allowed_spawn_targets",
                    limit: MAX_SPAWN_TARGETS_LEN,
                });
            }
        }
        if let SkillAllowlist::AllowOnly { patterns } = &self.skill_allowlist {
            if patterns.len() > MAX_SKILL_ALLOWLIST_LEN {
                return Err(ProfileError::LimitReached {
                    what: "skill_allowlist",
                    limit: MAX_SKILL_ALLOWLIST_LEN,
                });
            }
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
