//! Validated typed identifiers and selectors used by [`crate::profiles::AgentProfile`].

use std::{fmt, str::FromStr};

use oms_platform_fs_safe::glob_match;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, Visitor},
};

use crate::{
    address::{MemberId, printable},
    profiles::{
        MAX_MODEL_OVERRIDE_BYTES, MAX_PROFILE_NAME_BYTES, MAX_SELECTOR_BYTES, ProfileError,
    },
};

/// Reserved sentinel profile names that collide with top-level/mesh session roles.
const RESERVED_PROFILE_NAMES: &[&str] = &["all", "main", "operator", "sub"];

/// Windows reserved device basenames rejected so `<name>.md` is portable across OSes.
const WINDOWS_RESERVED_BASENAMES: &[&str] = &[
    "aux", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "con", "lpt1",
    "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9", "nul", "prn",
];

/// Validated canonical name of an [`crate::profiles::AgentProfile`] (e.g. `scout`,
/// `security-reviewer`).
///
/// Accepts 1..=64 ASCII lowercase letters, digits, `-`, and `_`, starting with an ASCII
/// lowercase letter or digit. Rejects reserved session sentinels (`main`, `sub`, `operator`,
/// `all`) and Windows reserved device names so `<name>.md` is portable and collision-free.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct AgentProfileName(String);

impl AgentProfileName {
    /// Validate and construct an [`AgentProfileName`].
    pub fn parse(raw: &str) -> Result<Self, ProfileError> {
        if raw.is_empty() {
            return Err(ProfileError::InvalidField {
                field: "profile name",
                reason: "must not be empty".to_owned(),
            });
        }
        if raw.len() > MAX_PROFILE_NAME_BYTES {
            return Err(ProfileError::TooLarge {
                what: "profile name",
                size: raw.len(),
                limit: MAX_PROFILE_NAME_BYTES,
            });
        }
        let Some(first) = raw.bytes().next() else {
            return Err(ProfileError::InvalidField {
                field: "profile name",
                reason: "must not be empty".to_owned(),
            });
        };
        if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
            return Err(ProfileError::InvalidField {
                field: "profile name",
                reason: format!(
                    "`{}` must begin with a lowercase ASCII letter or digit",
                    printable(raw)
                ),
            });
        }
        if !raw
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        {
            return Err(ProfileError::InvalidField {
                field: "profile name",
                reason: format!(
                    "`{}` may contain only lowercase ASCII letters, digits, `-`, and `_`",
                    printable(raw)
                ),
            });
        }
        if RESERVED_PROFILE_NAMES.contains(&raw) {
            return Err(ProfileError::InvalidField {
                field: "profile name",
                reason: format!("`{raw}` is a reserved session or mesh role name"),
            });
        }
        if WINDOWS_RESERVED_BASENAMES.contains(&raw) {
            return Err(ProfileError::InvalidField {
                field: "profile name",
                reason: format!("`{raw}` is a reserved platform device filename"),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Construct from a statically verified bundled profile name literal.
    pub(super) fn from_bundled_literal(name: &'static str) -> Self {
        Self(name.to_owned())
    }

    /// Borrow the validated profile name text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Canonical Markdown filename (`<name>.md`) used by discovery and unpacking.
    pub fn file_name(&self) -> String {
        format!("{}.md", self.0)
    }

    /// Convert to a mesh [`MemberId`]. Every valid [`AgentProfileName`] is a valid [`MemberId`].
    pub fn to_member_id(&self) -> Result<MemberId, ProfileError> {
        self.0
            .parse::<MemberId>()
            .map_err(|error| ProfileError::InvalidField {
                field: "profile name",
                reason: error.to_string(),
            })
    }
}

impl AsRef<str> for AgentProfileName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AgentProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for AgentProfileName {
    type Err = ProfileError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl<'de> Deserialize<'de> for AgentProfileName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NameVisitor;

        impl Visitor<'_> for NameVisitor {
            type Value = AgentProfileName;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a validated profile name of at most {MAX_PROFILE_NAME_BYTES} bytes"
                )
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                AgentProfileName::parse(v).map_err(E::custom)
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                AgentProfileName::parse(&v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(NameVisitor)
    }
}

/// Validated tool identifier referenced in an [`crate::profiles::AgentProfile`] allowlist.
///
/// Accepts 1..=128 ASCII characters matching `[A-Za-z0-9][A-Za-z0-9_.:-]*`, rejecting path
/// traversal (`..`), whitespace, slashes, and control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ToolName(String);

impl ToolName {
    /// Validate and construct a [`ToolName`].
    pub fn parse(raw: &str) -> Result<Self, ProfileError> {
        if raw.is_empty() {
            return Err(ProfileError::InvalidField {
                field: "tool name",
                reason: "must not be empty".to_owned(),
            });
        }
        if raw.len() > MAX_SELECTOR_BYTES {
            return Err(ProfileError::TooLarge {
                what: "tool name",
                size: raw.len(),
                limit: MAX_SELECTOR_BYTES,
            });
        }
        let Some(first) = raw.bytes().next() else {
            return Err(ProfileError::InvalidField {
                field: "tool name",
                reason: "must not be empty".to_owned(),
            });
        };
        if !first.is_ascii_alphanumeric() {
            return Err(ProfileError::InvalidField {
                field: "tool name",
                reason: format!(
                    "`{}` must begin with an ASCII letter or digit",
                    printable(raw)
                ),
            });
        }
        if !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
            || raw.contains("..")
        {
            return Err(ProfileError::InvalidField {
                field: "tool name",
                reason: format!(
                    "`{}` contains disallowed characters or `..`",
                    printable(raw)
                ),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Construct from a statically verified bundled tool name literal.
    pub(super) fn from_bundled_literal(name: &'static str) -> Self {
        Self(name.to_owned())
    }

    /// Borrow the validated tool identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ToolName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ToolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ToolName {
    type Err = ProfileError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl<'de> Deserialize<'de> for ToolName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ToolNameVisitor;

        impl Visitor<'_> for ToolNameVisitor {
            type Value = ToolName;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a validated tool name of at most {MAX_SELECTOR_BYTES} bytes"
                )
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                ToolName::parse(v).map_err(E::custom)
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                ToolName::parse(&v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(ToolNameVisitor)
    }
}

/// Validated positive skill name or glob pattern (e.g. `rust-audit`, `security/*`).
///
/// Explicitly rejects leading `!` negation (which would invert allowlist matching), backslashes,
/// path traversal (`..`), leading/trailing/empty `/` segments, whitespace, and control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SkillSelector(String);

impl SkillSelector {
    /// Validate and construct a positive [`SkillSelector`].
    pub fn parse(raw: &str) -> Result<Self, ProfileError> {
        if raw.is_empty() {
            return Err(ProfileError::InvalidField {
                field: "skill selector",
                reason: "must not be empty".to_owned(),
            });
        }
        if raw.len() > MAX_SELECTOR_BYTES {
            return Err(ProfileError::TooLarge {
                what: "skill selector",
                size: raw.len(),
                limit: MAX_SELECTOR_BYTES,
            });
        }
        if raw.starts_with('!') {
            return Err(ProfileError::InvalidField {
                field: "skill selector",
                reason: "negated `!` patterns are forbidden in allowlists".to_owned(),
            });
        }
        if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
            return Err(ProfileError::InvalidField {
                field: "skill selector",
                reason: format!("`{}` has an empty path segment", printable(raw)),
            });
        }
        if raw
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        {
            return Err(ProfileError::InvalidField {
                field: "skill selector",
                reason: format!("`{}` contains a dot traversal segment", printable(raw)),
            });
        }
        if !raw.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'-' | b'.' | b'/' | b'*' | b'?' | b':')
        }) {
            return Err(ProfileError::InvalidField {
                field: "skill selector",
                reason: format!("`{}` contains disallowed characters", printable(raw)),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated skill selector text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this selector contains wildcard characters (`*` or `?`).
    pub fn is_glob(&self) -> bool {
        self.0.contains('*') || self.0.contains('?')
    }

    /// Matches a concrete skill name against this selector using linear-time `glob_match`.
    pub fn matches(&self, skill_name: &str) -> bool {
        if self.is_glob() {
            glob_match(&self.0, skill_name)
        } else {
            self.0 == skill_name
        }
    }
}

impl AsRef<str> for SkillSelector {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SkillSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SkillSelector {
    type Err = ProfileError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl<'de> Deserialize<'de> for SkillSelector {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SkillSelectorVisitor;

        impl Visitor<'_> for SkillSelectorVisitor {
            type Value = SkillSelector;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a validated skill selector of at most {MAX_SELECTOR_BYTES} bytes"
                )
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                SkillSelector::parse(v).map_err(E::custom)
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                SkillSelector::parse(&v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(SkillSelectorVisitor)
    }
}

/// Validated explicit model selector override (e.g. `anthropic/claude-sonnet-4-6`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ModelOverride(String);

impl ModelOverride {
    /// Validate and construct a [`ModelOverride`].
    pub fn parse(raw: &str) -> Result<Self, ProfileError> {
        if raw.is_empty() {
            return Err(ProfileError::InvalidField {
                field: "model override",
                reason: "must not be empty".to_owned(),
            });
        }
        if raw.len() > MAX_MODEL_OVERRIDE_BYTES {
            return Err(ProfileError::TooLarge {
                what: "model override",
                size: raw.len(),
                limit: MAX_MODEL_OVERRIDE_BYTES,
            });
        }
        if raw.starts_with('@') {
            return Err(ProfileError::InvalidField {
                field: "model override",
                reason: "role references starting with `@` belong in `model_role`".to_owned(),
            });
        }
        if !raw.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(ProfileError::InvalidField {
                field: "model override",
                reason: format!(
                    "`{}` must contain only printable non-whitespace ASCII characters",
                    printable(raw)
                ),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated model selector string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ModelOverride {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ModelOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ModelOverride {
    type Err = ProfileError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl<'de> Deserialize<'de> for ModelOverride {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ModelOverrideVisitor;

        impl Visitor<'_> for ModelOverrideVisitor {
            type Value = ModelOverride;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a validated model override of at most {MAX_MODEL_OVERRIDE_BYTES} bytes"
                )
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                ModelOverride::parse(v).map_err(E::custom)
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                ModelOverride::parse(&v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(ModelOverrideVisitor)
    }
}
