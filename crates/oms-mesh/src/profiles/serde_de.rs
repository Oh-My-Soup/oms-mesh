//! Bounded, fail-closed [`serde::Deserialize`] implementations for profile policy types and
//! [`AgentProfile`] (`CS-34`, `CS-37`).
//!
//! Internally tagged enums (`ToolAllowlist`, `SpawnTargets`, `SkillAllowlist`) are deserialized
//! directly via [`serde::de::MapAccess`] without serde's unbounded `Content` buffering so sequences
//! exceeding `MAX_*_LEN` are rejected immediately during streaming deserialization.

use std::{collections::BTreeSet, fmt, marker::PhantomData};

use oms_contracts::ModelRole;
use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};

use super::{
    AgentProfile, AgentProfileName, AgentProfileSource, MAX_DESCRIPTION_BYTES,
    MAX_SKILL_ALLOWLIST_LEN, MAX_SPAWN_DEPTH_CAP, MAX_SPAWN_TARGETS_LEN, MAX_SYSTEM_PROMPT_BYTES,
    MAX_TOOL_ALLOWLIST_LEN, ModelOverride, ProfileError, SkillAllowlist, SkillSelector,
    SpawnTargets, ToolAllowlist, ToolName, validate_description, validate_system_prompt,
};

struct BoundedSetSeed<T> {
    what: &'static str,
    limit: usize,
    marker: PhantomData<T>,
}

impl<T> BoundedSetSeed<T> {
    const fn new(what: &'static str, limit: usize) -> Self {
        Self {
            what,
            limit,
            marker: PhantomData,
        }
    }
}

impl<'de, T> DeserializeSeed<'de> for BoundedSetSeed<T>
where
    T: Deserialize<'de> + Ord,
{
    type Value = BTreeSet<T>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedSetVisitor<T> {
            what: &'static str,
            limit: usize,
            marker: PhantomData<T>,
        }

        impl<'de, T> Visitor<'de> for BoundedSetVisitor<T>
        where
            T: Deserialize<'de> + Ord,
        {
            type Value = BTreeSet<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a sequence of at most {} entries for {}",
                    self.limit, self.what
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut set = BTreeSet::new();
                let mut seen: usize = 0;
                while seen < self.limit {
                    let Some(item) = seq.next_element::<T>()? else {
                        return Ok(set);
                    };
                    set.insert(item);
                    seen = seen.saturating_add(1);
                }
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(ProfileError::LimitReached {
                        what: self.what,
                        limit: self.limit,
                    }));
                }
                Ok(set)
            }
        }

        deserializer.deserialize_seq(BoundedSetVisitor {
            what: self.what,
            limit: self.limit,
            marker: PhantomData,
        })
    }
}

impl<'de> Deserialize<'de> for ToolAllowlist {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Mode,
            Tools,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Mode {
            InheritParent,
            AllowOnly,
        }

        struct ToolAllowlistVisitor;

        impl<'de> Visitor<'de> for ToolAllowlistVisitor {
            type Value = ToolAllowlist;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a tagged ToolAllowlist object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut mode: Option<Mode> = None;
                let mut tools: Option<BTreeSet<ToolName>> = None;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Mode => {
                            if mode.is_some() {
                                return Err(de::Error::duplicate_field("mode"));
                            }
                            mode = Some(map.next_value()?);
                        }
                        Field::Tools => {
                            if matches!(mode, Some(Mode::InheritParent)) {
                                return Err(de::Error::custom(
                                    "unexpected field `tools` for `tool_allowlist` mode `inherit_parent`",
                                ));
                            }
                            if tools.is_some() {
                                return Err(de::Error::duplicate_field("tools"));
                            }
                            let set = map.next_value_seed(BoundedSetSeed::<ToolName>::new(
                                "tool_allowlist",
                                MAX_TOOL_ALLOWLIST_LEN,
                            ))?;
                            tools = Some(set);
                        }
                    }
                }

                match mode.ok_or_else(|| de::Error::missing_field("mode"))? {
                    Mode::InheritParent => {
                        if tools.is_some() {
                            return Err(de::Error::custom(
                                "unexpected field `tools` for `tool_allowlist` mode `inherit_parent`",
                            ));
                        }
                        Ok(ToolAllowlist::InheritParent)
                    }
                    Mode::AllowOnly => {
                        let tools = tools.ok_or_else(|| de::Error::missing_field("tools"))?;
                        Ok(ToolAllowlist::AllowOnly { tools })
                    }
                }
            }
        }

        deserializer.deserialize_map(ToolAllowlistVisitor)
    }
}

impl<'de> Deserialize<'de> for SpawnTargets {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Mode,
            Targets,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Mode {
            None,
            AllowOnly,
            Any,
        }

        struct SpawnTargetsVisitor;

        impl<'de> Visitor<'de> for SpawnTargetsVisitor {
            type Value = SpawnTargets;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a tagged SpawnTargets object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut mode: Option<Mode> = None;
                let mut targets: Option<BTreeSet<AgentProfileName>> = None;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Mode => {
                            if mode.is_some() {
                                return Err(de::Error::duplicate_field("mode"));
                            }
                            mode = Some(map.next_value()?);
                        }
                        Field::Targets => {
                            if matches!(mode, Some(Mode::None)) {
                                return Err(de::Error::custom(
                                    "unexpected field `targets` for `allowed_spawn_targets` mode `none`",
                                ));
                            }
                            if matches!(mode, Some(Mode::Any)) {
                                return Err(de::Error::custom(
                                    "unexpected field `targets` for `allowed_spawn_targets` mode `any`",
                                ));
                            }
                            if targets.is_some() {
                                return Err(de::Error::duplicate_field("targets"));
                            }
                            let set =
                                map.next_value_seed(BoundedSetSeed::<AgentProfileName>::new(
                                    "allowed_spawn_targets",
                                    MAX_SPAWN_TARGETS_LEN,
                                ))?;
                            targets = Some(set);
                        }
                    }
                }

                match mode.ok_or_else(|| de::Error::missing_field("mode"))? {
                    Mode::None => {
                        if targets.is_some() {
                            return Err(de::Error::custom(
                                "unexpected field `targets` for `allowed_spawn_targets` mode `none`",
                            ));
                        }
                        Ok(SpawnTargets::None)
                    }
                    Mode::Any => {
                        if targets.is_some() {
                            return Err(de::Error::custom(
                                "unexpected field `targets` for `allowed_spawn_targets` mode `any`",
                            ));
                        }
                        Ok(SpawnTargets::Any)
                    }
                    Mode::AllowOnly => {
                        let targets = targets.ok_or_else(|| de::Error::missing_field("targets"))?;
                        // Normalize empty allowlists to `SpawnTargets::None` (matches `allow_only`).
                        if targets.is_empty() {
                            Ok(SpawnTargets::None)
                        } else {
                            Ok(SpawnTargets::AllowOnly { targets })
                        }
                    }
                }
            }
        }

        deserializer.deserialize_map(SpawnTargetsVisitor)
    }
}

impl<'de> Deserialize<'de> for SkillAllowlist {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Mode,
            Patterns,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Mode {
            InheritParent,
            AllowOnly,
        }

        struct SkillAllowlistVisitor;

        impl<'de> Visitor<'de> for SkillAllowlistVisitor {
            type Value = SkillAllowlist;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a tagged SkillAllowlist object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut mode: Option<Mode> = None;
                let mut patterns: Option<BTreeSet<SkillSelector>> = None;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Mode => {
                            if mode.is_some() {
                                return Err(de::Error::duplicate_field("mode"));
                            }
                            mode = Some(map.next_value()?);
                        }
                        Field::Patterns => {
                            if matches!(mode, Some(Mode::InheritParent)) {
                                return Err(de::Error::custom(
                                    "unexpected field `patterns` for `skill_allowlist` mode `inherit_parent`",
                                ));
                            }
                            if patterns.is_some() {
                                return Err(de::Error::duplicate_field("patterns"));
                            }
                            let set = map.next_value_seed(BoundedSetSeed::<SkillSelector>::new(
                                "skill_allowlist",
                                MAX_SKILL_ALLOWLIST_LEN,
                            ))?;
                            patterns = Some(set);
                        }
                    }
                }

                match mode.ok_or_else(|| de::Error::missing_field("mode"))? {
                    Mode::InheritParent => {
                        if patterns.is_some() {
                            return Err(de::Error::custom(
                                "unexpected field `patterns` for `skill_allowlist` mode `inherit_parent`",
                            ));
                        }
                        Ok(SkillAllowlist::InheritParent)
                    }
                    Mode::AllowOnly => {
                        let patterns =
                            patterns.ok_or_else(|| de::Error::missing_field("patterns"))?;
                        Ok(SkillAllowlist::AllowOnly { patterns })
                    }
                }
            }
        }

        deserializer.deserialize_map(SkillAllowlistVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgentProfile {
    name: AgentProfileName,
    #[serde(deserialize_with = "deserialize_description")]
    description: String,
    #[serde(deserialize_with = "deserialize_system_prompt")]
    system_prompt: String,
    #[serde(default)]
    model_role: Option<ModelRole>,
    #[serde(default)]
    model_override: Option<ModelOverride>,
    #[serde(default)]
    tool_allowlist: ToolAllowlist,
    #[serde(default)]
    read_only: bool,
    #[serde(default, deserialize_with = "deserialize_max_spawn_depth")]
    max_spawn_depth: u8,
    #[serde(default)]
    allowed_spawn_targets: SpawnTargets,
    #[serde(default)]
    skill_allowlist: SkillAllowlist,
    source: AgentProfileSource,
}

fn deserialize_description<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    struct DescriptionVisitor;

    impl Visitor<'_> for DescriptionVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                formatter,
                "a non-empty single-line description of at most {MAX_DESCRIPTION_BYTES} bytes"
            )
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            validate_description(v).map_err(E::custom)?;
            Ok(v.to_owned())
        }

        fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            validate_description(&v).map_err(E::custom)?;
            Ok(v)
        }
    }

    deserializer.deserialize_str(DescriptionVisitor)
}

fn deserialize_system_prompt<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    struct SystemPromptVisitor;

    impl Visitor<'_> for SystemPromptVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                formatter,
                "a non-empty system prompt of at most {MAX_SYSTEM_PROMPT_BYTES} bytes without NUL bytes"
            )
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            validate_system_prompt(v).map_err(E::custom)?;
            Ok(v.to_owned())
        }

        fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            validate_system_prompt(&v).map_err(E::custom)?;
            Ok(v)
        }
    }

    deserializer.deserialize_str(SystemPromptVisitor)
}

fn deserialize_max_spawn_depth<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let depth = u8::deserialize(deserializer)?;
    if depth > MAX_SPAWN_DEPTH_CAP {
        return Err(de::Error::custom(ProfileError::InvalidField {
            field: "max_spawn_depth",
            reason: format!("{depth} exceeds maximum allowed depth {MAX_SPAWN_DEPTH_CAP}"),
        }));
    }
    Ok(depth)
}

impl<'de> Deserialize<'de> for AgentProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawAgentProfile::deserialize(deserializer)?;
        let profile = Self {
            name: raw.name,
            description: raw.description,
            system_prompt: raw.system_prompt,
            model_role: raw.model_role,
            model_override: raw.model_override,
            tool_allowlist: raw.tool_allowlist,
            read_only: raw.read_only,
            max_spawn_depth: raw.max_spawn_depth,
            allowed_spawn_targets: raw.allowed_spawn_targets,
            skill_allowlist: raw.skill_allowlist,
            source: raw.source,
        };
        profile.validate().map_err(de::Error::custom)?;
        Ok(profile)
    }
}
