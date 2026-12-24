//! Bounded, fail-closed [`serde::Deserialize`] implementations for profile policy types,
//! model-selection enums, and [`AgentProfile`] (`CS-34`, `CS-37`).
//!
//! Internally tagged policy enums (`ToolAllowlist`, `SpawnTargets`, `SkillAllowlist`) and
//! adjacently tagged model-selection enums (`ModelSelectionOverride`, `EffectiveModel`) are
//! deserialized directly via [`serde::de::MapAccess`] without serde's unbounded `Content`
//! buffering so oversized payloads, unknown fields, duplicate fields, and unexpected variant
//! fields are rejected immediately during streaming deserialization.

use std::{collections::BTreeSet, fmt, marker::PhantomData};

use oms_contracts::{MAX_MODEL_ROLE_SLUG_LEN, ModelRole};
use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};

use super::{
    AgentProfile, AgentProfileName, AgentProfileSource, EffectiveModel, MAX_DESCRIPTION_BYTES,
    MAX_MODEL_OVERRIDE_BYTES, MAX_SKILL_ALLOWLIST_LEN, MAX_SPAWN_DEPTH_CAP, MAX_SPAWN_TARGETS_LEN,
    MAX_SYSTEM_PROMPT_BYTES, MAX_TOOL_ALLOWLIST_LEN, ModelOverride, ModelSelectionOverride,
    ProfileError, SkillAllowlist, SkillSelector, SpawnTargets, ToolAllowlist, ToolName,
    validate_description, validate_system_prompt,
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

struct BoundedStringSeed {
    what: &'static str,
    limit: usize,
}

impl BoundedStringSeed {
    const fn new(what: &'static str, limit: usize) -> Self {
        Self { what, limit }
    }
}

impl<'de> DeserializeSeed<'de> for BoundedStringSeed {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedStringVisitor {
            what: &'static str,
            limit: usize,
        }

        impl Visitor<'_> for BoundedStringVisitor {
            type Value = String;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a string of at most {} bytes for {}",
                    self.limit, self.what
                )
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v.len() > self.limit {
                    return Err(E::custom(ProfileError::TooLarge {
                        what: self.what,
                        size: v.len(),
                        limit: self.limit,
                    }));
                }
                Ok(v.to_owned())
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v.len() > self.limit {
                    return Err(E::custom(ProfileError::TooLarge {
                        what: self.what,
                        size: v.len(),
                        limit: self.limit,
                    }));
                }
                Ok(v)
            }
        }

        deserializer.deserialize_str(BoundedStringVisitor {
            what: self.what,
            limit: self.limit,
        })
    }
}

fn parse_bounded_model_role(raw: &str) -> Result<ModelRole, ProfileError> {
    if raw.len() > MAX_MODEL_ROLE_SLUG_LEN {
        return Err(ProfileError::TooLarge {
            what: "model_role",
            size: raw.len(),
            limit: MAX_MODEL_ROLE_SLUG_LEN,
        });
    }
    ModelRole::parse(raw).map_err(|error| ProfileError::InvalidField {
        field: "model_role",
        reason: error.to_string(),
    })
}

struct BoundedModelRoleSeed;

impl<'de> DeserializeSeed<'de> for BoundedModelRoleSeed {
    type Value = ModelRole;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedModelRoleVisitor;

        impl Visitor<'_> for BoundedModelRoleVisitor {
            type Value = ModelRole;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a validated model role of at most {MAX_MODEL_ROLE_SLUG_LEN} bytes"
                )
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                parse_bounded_model_role(v).map_err(E::custom)
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                parse_bounded_model_role(&v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(BoundedModelRoleVisitor)
    }
}

impl<'de> Deserialize<'de> for ModelSelectionOverride {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Kind,
            Value,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Kind {
            Role,
            Model,
        }

        enum State {
            Empty,
            KindOnly(Kind),
            DeferredValue(String),
            Ready(ModelSelectionOverride),
        }

        struct ModelSelectionOverrideVisitor;

        impl<'de> Visitor<'de> for ModelSelectionOverrideVisitor {
            type Value = ModelSelectionOverride;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a tagged ModelSelectionOverride object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut state = State::Empty;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Kind => {
                            state = match state {
                                State::Empty => State::KindOnly(map.next_value::<Kind>()?),
                                State::DeferredValue(raw) => {
                                    let resolved = match map.next_value::<Kind>()? {
                                        Kind::Role => parse_bounded_model_role(&raw)
                                            .map(ModelSelectionOverride::Role)
                                            .map_err(de::Error::custom)?,
                                        Kind::Model => ModelOverride::parse(&raw)
                                            .map(ModelSelectionOverride::Model)
                                            .map_err(de::Error::custom)?,
                                    };
                                    State::Ready(resolved)
                                }
                                State::KindOnly(_) | State::Ready(_) => {
                                    return Err(de::Error::duplicate_field("kind"));
                                }
                            };
                        }
                        Field::Value => {
                            state = match state {
                                State::Empty => State::DeferredValue(map.next_value_seed(
                                    BoundedStringSeed::new(
                                        "model_selection_override",
                                        MAX_MODEL_OVERRIDE_BYTES,
                                    ),
                                )?),
                                State::KindOnly(Kind::Role) => {
                                    State::Ready(ModelSelectionOverride::Role(
                                        map.next_value_seed(BoundedModelRoleSeed)?,
                                    ))
                                }
                                State::KindOnly(Kind::Model) => {
                                    State::Ready(ModelSelectionOverride::Model(map.next_value()?))
                                }
                                State::DeferredValue(_) | State::Ready(_) => {
                                    return Err(de::Error::duplicate_field("value"));
                                }
                            };
                        }
                    }
                }

                match state {
                    State::Ready(selection) => Ok(selection),
                    State::Empty | State::DeferredValue(_) => Err(de::Error::missing_field("kind")),
                    State::KindOnly(_) => Err(de::Error::missing_field("value")),
                }
            }
        }

        deserializer.deserialize_map(ModelSelectionOverrideVisitor)
    }
}

impl<'de> Deserialize<'de> for EffectiveModel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Kind,
            Value,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Kind {
            Override,
            Role,
            InheritDefault,
        }

        enum State {
            Empty,
            KindOnly(Kind),
            DeferredValue(String),
            Ready(EffectiveModel),
        }

        struct EffectiveModelVisitor;

        impl<'de> Visitor<'de> for EffectiveModelVisitor {
            type Value = EffectiveModel;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a tagged EffectiveModel object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut state = State::Empty;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Kind => {
                            state = match state {
                                State::Empty => State::KindOnly(map.next_value::<Kind>()?),
                                State::DeferredValue(raw) => {
                                    let resolved = match map.next_value::<Kind>()? {
                                        Kind::Override => ModelOverride::parse(&raw)
                                            .map(EffectiveModel::Override)
                                            .map_err(de::Error::custom)?,
                                        Kind::Role => parse_bounded_model_role(&raw)
                                            .map(EffectiveModel::Role)
                                            .map_err(de::Error::custom)?,
                                        Kind::InheritDefault => {
                                            return Err(de::Error::custom(
                                                "unexpected field `value` for `effective_model` kind `inherit_default`",
                                            ));
                                        }
                                    };
                                    State::Ready(resolved)
                                }
                                State::KindOnly(_) | State::Ready(_) => {
                                    return Err(de::Error::duplicate_field("kind"));
                                }
                            };
                        }
                        Field::Value => {
                            state = match state {
                                State::Empty => State::DeferredValue(map.next_value_seed(
                                    BoundedStringSeed::new(
                                        "effective_model",
                                        MAX_MODEL_OVERRIDE_BYTES,
                                    ),
                                )?),
                                State::KindOnly(Kind::InheritDefault) => {
                                    return Err(de::Error::custom(
                                        "unexpected field `value` for `effective_model` kind `inherit_default`",
                                    ));
                                }
                                State::KindOnly(Kind::Override) => {
                                    State::Ready(EffectiveModel::Override(map.next_value()?))
                                }
                                State::KindOnly(Kind::Role) => State::Ready(EffectiveModel::Role(
                                    map.next_value_seed(BoundedModelRoleSeed)?,
                                )),
                                State::DeferredValue(_) | State::Ready(_) => {
                                    return Err(de::Error::duplicate_field("value"));
                                }
                            };
                        }
                    }
                }

                match state {
                    State::Ready(model) => Ok(model),
                    State::KindOnly(Kind::InheritDefault) => Ok(EffectiveModel::InheritDefault),
                    State::Empty | State::DeferredValue(_) => Err(de::Error::missing_field("kind")),
                    State::KindOnly(Kind::Override | Kind::Role) => {
                        Err(de::Error::missing_field("value"))
                    }
                }
            }
        }

        deserializer.deserialize_map(EffectiveModelVisitor)
    }
}
