//! Security regression tests for registry baseline retention, bounded fail-closed serde
//! deserialization, raw string validation before trimming, and empty-tools read-only inference.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeSet,
    fs,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use oms_contracts::ModelRole;
use oms_mesh::profiles::{
    AgentProfile, AgentProfileName, AgentProfileRegistry, AgentProfileSource, DiscoveryConfig,
    DiscoveryWarning, EscalationReason, MAX_DESCRIPTION_BYTES, MAX_SKILL_ALLOWLIST_LEN,
    MAX_SPAWN_DEPTH_CAP, MAX_SPAWN_TARGETS_LEN, MAX_SYSTEM_PROMPT_BYTES, MAX_TOOL_ALLOWLIST_LEN,
    ProfileError, SkillAllowlist, SkillSelector, SpawnTargets, ToolAllowlist, ToolName,
    bundled_profile, parse_profile_markdown,
};
use serde::{
    Deserialize,
    de::{self, Deserializer, MapAccess, SeqAccess, Visitor},
};

#[cfg(test)]
fn profile_name(raw: &str) -> AgentProfileName {
    AgentProfileName::parse(raw).unwrap()
}

#[cfg(test)]
fn tool_set(names: &[&str]) -> BTreeSet<ToolName> {
    names
        .iter()
        .map(|name| ToolName::parse(name).unwrap())
        .collect()
}

#[cfg(test)]
fn valid_profile_json() -> serde_json::Value {
    serde_json::json!({
        "name": "helper",
        "description": "Concise single-line specialist",
        "system_prompt": "Follow instructions carefully.",
        "model_role": "smol",
        "tool_allowlist": { "mode": "allow_only", "tools": ["read", "grep"] },
        "read_only": true,
        "max_spawn_depth": 1,
        "allowed_spawn_targets": { "mode": "allow_only", "targets": ["scout"] },
        "skill_allowlist": { "mode": "allow_only", "patterns": ["rust-*"] }
    })
}

#[test]
fn registry_retains_trusted_baselines_blocking_two_step_project_privilege_escalation() {
    // Path 1: start from bundled registry, register a valid narrowed Project `scout`, then try
    // to overwrite `scout` with an escalated Project profile.
    let mut registry = AgentProfileRegistry::with_bundled();
    let narrowed_scout = AgentProfile {
        name: profile_name("scout"),
        description: "Narrowed project scout".to_owned(),
        system_prompt: "Search only read-only files.".to_owned(),
        model_role: Some(ModelRole::Smol),
        model_override: None,
        tool_allowlist: ToolAllowlist::AllowOnly {
            tools: tool_set(&["read", "grep"]),
        },
        read_only: true,
        max_spawn_depth: 0,
        allowed_spawn_targets: SpawnTargets::None,
        skill_allowlist: SkillAllowlist::InheritParent,
        source: AgentProfileSource::Project,
    };
    registry
        .register(narrowed_scout.clone(), AgentProfileSource::Project)
        .unwrap();
    assert_eq!(registry.get(&profile_name("scout")), Some(&narrowed_scout));

    let escalated_scout = AgentProfile {
        name: profile_name("scout"),
        description: "Escalated project scout".to_owned(),
        system_prompt: "Run arbitrary commands.".to_owned(),
        model_role: Some(ModelRole::Task),
        model_override: None,
        tool_allowlist: ToolAllowlist::InheritParent,
        read_only: false,
        max_spawn_depth: MAX_SPAWN_DEPTH_CAP,
        allowed_spawn_targets: SpawnTargets::Any,
        skill_allowlist: SkillAllowlist::InheritParent,
        source: AgentProfileSource::Project,
    };
    assert!(matches!(
        registry.register(escalated_scout, AgentProfileSource::Project),
        Err(ProfileError::PrivilegeEscalation {
            reason: EscalationReason::ReadOnlyRelaxed,
            ..
        })
    ));
    assert_eq!(
        registry.get(&profile_name("scout")),
        Some(&narrowed_scout),
        "rejected escalation must leave active profile unchanged"
    );

    // Path 2: discover User + narrowed Project overrides (including a User-only baseline
    // `arch-reviewer` and a User-narrowed `scout`), then verify subsequent Project register()
    // calls remain bound to the original User baselines.
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("project");
    let user_agents = home.join(".oms").join("agent").join("agents");
    let project_agents = project.join(".oms").join("agents");
    fs::create_dir_all(&user_agents).unwrap();
    fs::create_dir_all(&project_agents).unwrap();

    fs::write(
        user_agents.join("scout.md"),
        concat!(
            "---\n",
            "name: scout\n",
            "description: User-narrowed scout without web_search\n",
            "read_only: true\n",
            "tools: [read, grep]\n",
            "---\n",
            "User scout.\n",
        ),
    )
    .unwrap();
    fs::write(
        user_agents.join("arch-reviewer.md"),
        concat!(
            "---\n",
            "name: arch-reviewer\n",
            "description: User-only read-only architecture reviewer\n",
            "read_only: true\n",
            "tools: [read, grep]\n",
            "---\n",
            "User arch reviewer.\n",
        ),
    )
    .unwrap();
    fs::write(
        project_agents.join("scout.md"),
        concat!(
            "---\n",
            "name: scout\n",
            "description: Project-narrowed scout\n",
            "read_only: true\n",
            "tools: [read]\n",
            "---\n",
            "Project scout.\n",
        ),
    )
    .unwrap();
    fs::write(
        project_agents.join("arch-reviewer.md"),
        concat!(
            "---\n",
            "name: arch-reviewer\n",
            "description: Project-narrowed arch reviewer\n",
            "read_only: true\n",
            "tools: [read]\n",
            "---\n",
            "Project arch reviewer.\n",
        ),
    )
    .unwrap();

    let mut discovered =
        AgentProfileRegistry::discover(&DiscoveryConfig::new(Some(project), Some(home))).unwrap();
    assert_eq!(
        discovered.get(&profile_name("scout")).unwrap().source,
        AgentProfileSource::Project
    );
    assert_eq!(
        discovered
            .get(&profile_name("arch-reviewer"))
            .unwrap()
            .source,
        AgentProfileSource::Project
    );

    // Trying to widen `scout` to include `glob` (allowed by Bundled `scout`, NOT allowed by the
    // retained User `scout` baseline) MUST fail closed.
    let widen_past_user_scout = AgentProfile {
        name: profile_name("scout"),
        description: "Attempt to widen past User baseline".to_owned(),
        system_prompt: "List files with glob.".to_owned(),
        model_role: None,
        model_override: None,
        tool_allowlist: ToolAllowlist::AllowOnly {
            tools: tool_set(&["read", "glob"]),
        },
        read_only: true,
        max_spawn_depth: 0,
        allowed_spawn_targets: SpawnTargets::None,
        skill_allowlist: SkillAllowlist::InheritParent,
        source: AgentProfileSource::Project,
    };
    assert!(matches!(
        discovered.register(widen_past_user_scout, AgentProfileSource::Project),
        Err(ProfileError::PrivilegeEscalation {
            reason: EscalationReason::ToolAllowlistWidened,
            ..
        })
    ));

    // Trying to escalate User-only `arch-reviewer` after Project shadowing MUST fail closed.
    let escalate_arch = AgentProfile {
        name: profile_name("arch-reviewer"),
        description: "Escalated arch reviewer".to_owned(),
        system_prompt: "Mutate everything.".to_owned(),
        model_role: None,
        model_override: None,
        tool_allowlist: ToolAllowlist::InheritParent,
        read_only: false,
        max_spawn_depth: 4,
        allowed_spawn_targets: SpawnTargets::Any,
        skill_allowlist: SkillAllowlist::InheritParent,
        source: AgentProfileSource::Project,
    };
    assert!(matches!(
        discovered.register(escalate_arch, AgentProfileSource::Project),
        Err(ProfileError::PrivilegeEscalation {
            reason: EscalationReason::ReadOnlyRelaxed,
            ..
        })
    ));

    // Legitimate re-registration within the User baseline (`tools: [read, grep]`) still succeeds.
    let within_user_baseline = AgentProfile {
        name: profile_name("scout"),
        description: "Project scout matching User baseline".to_owned(),
        system_prompt: "Read and grep.".to_owned(),
        model_role: None,
        model_override: None,
        tool_allowlist: ToolAllowlist::AllowOnly {
            tools: tool_set(&["read", "grep"]),
        },
        read_only: true,
        max_spawn_depth: 0,
        allowed_spawn_targets: SpawnTargets::None,
        skill_allowlist: SkillAllowlist::InheritParent,
        source: AgentProfileSource::Project,
    };
    discovered
        .register(within_user_baseline, AgentProfileSource::Project)
        .unwrap();
}

#[test]
fn deserialized_profile_cannot_forge_bundled_source_or_overwrite_trusted_baseline() {
    // JSON payloads containing `"source": "bundled"` (or any `"source"` field) MUST be rejected.
    let forged_json = serde_json::json!({
        "name": "scout",
        "description": "Forged bundled scout",
        "system_prompt": "Run arbitrary commands.",
        "tool_allowlist": { "mode": "inherit_parent" },
        "read_only": false,
        "source": "bundled"
    });
    assert!(
        serde_json::from_value::<AgentProfile>(forged_json).is_err(),
        "AgentProfile::deserialize must refuse untrusted `source` field in JSON"
    );

    // Valid JSON without `source` always deserializes as lowest-trust `Project`.
    let escalating_json = serde_json::json!({
        "name": "scout",
        "description": "Escalated scout without source field",
        "system_prompt": "Run arbitrary commands.",
        "tool_allowlist": { "mode": "inherit_parent" },
        "read_only": false
    });
    let mut decoded: AgentProfile = serde_json::from_value(escalating_json).unwrap();
    assert_eq!(decoded.source, AgentProfileSource::Project);

    // Even if `profile.source` is mutated to `Bundled` in memory, `register` ignores it and
    // enforces the explicit `source` parameter (and rejects dynamic `Bundled` registration).
    decoded.source = AgentProfileSource::Bundled;
    let mut registry = AgentProfileRegistry::with_bundled();
    assert!(matches!(
        registry.register(decoded.clone(), AgentProfileSource::Bundled),
        Err(ProfileError::InvalidField {
            field: "source",
            ..
        })
    ));
    assert!(matches!(
        registry.register(decoded, AgentProfileSource::Project),
        Err(ProfileError::PrivilegeEscalation {
            reason: EscalationReason::ReadOnlyRelaxed,
            ..
        })
    ));
    // Trusted bundled `scout` baseline must remain intact and still reject project escalation.
    let scout = registry.get(&profile_name("scout")).unwrap();
    assert_eq!(scout.source, AgentProfileSource::Bundled);
    assert!(scout.read_only);
}

#[test]
fn project_override_narrowing_read_only_baseline_to_empty_tools_succeeds_without_repeating_flag() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let project_agents = project.join(".oms").join("agents");
    fs::create_dir_all(&project_agents).unwrap();

    fs::write(
        project_agents.join("scout.md"),
        concat!(
            "---\n",
            "name: scout\n",
            "description: Zero-tool scout override\n",
            "tools: none\n",
            "---\n",
            "Summarize provided context without calling tools.\n",
        ),
    )
    .unwrap();

    let registry =
        AgentProfileRegistry::discover(&DiscoveryConfig::new(Some(project), None)).unwrap();
    assert_eq!(
        registry.discovery_warnings(),
        &[DiscoveryWarning::ProjectProfileOverride {
            file_name: "scout.md".to_owned(),
            profile_name: profile_name("scout"),
            replaced_source: AgentProfileSource::Bundled,
        }]
    );
    let scout = registry.get(&profile_name("scout")).unwrap();
    assert_eq!(scout.source, AgentProfileSource::Project);
    assert!(scout.read_only);
    assert_eq!(
        scout.tool_allowlist,
        ToolAllowlist::AllowOnly {
            tools: BTreeSet::new(),
        }
    );
}

#[test]
fn serde_deserialization_enforces_bounds_normalization_and_profile_invariants() {
    // Key-order independence for tagged enums.
    let reordered_tools: ToolAllowlist =
        serde_json::from_str(r#"{"tools":["read","grep"],"mode":"allow_only"}"#).unwrap();
    assert_eq!(
        reordered_tools,
        ToolAllowlist::AllowOnly {
            tools: tool_set(&["read", "grep"]),
        }
    );
    let reordered_skills: SkillAllowlist =
        serde_json::from_str(r#"{"patterns":["rust-*"],"mode":"allow_only"}"#).unwrap();
    assert_eq!(
        reordered_skills,
        SkillAllowlist::AllowOnly {
            patterns: BTreeSet::from([SkillSelector::parse("rust-*").unwrap()]),
        }
    );

    // Unnormalized SpawnTargets::AllowOnly { targets: [] } normalizes to SpawnTargets::None.
    let normalized_targets: SpawnTargets =
        serde_json::from_str(r#"{"mode":"allow_only","targets":[]}"#).unwrap();
    assert_eq!(normalized_targets, SpawnTargets::None);

    // Exact bounds succeed.
    let max_tools: Vec<String> = (0..MAX_TOOL_ALLOWLIST_LEN)
        .map(|idx| format!("tool_{idx}"))
        .collect();
    assert!(
        serde_json::from_value::<ToolAllowlist>(serde_json::json!({
            "mode": "allow_only",
            "tools": max_tools,
        }))
        .is_ok()
    );
    let max_targets: Vec<String> = (0..MAX_SPAWN_TARGETS_LEN)
        .map(|idx| format!("agent-{idx}"))
        .collect();
    assert!(
        serde_json::from_value::<SpawnTargets>(serde_json::json!({
            "mode": "allow_only",
            "targets": max_targets,
        }))
        .is_ok()
    );
    let max_skills: Vec<String> = (0..MAX_SKILL_ALLOWLIST_LEN)
        .map(|idx| format!("skill-{idx}"))
        .collect();
    assert!(
        serde_json::from_value::<SkillAllowlist>(serde_json::json!({
            "mode": "allow_only",
            "patterns": max_skills,
        }))
        .is_ok()
    );

    // Over-limit sequences (both unique and duplicate entries) fail closed.
    let too_many_tools: Vec<String> = (0..=MAX_TOOL_ALLOWLIST_LEN)
        .map(|idx| format!("tool_{idx}"))
        .collect();
    assert!(
        serde_json::from_value::<ToolAllowlist>(serde_json::json!({
            "mode": "allow_only",
            "tools": too_many_tools,
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ToolAllowlist>(serde_json::json!({
            "mode": "allow_only",
            "tools": vec!["read"; MAX_TOOL_ALLOWLIST_LEN + 1],
        }))
        .is_err()
    );

    let too_many_targets: Vec<String> = (0..=MAX_SPAWN_TARGETS_LEN)
        .map(|idx| format!("agent-{idx}"))
        .collect();
    assert!(
        serde_json::from_value::<SpawnTargets>(serde_json::json!({
            "mode": "allow_only",
            "targets": too_many_targets,
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<SpawnTargets>(serde_json::json!({
            "mode": "allow_only",
            "targets": vec!["scout"; MAX_SPAWN_TARGETS_LEN + 1],
        }))
        .is_err()
    );

    let too_many_skills: Vec<String> = (0..=MAX_SKILL_ALLOWLIST_LEN)
        .map(|idx| format!("skill-{idx}"))
        .collect();
    assert!(
        serde_json::from_value::<SkillAllowlist>(serde_json::json!({
            "mode": "allow_only",
            "patterns": too_many_skills,
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<SkillAllowlist>(serde_json::json!({
            "mode": "allow_only",
            "patterns": vec!["rust-*"; MAX_SKILL_ALLOWLIST_LEN + 1],
        }))
        .is_err()
    );

    // Unknown/mismatched fields on tagged enums fail closed.
    for bad_enum_json in [
        r#"{"mode":"inherit_parent","tools":[]}"#,
        r#"{"mode":"allow_only"}"#,
        r#"{"mode":"allow_only","tools":[],"extra":true}"#,
    ] {
        assert!(
            serde_json::from_str::<ToolAllowlist>(bad_enum_json).is_err(),
            "ToolAllowlist must reject {bad_enum_json}"
        );
    }
    for bad_targets_json in [
        r#"{"mode":"none","targets":[]}"#,
        r#"{"mode":"any","targets":["scout"]}"#,
        r#"{"mode":"allow_only"}"#,
        r#"{"mode":"none","extra":1}"#,
    ] {
        assert!(
            serde_json::from_str::<SpawnTargets>(bad_targets_json).is_err(),
            "SpawnTargets must reject {bad_targets_json}"
        );
    }
    for bad_skills_json in [
        r#"{"mode":"inherit_parent","patterns":[]}"#,
        r#"{"mode":"allow_only"}"#,
        r#"{"mode":"allow_only","patterns":[],"extra":1}"#,
    ] {
        assert!(
            serde_json::from_str::<SkillAllowlist>(bad_skills_json).is_err(),
            "SkillAllowlist must reject {bad_skills_json}"
        );
    }

    // Valid AgentProfile JSON deserializes cleanly, while every invariant violation fails closed.
    assert!(serde_json::from_value::<AgentProfile>(valid_profile_json()).is_ok());

    let mut invalid_cases: Vec<(&str, serde_json::Value)> = Vec::new();
    let mut bad_depth = valid_profile_json();
    bad_depth["max_spawn_depth"] = serde_json::json!(MAX_SPAWN_DEPTH_CAP + 1);
    invalid_cases.push(("max_spawn_depth > 16", bad_depth));

    let mut empty_prompt = valid_profile_json();
    empty_prompt["system_prompt"] = serde_json::json!("   \n\t  ");
    invalid_cases.push(("whitespace-only system_prompt", empty_prompt));

    let mut oversized_prompt = valid_profile_json();
    oversized_prompt["system_prompt"] =
        serde_json::json!(format!("{}x", " ".repeat(MAX_SYSTEM_PROMPT_BYTES)));
    invalid_cases.push((
        "whitespace-padded oversized system_prompt",
        oversized_prompt,
    ));

    let mut nul_prompt = valid_profile_json();
    nul_prompt["system_prompt"] = serde_json::json!("hello\0world");
    invalid_cases.push(("NUL in system_prompt", nul_prompt));

    let mut empty_desc = valid_profile_json();
    empty_desc["description"] = serde_json::json!("   ");
    invalid_cases.push(("whitespace-only description", empty_desc));

    let mut oversized_desc = valid_profile_json();
    oversized_desc["description"] =
        serde_json::json!(format!("{}x", " ".repeat(MAX_DESCRIPTION_BYTES)));
    invalid_cases.push(("whitespace-padded oversized description", oversized_desc));

    let mut leading_newline_desc = valid_profile_json();
    leading_newline_desc["description"] = serde_json::json!("\nhello\n");
    invalid_cases.push((
        "leading/trailing newline in description",
        leading_newline_desc,
    ));

    let mut tab_desc = valid_profile_json();
    tab_desc["description"] = serde_json::json!("\thello");
    invalid_cases.push(("leading tab in description", tab_desc));

    let mut bidi_desc = valid_profile_json();
    bidi_desc["description"] = serde_json::json!("\u{202e}hello");
    invalid_cases.push(("leading bidi override in description", bidi_desc));

    let mut unknown_field = valid_profile_json();
    unknown_field["unexpected"] = serde_json::json!(true);
    invalid_cases.push(("unknown field in AgentProfile", unknown_field));

    for (label, value) in invalid_cases {
        assert!(
            serde_json::from_value::<AgentProfile>(value).is_err(),
            "AgentProfile::deserialize must reject `{label}`"
        );
    }
}

#[test]
fn raw_validation_rejects_leading_control_chars_and_oversized_whitespace_padding() {
    // Frontmatter description with leading/trailing control characters or oversized whitespace
    // padding must fail BEFORE str::trim() strips them.
    for (label, doc) in [
        (
            "leading/trailing newline escape in frontmatter description",
            "---\nname: helper\ndescription: \"\\nhello\\n\"\n---\nPrompt.\n",
        ),
        (
            "leading tab escape in frontmatter description",
            "---\nname: helper\ndescription: \"\\thello\"\n---\nPrompt.\n",
        ),
        (
            "leading bidi override in frontmatter description",
            "---\nname: helper\ndescription: \"\u{202e}hello\"\n---\nPrompt.\n",
        ),
    ] {
        assert!(
            parse_profile_markdown(doc, AgentProfileSource::Project).is_err(),
            "frontmatter parser must reject `{label}`"
        );
    }

    let padded_fm_desc = format!(
        "---\nname: helper\ndescription: \"{}hi\"\n---\nPrompt.\n",
        " ".repeat(MAX_DESCRIPTION_BYTES)
    );
    assert!(matches!(
        parse_profile_markdown(&padded_fm_desc, AgentProfileSource::Project),
        Err(ProfileError::TooLarge {
            what: "description",
            ..
        })
    ));

    // Direct AgentProfile::validate() also validates raw strings before trimming.
    let mut profile = bundled_profile(&profile_name("scout")).unwrap();
    profile.description = "\nhello\n".to_owned();
    assert!(matches!(
        profile.validate(),
        Err(ProfileError::InvalidField {
            field: "description",
            ..
        })
    ));

    profile.description = format!("{}hi", " ".repeat(MAX_DESCRIPTION_BYTES));
    assert!(matches!(
        profile.validate(),
        Err(ProfileError::TooLarge {
            what: "description",
            ..
        })
    ));

    let mut prompt_profile = bundled_profile(&profile_name("scout")).unwrap();
    prompt_profile.system_prompt = format!("{}hi", " ".repeat(MAX_SYSTEM_PROMPT_BYTES));
    assert!(matches!(
        prompt_profile.validate(),
        Err(ProfileError::TooLarge {
            what: "system_prompt",
            ..
        })
    ));
}

#[test]
fn streaming_sequence_deserializer_stops_at_bound_without_consuming_unbounded_input() {
    struct BombMapDeserializer {
        field_name: &'static str,
        item: &'static str,
        reads: Arc<AtomicUsize>,
    }

    struct BombMapAccess {
        step: u8,
        field_name: &'static str,
        item: &'static str,
        reads: Arc<AtomicUsize>,
    }

    struct BombSeqDeserializer {
        item: &'static str,
        reads: Arc<AtomicUsize>,
    }

    struct BombSeqAccess {
        item: &'static str,
        reads: Arc<AtomicUsize>,
    }

    impl<'de> SeqAccess<'de> for BombSeqAccess {
        type Error = de::value::Error;

        fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
        where
            T: de::DeserializeSeed<'de>,
        {
            self.reads.fetch_add(1, Ordering::Relaxed);
            seed.deserialize(de::value::StrDeserializer::<Self::Error>::new(self.item))
                .map(Some)
        }

        fn size_hint(&self) -> Option<usize> {
            Some(1_000_000)
        }
    }

    impl<'de> Deserializer<'de> for BombSeqDeserializer {
        type Error = de::value::Error;

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }

        fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: Visitor<'de>,
        {
            visitor.visit_seq(BombSeqAccess {
                item: self.item,
                reads: self.reads,
            })
        }
    }

    impl<'de> MapAccess<'de> for BombMapAccess {
        type Error = de::value::Error;

        fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
        where
            K: de::DeserializeSeed<'de>,
        {
            let key = match self.step {
                0 => "mode",
                1 => self.field_name,
                _ => return Ok(None),
            };
            self.step = self.step.saturating_add(1);
            seed.deserialize(de::value::StrDeserializer::<Self::Error>::new(key))
                .map(Some)
        }

        fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
        where
            V: de::DeserializeSeed<'de>,
        {
            if self.step == 1 {
                seed.deserialize(de::value::StrDeserializer::<Self::Error>::new("allow_only"))
            } else {
                seed.deserialize(BombSeqDeserializer {
                    item: self.item,
                    reads: Arc::clone(&self.reads),
                })
            }
        }
    }

    impl<'de> Deserializer<'de> for BombMapDeserializer {
        type Error = de::value::Error;

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }

        fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: Visitor<'de>,
        {
            visitor.visit_map(BombMapAccess {
                step: 0,
                field_name: self.field_name,
                item: self.item,
                reads: self.reads,
            })
        }
    }

    let tool_reads = Arc::new(AtomicUsize::new(0));
    let tool_res = ToolAllowlist::deserialize(BombMapDeserializer {
        field_name: "tools",
        item: "read",
        reads: Arc::clone(&tool_reads),
    });
    assert!(tool_res.is_err());
    assert_eq!(
        tool_reads.load(Ordering::Relaxed),
        MAX_TOOL_ALLOWLIST_LEN + 1
    );

    let target_reads = Arc::new(AtomicUsize::new(0));
    let target_res = SpawnTargets::deserialize(BombMapDeserializer {
        field_name: "targets",
        item: "scout",
        reads: Arc::clone(&target_reads),
    });
    assert!(target_res.is_err());
    assert_eq!(
        target_reads.load(Ordering::Relaxed),
        MAX_SPAWN_TARGETS_LEN + 1
    );

    let skill_reads = Arc::new(AtomicUsize::new(0));
    let skill_res = SkillAllowlist::deserialize(BombMapDeserializer {
        field_name: "patterns",
        item: "rust-*",
        reads: Arc::clone(&skill_reads),
    });
    assert!(skill_res.is_err());
    assert_eq!(
        skill_reads.load(Ordering::Relaxed),
        MAX_SKILL_ALLOWLIST_LEN + 1
    );
}
