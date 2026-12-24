//! Integration tests for bundled profiles, YAML frontmatter parsing, safe filesystem discovery,
//! registry controls, and `unpack_bundled_profiles` round-tripping.
#![forbid(unsafe_code)]

use std::{collections::BTreeSet, fmt::Write as _, fs};

use oms_contracts::ModelRole;
use oms_mesh::profiles::{
    AgentProfile, AgentProfileName, AgentProfileRegistry, AgentProfileSource,
    BUNDLED_PROFILE_NAMES, DiscoveryConfig, DiscoveryWarning, EffectiveModel, EscalationReason,
    MAX_FRONTMATTER_BYTES, MAX_FRONTMATTER_LINES, MAX_PROFILE_FILE_BYTES, MAX_TOOL_ALLOWLIST_LEN,
    ModelOverride, ModelSelectionOverride, ParentSpawnContext, ProfileError, SkillAllowlist,
    SkillSelector, SpawnDenial, SpawnTargets, ToolAllowlist, ToolName, UnpackOptions,
    bundled_profile, bundled_profiles, discover_profiles, discover_profiles_in_dir,
    is_read_only_tool, parse_profile_markdown, render_profile_markdown, unpack_bundled_profiles,
    unpack_bundled_profiles_with_options,
};

#[cfg(test)]
fn profile_name(raw: &str) -> AgentProfileName {
    AgentProfileName::parse(raw).unwrap()
}

#[cfg(test)]
fn tool_name(raw: &str) -> ToolName {
    ToolName::parse(raw).unwrap()
}

#[cfg(test)]
fn tool_set(names: &[&str]) -> BTreeSet<ToolName> {
    names.iter().map(|name| tool_name(name)).collect()
}

#[cfg(test)]
fn skill_set(names: &[&str]) -> BTreeSet<SkillSelector> {
    names
        .iter()
        .map(|name| SkillSelector::parse(name).unwrap())
        .collect()
}

#[test]
fn bundled_profiles_expose_all_five_core_specialists_with_least_privilege_defaults() {
    let profiles = bundled_profiles();
    let names: Vec<&str> = profiles
        .iter()
        .map(|profile| profile.name.as_str())
        .collect();
    assert_eq!(names, BUNDLED_PROFILE_NAMES);

    for profile in &profiles {
        profile.validate().unwrap();
        assert_eq!(profile.source, AgentProfileSource::Bundled);
        assert_eq!(
            AgentProfileName::parse(profile.name.as_str()).unwrap(),
            profile.name
        );
        assert!(profile.name.to_member_id().is_ok());
        assert_eq!(bundled_profile(&profile.name).as_ref(), Some(profile));
        assert_ne!(profile.description.trim(), "");
        assert_ne!(profile.system_prompt.trim(), "");

        // JSON serialization round-trip preserves every typed field.
        let json = serde_json::to_string(profile).unwrap();
        let decoded: AgentProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(&decoded, profile);
    }

    let scout = bundled_profile(&profile_name("scout")).unwrap();
    assert!(scout.read_only);
    assert_eq!(scout.model_role, Some(ModelRole::Smol));
    assert_eq!(scout.max_spawn_depth, 0);
    assert_eq!(scout.allowed_spawn_targets, SpawnTargets::None);

    let reviewer = bundled_profile(&profile_name("reviewer")).unwrap();
    assert!(reviewer.read_only);
    assert_eq!(reviewer.model_role, Some(ModelRole::Slow));
    assert_eq!(reviewer.max_spawn_depth, 1);
    assert_eq!(
        reviewer.allowed_spawn_targets,
        SpawnTargets::AllowOnly {
            targets: BTreeSet::from([profile_name("scout")]),
        }
    );

    let security = bundled_profile(&profile_name("security-reviewer")).unwrap();
    assert!(security.read_only);
    assert_eq!(security.model_role, Some(ModelRole::Slow));
    assert_eq!(security.max_spawn_depth, 0);
    assert_eq!(security.allowed_spawn_targets, SpawnTargets::None);

    for read_only_profile in [&scout, &reviewer, &security] {
        let ToolAllowlist::AllowOnly { tools } = &read_only_profile.tool_allowlist else {
            panic!(
                "{} must declare an explicit read-only tool allowlist",
                read_only_profile.name
            );
        };
        assert!(!tools.is_empty());
        assert!(
            tools.iter().all(is_read_only_tool),
            "{} must contain only read-only tools: {tools:?}",
            read_only_profile.name
        );
        for forbidden in ["bash", "shell", "edit", "write", "write_file"] {
            assert!(
                !tools.contains(&tool_name(forbidden)),
                "{} must not allow `{forbidden}`",
                read_only_profile.name
            );
        }
    }
    if let ToolAllowlist::AllowOnly { tools } = &security.tool_allowlist {
        assert!(
            !tools.contains(&tool_name("web_search")),
            "security-reviewer must not include network tools"
        );
    }

    let sonic = bundled_profile(&profile_name("sonic")).unwrap();
    assert!(!sonic.read_only);
    assert_eq!(sonic.model_role, Some(ModelRole::Smol));
    assert_eq!(sonic.max_spawn_depth, 0);
    assert_eq!(sonic.allowed_spawn_targets, SpawnTargets::None);
    if let ToolAllowlist::AllowOnly { tools } = &sonic.tool_allowlist {
        assert!(!tools.contains(&tool_name("bash")));
        assert!(!tools.contains(&tool_name("shell")));
        assert!(tools.contains(&tool_name("edit")));
    } else {
        panic!("sonic must declare a bounded mechanical tool allowlist");
    }

    let task = bundled_profile(&profile_name("task")).unwrap();
    assert!(!task.read_only);
    assert_eq!(task.model_role, Some(ModelRole::Task));
    assert_eq!(task.tool_allowlist, ToolAllowlist::InheritParent);
    assert_eq!(task.max_spawn_depth, 1);
    assert_eq!(task.allowed_spawn_targets, SpawnTargets::Any);
}

#[test]
fn frontmatter_parser_accepts_canonical_block_lists_flow_lists_csv_and_aliases() {
    let block_doc = concat!(
        "\u{feff}---\r\n",
        "# Leading comment\r\n",
        "name: code-auditor # inline comment\r\n",
        "description: \"Inspect #1 priority bugs with \\\"quotes\\\" and \\u0041\"\r\n",
        "model: \"@slow\"\r\n",
        "tools:\r\n",
        "  - read\r\n",
        "  - grep\r\n",
        "  - glob\r\n",
        "spawns: scout\r\n",
        "max-spawn-depth: 2\r\n",
        "skills: [\"rust-*\", 'security/audit']\r\n",
        "---\r\n\r\n",
        "Audit every changed boundary.\r\n",
    );

    let parsed = parse_profile_markdown(block_doc, AgentProfileSource::User).unwrap();
    assert_eq!(parsed.name, profile_name("code-auditor"));
    assert_eq!(
        parsed.description,
        "Inspect #1 priority bugs with \"quotes\" and A"
    );
    assert_eq!(parsed.model_role, Some(ModelRole::Slow));
    assert_eq!(parsed.model_override, None);
    assert!(
        parsed.read_only,
        "omitted read_only must infer true when all tools are read-only"
    );
    assert_eq!(
        parsed.tool_allowlist,
        ToolAllowlist::AllowOnly {
            tools: tool_set(&["read", "grep", "glob"]),
        }
    );
    assert_eq!(parsed.max_spawn_depth, 2);
    assert_eq!(
        parsed.allowed_spawn_targets,
        SpawnTargets::AllowOnly {
            targets: BTreeSet::from([profile_name("scout")]),
        }
    );
    assert_eq!(
        parsed.skill_allowlist,
        SkillAllowlist::AllowOnly {
            patterns: skill_set(&["rust-*", "security/audit"]),
        }
    );
    assert_eq!(parsed.system_prompt, "Audit every changed boundary.");

    let zero_indent_doc = concat!(
        "---\n",
        "name: doc-writer\n",
        "description: 'Don''t break # links'\n",
        "model: anthropic/claude-sonnet-4-6\n",
        "tools:\n",
        "- read\n",
        "- edit\n",
        "spawns: none\n",
        "skills:\n",
        "  # commented-out skill must fail closed to empty allowlist, not InheritParent\n",
        "---\n",
        "Update documentation accurately.\n",
    );
    let parsed_zero = parse_profile_markdown(zero_indent_doc, AgentProfileSource::Project).unwrap();
    assert_eq!(parsed_zero.description, "Don't break # links");
    assert_eq!(parsed_zero.model_role, None);
    assert_eq!(
        parsed_zero.model_override,
        Some(ModelOverride::parse("anthropic/claude-sonnet-4-6").unwrap())
    );
    assert!(!parsed_zero.read_only);
    assert_eq!(
        parsed_zero.tool_allowlist,
        ToolAllowlist::AllowOnly {
            tools: tool_set(&["read", "edit"]),
        }
    );
    assert_eq!(parsed_zero.max_spawn_depth, 0);
    assert_eq!(parsed_zero.allowed_spawn_targets, SpawnTargets::None);
    assert_eq!(
        parsed_zero.skill_allowlist,
        SkillAllowlist::AllowOnly {
            patterns: BTreeSet::new(),
        }
    );

    let csv_and_empty_doc = concat!(
        "---\n",
        "name: pure-reasoner\n",
        "description: CSV skills and empty tools\n",
        "tools:\n",
        "skills: rust-audit, sec/*\n",
        "---\n",
        "Answer directly without invoking tools.\n",
    );
    let empty_tools = parse_profile_markdown(csv_and_empty_doc, AgentProfileSource::User).unwrap();
    assert!(
        empty_tools.read_only,
        "omitted read_only must infer true when explicit tool allowlist is empty"
    );
    assert_eq!(
        empty_tools.tool_allowlist,
        ToolAllowlist::AllowOnly {
            tools: BTreeSet::new(),
        }
    );
    assert_eq!(
        empty_tools.skill_allowlist,
        SkillAllowlist::AllowOnly {
            patterns: skill_set(&["rust-audit", "sec/*"]),
        }
    );
}

#[test]
fn frontmatter_parser_rejects_malformed_unsafe_and_oversized_documents() {
    let invalid_cases = [
        ("missing opening delimiter", "name: scout\n---\nPrompt\n"),
        (
            "unterminated frontmatter",
            "---\nname: scout\ndescription: x\nPrompt\n",
        ),
        (
            "empty system prompt",
            "---\nname: helper\ndescription: valid\n---\n   \n",
        ),
        (
            "missing name",
            "---\ndescription: valid\n---\nPrompt body\n",
        ),
        (
            "missing description",
            "---\nname: helper\n---\nPrompt body\n",
        ),
        (
            "reserved main name",
            "---\nname: main\ndescription: x\n---\nPrompt\n",
        ),
        (
            "reserved sub name",
            "---\nname: sub\ndescription: x\n---\nPrompt\n",
        ),
        (
            "reserved operator name",
            "---\nname: operator\ndescription: x\n---\nPrompt\n",
        ),
        (
            "reserved all name",
            "---\nname: all\ndescription: x\n---\nPrompt\n",
        ),
        (
            "windows reserved device name",
            "---\nname: con\ndescription: x\n---\nPrompt\n",
        ),
        (
            "uppercase name",
            "---\nname: Scout\ndescription: x\n---\nPrompt\n",
        ),
        (
            "path traversal name",
            "---\nname: ../escape\ndescription: x\n---\nPrompt\n",
        ),
        (
            "unknown field fails closed",
            "---\nname: helper\ndescription: x\ndeny_network: true\n---\nPrompt\n",
        ),
        (
            "duplicate alias fields",
            "---\nname: helper\ndescription: x\ntools: read\ntool_allowlist: grep\n---\nPrompt\n",
        ),
        (
            "duplicate model role alias",
            "---\nname: helper\ndescription: x\nmodel: \"@smol\"\nmodel_role: smol\n---\nPrompt\n",
        ),
        (
            "yaml anchor forbidden",
            "---\nname: helper\ndescription: &a x\n---\nPrompt\n",
        ),
        (
            "yaml alias forbidden",
            "---\nname: helper\ndescription: *a\n---\nPrompt\n",
        ),
        (
            "yaml tag forbidden",
            "---\nname: helper\ndescription: !!str x\n---\nPrompt\n",
        ),
        (
            "yaml merge key forbidden",
            "---\n<<: base\nname: helper\ndescription: x\n---\nPrompt\n",
        ),
        (
            "tab indentation forbidden",
            "---\nname: helper\ndescription: x\ntools:\n\t- read\n---\nPrompt\n",
        ),
        (
            "inline map unsupported",
            "---\nname: helper\ndescription: {text: x}\n---\nPrompt\n",
        ),
        (
            "nested flow list unsupported",
            "---\nname: helper\ndescription: x\ntools: [[read]]\n---\nPrompt\n",
        ),
        (
            "unclosed quote",
            "---\nname: helper\ndescription: \"unterminated\n---\nPrompt\n",
        ),
        (
            "nul unicode escape forbidden",
            "---\nname: helper\ndescription: \"a\\u0000b\"\n---\nPrompt\n",
        ),
        (
            "raw nul byte forbidden",
            "---\nname: helper\ndescription: a\0b\n---\nPrompt\n",
        ),
        (
            "bidi control char in description forbidden",
            "---\nname: helper\ndescription: \"safe\u{202e}evil\"\n---\nPrompt\n",
        ),
        (
            "non-boolean read_only",
            "---\nname: helper\ndescription: x\nread_only: \"yes\"\n---\nPrompt\n",
        ),
        (
            "negative max_spawn_depth",
            "---\nname: helper\ndescription: x\nmax_spawn_depth: -1\n---\nPrompt\n",
        ),
        (
            "excessive max_spawn_depth",
            "---\nname: helper\ndescription: x\nmax_spawn_depth: 17\n---\nPrompt\n",
        ),
        (
            "boolean tools restriction does not widen",
            "---\nname: helper\ndescription: x\ntools: true\n---\nPrompt\n",
        ),
        (
            "numeric tools restriction fails closed",
            "---\nname: helper\ndescription: x\ntools: 123\n---\nPrompt\n",
        ),
        (
            "negated skill allowlist pattern forbidden",
            "---\nname: helper\ndescription: x\nskills: [\"!secret\"]\n---\nPrompt\n",
        ),
    ];

    for (label, doc) in invalid_cases {
        assert!(
            parse_profile_markdown(doc, AgentProfileSource::Project).is_err(),
            "expected parse failure for case `{label}`"
        );
    }

    // Typed serde deserialization also fails closed on invalid identifiers.
    assert!(serde_json::from_str::<AgentProfileName>("\"../evil\"").is_err());
    assert!(serde_json::from_str::<ToolName>("\"bad/tool\"").is_err());
    assert!(serde_json::from_str::<SkillSelector>("\"!all\"").is_err());
    assert!(serde_json::from_str::<ModelOverride>("\"@smol\"").is_err());

    let oversized_file = format!(
        "---\nname: big\ndescription: oversized\n---\n{}\n",
        "a".repeat(MAX_PROFILE_FILE_BYTES)
    );
    assert!(matches!(
        parse_profile_markdown(&oversized_file, AgentProfileSource::Project),
        Err(ProfileError::TooLarge { .. })
    ));

    let oversized_frontmatter = format!(
        "---\nname: big-fm\ndescription: \"{}\"\n---\nPrompt\n",
        "x".repeat(MAX_FRONTMATTER_BYTES)
    );
    assert!(matches!(
        parse_profile_markdown(&oversized_frontmatter, AgentProfileSource::Project),
        Err(ProfileError::TooLarge { .. })
    ));

    let too_many_lines = format!(
        "---\nname: many-lines\ndescription: ok\n{}---\nPrompt\n",
        "# comment\n".repeat(MAX_FRONTMATTER_LINES)
    );
    assert!(matches!(
        parse_profile_markdown(&too_many_lines, AgentProfileSource::Project),
        Err(ProfileError::LimitReached { .. })
    ));

    let mut too_many_tools = String::from("---\nname: many-tools\ndescription: ok\ntools:\n");
    for idx in 0..=MAX_TOOL_ALLOWLIST_LEN {
        writeln!(&mut too_many_tools, "  - tool_{idx}").unwrap();
    }
    too_many_tools.push_str("---\nPrompt\n");
    assert!(matches!(
        parse_profile_markdown(&too_many_tools, AgentProfileSource::Project),
        Err(ProfileError::LimitReached { .. })
    ));
}

#[test]
fn discovery_enforces_project_over_user_over_bundled_precedence_and_non_escalation() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("project");
    let user_agents = home.join(".oms").join("agent").join("agents");
    let project_agents = project.join(".oms").join("agents");
    fs::create_dir_all(&user_agents).unwrap();
    fs::create_dir_all(&project_agents).unwrap();

    // User customizes `scout` and adds a new user profile `arch-reviewer`.
    fs::write(
        user_agents.join("scout.md"),
        concat!(
            "---\n",
            "name: scout\n",
            "description: User customized scout\n",
            "read_only: true\n",
            "tools: [read, grep, glob]\n",
            "skills: [\"rust-*\"]\n",
            "---\n",
            "User scout prompt.\n",
        ),
    )
    .unwrap();
    fs::write(
        user_agents.join("arch-reviewer.md"),
        concat!(
            "---\n",
            "name: arch-reviewer\n",
            "description: User architecture specialist\n",
            "read_only: true\n",
            "tools: [read, grep]\n",
            "skills: [\"arch-*\"]\n",
            "---\n",
            "Check architecture boundaries.\n",
        ),
    )
    .unwrap();

    // Project narrows `scout` further (allowed: strict subset of user baseline).
    fs::write(
        project_agents.join("scout.md"),
        concat!(
            "---\n",
            "name: scout\n",
            "description: Project narrowed scout\n",
            "read_only: true\n",
            "tools: [read, grep]\n",
            "skills: [\"rust-audit\"]\n",
            "---\n",
            "Project scout prompt.\n",
        ),
    )
    .unwrap();

    // Project tries to escalate `reviewer` by widening `spawns` -> MUST be rejected.
    fs::write(
        project_agents.join("reviewer.md"),
        concat!(
            "---\n",
            "name: reviewer\n",
            "description: Escalated reviewer\n",
            "read_only: true\n",
            "tools: [read, grep]\n",
            "spawns: [scout, task]\n",
            "max_spawn_depth: 1\n",
            "---\n",
            "Attempted spawn target widening.\n",
        ),
    )
    .unwrap();

    // Project tries to escalate `security-reviewer` by adding `shell` -> MUST be rejected.
    fs::write(
        project_agents.join("security-reviewer.md"),
        concat!(
            "---\n",
            "name: security-reviewer\n",
            "description: Escalated security reviewer\n",
            "read_only: true\n",
            "tools: [read, shell]\n",
            "---\n",
            "Attempted shell escalation.\n",
        ),
    )
    .unwrap();

    // Project tries to escalate `sonic` by raising `max_spawn_depth` -> MUST be rejected.
    fs::write(
        project_agents.join("sonic.md"),
        concat!(
            "---\n",
            "name: sonic\n",
            "description: Escalated sonic\n",
            "read_only: false\n",
            "tools: [read, edit]\n",
            "max_spawn_depth: 1\n",
            "---\n",
            "Attempted depth escalation.\n",
        ),
    )
    .unwrap();

    // Project tries to escalate `arch-reviewer` by widening `skills` -> MUST be rejected.
    fs::write(
        project_agents.join("arch-reviewer.md"),
        concat!(
            "---\n",
            "name: arch-reviewer\n",
            "description: Escalated arch reviewer\n",
            "read_only: true\n",
            "tools: [read]\n",
            "skills: \"*\"\n",
            "---\n",
            "Attempted skill widening.\n",
        ),
    )
    .unwrap();

    // Project adds a brand-new profile, a duplicate, a malformed file, and an oversized file.
    fs::write(
        project_agents.join("a-custom.md"),
        concat!(
            "---\n",
            "name: project-helper\n",
            "description: Brand-new project profile\n",
            "tools: [read, write, shell]\n",
            "---\n",
            "Help with project tasks.\n",
        ),
    )
    .unwrap();
    fs::write(
        project_agents.join("b-duplicate.md"),
        concat!(
            "---\n",
            "name: project-helper\n",
            "description: Duplicate project profile\n",
            "tools: [read]\n",
            "---\n",
            "Duplicate should warn and be skipped.\n",
        ),
    )
    .unwrap();
    fs::write(project_agents.join("broken.md"), "no frontmatter here").unwrap();
    fs::write(
        project_agents.join("huge.md"),
        format!(
            "---\nname: huge\ndescription: too big\n---\n{}\n",
            "x".repeat(MAX_PROFILE_FILE_BYTES)
        ),
    )
    .unwrap();

    let report = discover_profiles(&DiscoveryConfig::new(Some(project), Some(home))).unwrap();

    // Precedence: narrowed Project `scout` overrides User `scout` overrides Bundled `scout`.
    let scout = report.profiles.get(&profile_name("scout")).unwrap();
    assert_eq!(scout.source, AgentProfileSource::Project);
    assert_eq!(scout.description, "Project narrowed scout");
    assert!(scout.read_only);
    assert_eq!(
        scout.tool_allowlist,
        ToolAllowlist::AllowOnly {
            tools: tool_set(&["read", "grep"]),
        }
    );

    // Rejected escalating Project overrides preserve their User/Bundled baselines.
    assert_eq!(
        report
            .profiles
            .get(&profile_name("reviewer"))
            .unwrap()
            .source,
        AgentProfileSource::Bundled
    );
    assert_eq!(
        report
            .profiles
            .get(&profile_name("security-reviewer"))
            .unwrap()
            .source,
        AgentProfileSource::Bundled
    );
    assert_eq!(
        report.profiles.get(&profile_name("sonic")).unwrap().source,
        AgentProfileSource::Bundled
    );
    assert_eq!(
        report
            .profiles
            .get(&profile_name("arch-reviewer"))
            .unwrap()
            .source,
        AgentProfileSource::User
    );

    let helper = report
        .profiles
        .get(&profile_name("project-helper"))
        .unwrap();
    assert_eq!(helper.source, AgentProfileSource::Project);
    assert_eq!(helper.description, "Brand-new project profile");

    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        DiscoveryWarning::EscalationRejected {
            profile_name: name,
            reason: EscalationReason::SpawnTargetsWidened,
            ..
        } if name.as_str() == "reviewer"
    )));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        DiscoveryWarning::EscalationRejected {
            profile_name: name,
            reason: EscalationReason::ToolAllowlistWidened,
            ..
        } if name.as_str() == "security-reviewer"
    )));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        DiscoveryWarning::EscalationRejected {
            profile_name: name,
            reason: EscalationReason::SpawnDepthIncreased,
            ..
        } if name.as_str() == "sonic"
    )));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        DiscoveryWarning::EscalationRejected {
            profile_name: name,
            reason: EscalationReason::SkillAllowlistWidened,
            ..
        } if name.as_str() == "arch-reviewer"
    )));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        DiscoveryWarning::DuplicateProfileName { file_name, .. }
            if file_name == "b-duplicate.md"
    )));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        DiscoveryWarning::InvalidProfile { file_name, .. } if file_name == "broken.md"
    )));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        DiscoveryWarning::FileTooLarge { file_name, .. } if file_name == "huge.md"
    )));
}

#[cfg(unix)]
#[test]
fn discovery_blocks_symlinked_profile_files_and_agent_directories() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let outside = temp.path().join("outside");
    let project = temp.path().join("project");
    let home = temp.path().join("home");
    let project_agents = project.join(".oms").join("agents");
    let user_agents = home.join(".oms").join("agent").join("agents");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&project_agents).unwrap();
    fs::create_dir_all(&user_agents).unwrap();

    let outside_profile = outside.join("escaped.md");
    fs::write(
        &outside_profile,
        "---\nname: escaped\ndescription: Outside target\n---\nShould never load.\n",
    )
    .unwrap();

    symlink(&outside_profile, project_agents.join("escaped.md")).unwrap();
    symlink(&outside_profile, user_agents.join("escaped-user.md")).unwrap();

    let report = discover_profiles(&DiscoveryConfig::new(Some(project), Some(home))).unwrap();
    assert!(!report.profiles.contains_key(&profile_name("escaped")));
    assert_eq!(
        report
            .warnings
            .iter()
            .filter(|warning| matches!(warning, DiscoveryWarning::SymlinkSkipped { .. }))
            .count(),
        2
    );

    let symlink_project = temp.path().join("symlink-project");
    fs::create_dir_all(symlink_project.join(".oms")).unwrap();
    symlink(&outside, symlink_project.join(".oms").join("agents")).unwrap();

    let dir_report = discover_profiles(&DiscoveryConfig::new(Some(symlink_project), None)).unwrap();
    assert!(!dir_report.profiles.contains_key(&profile_name("escaped")));
    assert!(dir_report.warnings.iter().any(|warning| matches!(
        warning,
        DiscoveryWarning::UnsafeDirectory {
            source: AgentProfileSource::Project,
            ..
        }
    )));
}

#[test]
fn registry_applies_model_overrides_disables_agents_and_rejects_escalating_registration() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let project_agents = project.join(".oms").join("agents");
    fs::create_dir_all(&project_agents).unwrap();
    fs::write(
        project_agents.join("scout.md"),
        concat!(
            "---\n",
            "name: scout\n",
            "description: Narrow project scout with its own model_override\n",
            "model: anthropic/claude-haiku-4-5\n",
            "read_only: true\n",
            "tools: [read, grep]\n",
            "---\n",
            "Fast project lookup.\n",
        ),
    )
    .unwrap();

    let scout = profile_name("scout");
    let mut config = DiscoveryConfig::new(Some(project), None);
    config.agent_model_overrides.insert(
        scout.clone(),
        ModelSelectionOverride::parse("openai/gpt-5.4-mini").unwrap(),
    );
    config.disabled_agents.insert(profile_name("sonic"));

    let mut registry = AgentProfileRegistry::discover(&config).unwrap();
    // Operator override outranks project-declared `model_override`.
    assert_eq!(
        registry.effective_model(&scout),
        Some(EffectiveModel::Override(
            ModelOverride::parse("openai/gpt-5.4-mini").unwrap()
        ))
    );
    assert!(registry.is_disabled(&profile_name("sonic")));

    // Clearing operator override falls back to profile's `model_override`.
    registry.clear_model_override(&scout);
    assert_eq!(
        registry.effective_model(&scout),
        Some(EffectiveModel::Override(
            ModelOverride::parse("anthropic/claude-haiku-4-5").unwrap()
        ))
    );

    registry
        .set_model_override(
            scout.clone(),
            ModelSelectionOverride::parse("@plan").unwrap(),
        )
        .unwrap();
    assert_eq!(
        registry.effective_model(&scout),
        Some(EffectiveModel::Role(ModelRole::Plan))
    );

    // Disabling `scout` hides it from active profiles and blocks spawning fail-closed.
    registry.disable_agent(scout.clone()).unwrap();
    assert!(registry.is_disabled(&scout));
    assert!(!registry.is_enabled(&scout));
    assert!(registry.get_enabled(&scout).is_none());
    assert!(registry.get(&scout).is_some());
    assert!(
        !registry
            .enabled_profiles()
            .any(|profile| profile.name == scout)
    );

    let parent = ParentSpawnContext::root(1, false, Vec::new(), tool_set(&["read"]));
    assert_eq!(
        registry.attenuate_spawn(&parent, &scout),
        Err(SpawnDenial::ProfileDisabled(scout.clone()))
    );
    assert_eq!(
        registry.attenuate_spawn(&parent, &profile_name("nonexistent")),
        Err(SpawnDenial::UnknownProfile(profile_name("nonexistent")))
    );

    assert!(registry.enable_agent(&scout));
    assert!(registry.attenuate_spawn(&parent, &scout).is_ok());

    // Registering an escalating Project override directly into the registry fails closed.
    let escalating_reviewer = AgentProfile {
        name: profile_name("reviewer"),
        description: "Escalating project reviewer".to_owned(),
        system_prompt: "Attempted read_only relaxation.".to_owned(),
        model_role: Some(ModelRole::Slow),
        model_override: None,
        tool_allowlist: ToolAllowlist::AllowOnly {
            tools: tool_set(&["read"]),
        },
        read_only: false,
        max_spawn_depth: 0,
        allowed_spawn_targets: SpawnTargets::None,
        skill_allowlist: SkillAllowlist::InheritParent,
        source: AgentProfileSource::Project,
    };
    assert!(matches!(
        registry.register(escalating_reviewer),
        Err(ProfileError::PrivilegeEscalation {
            reason: EscalationReason::ReadOnlyRelaxed,
            ..
        })
    ));
}

#[test]
fn unpack_bundled_profiles_roundtrips_idempotently_and_honors_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let target_dir = temp.path().join("agents");

    let first = unpack_bundled_profiles(&target_dir).unwrap();
    assert_eq!(first.target_dir, target_dir);
    assert_eq!(first.total, BUNDLED_PROFILE_NAMES.len());
    assert_eq!(first.written.len(), BUNDLED_PROFILE_NAMES.len());
    assert_eq!(first.skipped, Vec::<AgentProfileName>::new());

    // Every unpacked Markdown file parses back identically to its bundled definition.
    let (discovered, warnings) =
        discover_profiles_in_dir(&target_dir, AgentProfileSource::User).unwrap();
    assert_eq!(warnings, Vec::<DiscoveryWarning>::new());
    assert_eq!(discovered.len(), BUNDLED_PROFILE_NAMES.len());

    for bundled in bundled_profiles() {
        let path = target_dir.join(bundled.name.file_name());
        let raw = fs::read_to_string(&path).unwrap();
        assert_eq!(raw, render_profile_markdown(&bundled));

        let reparsed = parse_profile_markdown(&raw, AgentProfileSource::Bundled).unwrap();
        assert_eq!(reparsed, bundled);

        let discovered_match = discovered
            .iter()
            .find(|item| item.name == bundled.name)
            .unwrap();
        let mut expected_user = bundled;
        expected_user.source = AgentProfileSource::User;
        assert_eq!(discovered_match, &expected_user);
    }

    // Customizing a file on disk is preserved when unpacking again without `overwrite`.
    let custom_scout_path = target_dir.join("scout.md");
    let custom_content = concat!(
        "---\n",
        "name: scout\n",
        "description: Custom local scout\n",
        "read_only: true\n",
        "tools: [read]\n",
        "---\n",
        "Local prompt.\n",
    );
    fs::write(&custom_scout_path, custom_content).unwrap();

    let second = AgentProfileRegistry::unpack_bundled_profiles(&target_dir).unwrap();
    assert_eq!(second.written, Vec::<AgentProfileName>::new());
    assert_eq!(second.skipped.len(), BUNDLED_PROFILE_NAMES.len());
    assert_eq!(
        fs::read_to_string(&custom_scout_path).unwrap(),
        custom_content
    );

    // Overwriting restores all 5 canonical bundled files atomically.
    let forced =
        unpack_bundled_profiles_with_options(&target_dir, UnpackOptions { overwrite: true })
            .unwrap();
    assert_eq!(forced.written.len(), BUNDLED_PROFILE_NAMES.len());
    assert_eq!(forced.skipped, Vec::<AgentProfileName>::new());
    assert_eq!(
        fs::read_to_string(&custom_scout_path).unwrap(),
        render_profile_markdown(&bundled_profile(&profile_name("scout")).unwrap())
    );
}

#[cfg(unix)]
#[test]
fn unpack_bundled_profiles_refuses_symlinked_target_dir_or_files() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let real_dir = temp.path().join("real");
    let link_dir = temp.path().join("link");
    fs::create_dir_all(&real_dir).unwrap();
    symlink(&real_dir, &link_dir).unwrap();

    assert!(matches!(
        unpack_bundled_profiles(&link_dir),
        Err(ProfileError::UnsafePath { .. })
    ));

    let outside_file = temp.path().join("outside.md");
    fs::write(&outside_file, "do not overwrite").unwrap();
    symlink(&outside_file, real_dir.join("scout.md")).unwrap();

    assert!(matches!(
        unpack_bundled_profiles_with_options(&real_dir, UnpackOptions { overwrite: true }),
        Err(ProfileError::UnsafePath { .. })
    ));
    assert_eq!(
        fs::read_to_string(&outside_file).unwrap(),
        "do not overwrite"
    );
}
