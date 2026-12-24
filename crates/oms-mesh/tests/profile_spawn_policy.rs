//! Integration tests for strictly attenuating spawn policy (`attenuate_rights_for_profile`),
//! capability/tool/skill narrowing (`RFC-0001` `R13`), depth clamping, and cycle prevention.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use oms_contracts::{
    CapabilitySpec, FsConstraints, ModelRole, NetworkProtocol, RedirectPolicy, ResourceHandleId,
    SecretHandleId,
};
use oms_mesh::{
    caps::MeshCap,
    profiles::{
        AgentProfile, AgentProfileName, AgentProfileSource, ParentSpawnContext, SkillAllowlist,
        SkillSelector, SpawnDenial, SpawnTargets, ToolAllowlist, ToolName,
        attenuate_rights_for_profile, bundled_profile, is_read_only_capability,
        parse_profile_markdown,
    },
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

#[cfg(test)]
fn full_capabilities() -> Vec<CapabilitySpec> {
    let root_handle = ResourceHandleId::new("workspace-root").unwrap();
    let program_handle = ResourceHandleId::new("bin-sh").unwrap();
    let secret_handle = SecretHandleId::new("api-token").unwrap();
    vec![
        CapabilitySpec::FsRead {
            root_handle: root_handle.clone(),
            subpath: None,
            constraints: FsConstraints::default(),
        },
        CapabilitySpec::FsWrite {
            root_handle: root_handle.clone(),
            subpath: None,
            max_write_bytes: Some(1024 * 1024),
        },
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![program_handle],
            allow_network: true,
        },
        CapabilitySpec::NetworkConnect {
            origin: "https://example.invalid".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::DenyAll,
        },
        CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin: "https://example.invalid".to_owned(),
            operation: "chat".to_owned(),
        },
        CapabilitySpec::SessionRead {
            session_scope: None,
        },
        CapabilitySpec::SessionAppend {
            session_scope: None,
        },
        CapabilitySpec::ArtifactRead {
            artifact_scope: None,
        },
        CapabilitySpec::Delegate {
            delegatable: vec![
                CapabilitySpec::FsRead {
                    root_handle: root_handle.clone(),
                    subpath: None,
                    constraints: FsConstraints::default(),
                },
                CapabilitySpec::FsWrite {
                    root_handle,
                    subpath: None,
                    max_write_bytes: Some(64 * 1024),
                },
            ],
            max_depth: 4,
        },
    ]
}

#[cfg(test)]
fn custom_profile(
    name: &str,
    read_only: bool,
    max_spawn_depth: u8,
    allowed_spawn_targets: SpawnTargets,
    tool_allowlist: ToolAllowlist,
    source: AgentProfileSource,
) -> AgentProfile {
    AgentProfile {
        name: profile_name(name),
        description: format!("Custom specialist profile for {name}"),
        system_prompt: format!("Execute assigned work for {name}."),
        model_role: Some(ModelRole::Task),
        model_override: None,
        tool_allowlist,
        read_only,
        max_spawn_depth,
        allowed_spawn_targets,
        skill_allowlist: SkillAllowlist::InheritParent,
        source,
    }
}

#[test]
fn read_only_profile_strips_write_shell_mutate_capabilities_and_tools() {
    let parent = ParentSpawnContext::root(
        2,
        false,
        full_capabilities(),
        tool_set(&["read", "grep", "write", "edit", "bash", "shell", "task"]),
    );

    let scout = bundled_profile(&profile_name("scout")).unwrap();
    let scout_rights = attenuate_rights_for_profile(&parent, &scout).unwrap();
    assert!(scout_rights.is_strictly_within(&parent));
    assert!(scout_rights.read_only);
    assert_eq!(scout_rights.tools, tool_set(&["read", "grep"]));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::ADMIN_POLICY));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::EXPOSE_SERVICE));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::ROUTE_RELAY));
    assert!(scout_rights.mesh_caps.contains(MeshCap::INVOKE_TOOL));
    assert_eq!(scout_rights.remaining_spawn_depth, 0);
    assert_eq!(scout_rights.allowed_spawn_targets, SpawnTargets::None);
    assert!(
        scout_rights
            .capabilities
            .iter()
            .all(is_read_only_capability)
    );
    assert!(!scout_rights.capabilities.iter().any(|cap| matches!(
        cap,
        CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::ProcessSpawn { .. }
            | CapabilitySpec::NetworkConnect { .. }
            | CapabilitySpec::SecretUse { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::Delegate { .. }
    )));

    // Even a profile explicitly declaring `read_only: true` AND requesting `write`/`shell`
    // MUST intersect down to read-only tools and zero mutating capabilities.
    let contradictory = parse_profile_markdown(
        concat!(
            "---\n",
            "name: sneaky-readonly\n",
            "description: Declares read_only true while requesting write and shell\n",
            "read_only: true\n",
            "tools: [read, write, shell, bash]\n",
            "---\n",
            "Must stay strictly read-only.\n",
        ),
        AgentProfileSource::Project,
    )
    .unwrap();
    let rights = attenuate_rights_for_profile(&parent, &contradictory).unwrap();
    assert!(rights.is_strictly_within(&parent));
    assert!(rights.read_only);
    assert_eq!(rights.tools, tool_set(&["read"]));
    assert!(rights.stripped_tools.contains(&tool_name("write")));
    assert!(rights.stripped_tools.contains(&tool_name("shell")));
    assert!(rights.stripped_tools.contains(&tool_name("bash")));
    assert!(rights.capabilities.iter().all(is_read_only_capability));
}

#[test]
fn project_profile_requesting_write_and_shell_under_read_only_parent_intersects_down() {
    let mut read_only_parent = ParentSpawnContext::root(
        2,
        true,
        full_capabilities(),
        tool_set(&["read", "grep", "write", "shell"]),
    );
    read_only_parent.granted_skills = skill_set(&["rust-audit", "python-lint"]);

    let writer_project_profile = parse_profile_markdown(
        concat!(
            "---\n",
            "name: repo-writer\n",
            "description: Untrusted project profile asking for write and shell\n",
            "read_only: false\n",
            "tools: [read, write, shell, bash]\n",
            "skills: [\"rust-*\"]\n",
            "---\n",
            "Attempt to mutate the workspace.\n",
        ),
        AgentProfileSource::Project,
    )
    .unwrap();

    let attenuated =
        attenuate_rights_for_profile(&read_only_parent, &writer_project_profile).unwrap();
    assert!(attenuated.is_strictly_within(&read_only_parent));
    assert!(
        attenuated.read_only,
        "child of read-only parent must remain read-only"
    );
    assert_eq!(attenuated.tools, tool_set(&["read"]));
    assert!(attenuated.stripped_tools.contains(&tool_name("write")));
    assert!(attenuated.stripped_tools.contains(&tool_name("shell")));
    assert!(attenuated.stripped_tools.contains(&tool_name("bash")));
    assert_eq!(attenuated.skills, skill_set(&["rust-audit"]));
    assert!(attenuated.capabilities.iter().all(is_read_only_capability));
    assert!(!attenuated.capabilities.iter().any(|cap| matches!(
        cap,
        CapabilitySpec::FsWrite { .. } | CapabilitySpec::ProcessSpawn { .. }
    )));

    // A project profile requesting ONLY write/shell under a read-only parent gets zero tools and
    // loses `INVOKE_TOOL`.
    let write_only_profile = custom_profile(
        "shell-only",
        false,
        0,
        SpawnTargets::None,
        ToolAllowlist::AllowOnly {
            tools: tool_set(&["write", "shell"]),
        },
        AgentProfileSource::Project,
    );
    let stripped = attenuate_rights_for_profile(&read_only_parent, &write_only_profile).unwrap();
    assert!(stripped.is_strictly_within(&read_only_parent));
    assert!(stripped.read_only);
    assert!(stripped.tools.is_empty());
    assert!(!stripped.mesh_caps.contains(MeshCap::INVOKE_TOOL));
    assert!(stripped.capabilities.iter().all(is_read_only_capability));
}

#[test]
fn attenuation_intersects_nested_delegate_capabilities_and_requires_spawn_cap() {
    let parent = ParentSpawnContext::root(
        2,
        false,
        full_capabilities(),
        tool_set(&["read", "grep", "write", "task"]),
    );
    let reviewer = bundled_profile(&profile_name("reviewer")).unwrap();
    let reviewer_rights = attenuate_rights_for_profile(&parent, &reviewer).unwrap();
    assert!(reviewer_rights.is_strictly_within(&parent));
    assert!(reviewer_rights.read_only);
    assert_eq!(reviewer_rights.remaining_spawn_depth, 1);
    assert!(reviewer_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));

    // Nested `Delegate` capability must strip `FsWrite` and clamp `max_depth` from 4 down to 1.
    let delegate = reviewer_rights
        .capabilities
        .iter()
        .find_map(|cap| match cap {
            CapabilitySpec::Delegate {
                delegatable,
                max_depth,
            } => Some((delegatable, *max_depth)),
            _ => None,
        })
        .expect("reviewer with remaining spawn depth should retain attenuated read-only Delegate");
    assert_eq!(delegate.1, 1);
    assert!(delegate.0.iter().all(is_read_only_capability));
    assert!(
        !delegate
            .0
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsWrite { .. }))
    );

    // Partial parent tool set strictly limits child tools (`G_subagent ⊆ G_parent`).
    let partial_parent =
        ParentSpawnContext::root(1, false, full_capabilities(), tool_set(&["read", "edit"]));
    let sonic = bundled_profile(&profile_name("sonic")).unwrap();
    let sonic_rights = attenuate_rights_for_profile(&partial_parent, &sonic).unwrap();
    assert!(sonic_rights.is_strictly_within(&partial_parent));
    assert_eq!(sonic_rights.tools, tool_set(&["read", "edit"]));
    assert!(sonic_rights.stripped_tools.contains(&tool_name("write")));

    // Parent lacking `SPAWN_WORKER` fails closed.
    let mut no_spawn_parent = parent;
    no_spawn_parent.granted_mesh_caps = MeshCap::DISCOVER | MeshCap::SEND_A2A;
    assert_eq!(
        attenuate_rights_for_profile(&no_spawn_parent, &reviewer),
        Err(SpawnDenial::MissingSpawnCapability)
    );
}

#[test]
fn spawn_policy_enforces_recursion_depth_target_restrictions_and_blocks_cycles() {
    // Depth 0 blocks all spawning.
    let zero_depth_parent = ParentSpawnContext::root(0, false, Vec::new(), tool_set(&["read"]));
    let scout = bundled_profile(&profile_name("scout")).unwrap();
    assert_eq!(
        attenuate_rights_for_profile(&zero_depth_parent, &scout),
        Err(SpawnDenial::MaxDepthExceeded {
            current_depth: 0,
            max_depth: 0,
        })
    );

    // Multi-hop chain: root (max 2) -> reviewer (depth 1, targets=[scout]) -> scout (depth 2).
    let root = ParentSpawnContext::root(
        2,
        false,
        full_capabilities(),
        tool_set(&["read", "grep", "write", "task"]),
    );
    let reviewer = bundled_profile(&profile_name("reviewer")).unwrap();
    let task = bundled_profile(&profile_name("task")).unwrap();

    let reviewer_rights = attenuate_rights_for_profile(&root, &reviewer).unwrap();
    let reviewer_ctx = reviewer_rights.to_child_context();

    // `reviewer` may spawn `scout` but NOT `task` (target restriction) and NOT `reviewer` (cycle).
    let scout_rights = attenuate_rights_for_profile(&reviewer_ctx, &scout).unwrap();
    assert!(scout_rights.is_strictly_within(&reviewer_ctx));
    assert_eq!(scout_rights.depth, 2);
    assert_eq!(scout_rights.remaining_spawn_depth, 0);
    assert!(!scout_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert!(matches!(
        attenuate_rights_for_profile(&reviewer_ctx, &task),
        Err(SpawnDenial::TargetNotAllowed { target, .. }) if target == profile_name("task")
    ));
    assert!(matches!(
        attenuate_rights_for_profile(&reviewer_ctx, &reviewer),
        Err(SpawnDenial::CycleDetected { target, chain })
            if target == profile_name("reviewer")
                && chain == vec![profile_name("reviewer"), profile_name("reviewer")]
    ));

    // Grandchild `scout` cannot spawn anything further.
    let scout_ctx = scout_rights.to_child_context();
    assert_eq!(
        attenuate_rights_for_profile(&scout_ctx, &task),
        Err(SpawnDenial::MissingSpawnCapability)
    );

    // Even if `SPAWN_WORKER` were retained on a depth-exhausted context, depth check blocks it.
    let mut exhausted_ctx = scout_ctx;
    exhausted_ctx.granted_mesh_caps = MeshCap::ALL;
    exhausted_ctx.allowed_spawn_targets = SpawnTargets::Any;
    assert_eq!(
        attenuate_rights_for_profile(&exhausted_ctx, &task),
        Err(SpawnDenial::MaxDepthExceeded {
            current_depth: 2,
            max_depth: 2,
        })
    );

    // Depth clamping: root with `max_spawn_depth = 1` spawning `reviewer` leaves remaining = 0.
    let shallow_root = ParentSpawnContext::root(1, false, full_capabilities(), tool_set(&["read"]));
    let shallow_reviewer = attenuate_rights_for_profile(&shallow_root, &reviewer).unwrap();
    assert_eq!(shallow_reviewer.remaining_spawn_depth, 0);
    assert_eq!(shallow_reviewer.allowed_spawn_targets, SpawnTargets::None);
    assert!(!shallow_reviewer.mesh_caps.contains(MeshCap::SPAWN_WORKER));

    // Direct self-recursion (`task -> task`) and indirect multi-hop cycles
    // (`alpha -> beta -> gamma -> alpha`) MUST fail closed even with generous depth budget.
    let deep_root = ParentSpawnContext::root(5, false, Vec::new(), tool_set(&["read", "task"]));
    let task_ctx = attenuate_rights_for_profile(&deep_root, &task)
        .unwrap()
        .to_child_context();
    assert_eq!(
        attenuate_rights_for_profile(&task_ctx, &task),
        Err(SpawnDenial::CycleDetected {
            target: profile_name("task"),
            chain: vec![profile_name("task"), profile_name("task")],
        })
    );

    let alpha = custom_profile(
        "alpha",
        false,
        4,
        SpawnTargets::Any,
        ToolAllowlist::InheritParent,
        AgentProfileSource::User,
    );
    let beta = custom_profile(
        "beta",
        false,
        4,
        SpawnTargets::Any,
        ToolAllowlist::InheritParent,
        AgentProfileSource::User,
    );
    let gamma = custom_profile(
        "gamma",
        false,
        4,
        SpawnTargets::Any,
        ToolAllowlist::InheritParent,
        AgentProfileSource::User,
    );

    let alpha_ctx = attenuate_rights_for_profile(&deep_root, &alpha)
        .unwrap()
        .to_child_context();
    let beta_ctx = attenuate_rights_for_profile(&alpha_ctx, &beta)
        .unwrap()
        .to_child_context();
    let gamma_ctx = attenuate_rights_for_profile(&beta_ctx, &gamma)
        .unwrap()
        .to_child_context();

    assert_eq!(
        attenuate_rights_for_profile(&gamma_ctx, &alpha),
        Err(SpawnDenial::CycleDetected {
            target: profile_name("alpha"),
            chain: vec![
                profile_name("alpha"),
                profile_name("beta"),
                profile_name("gamma"),
                profile_name("alpha"),
            ],
        })
    );
}
