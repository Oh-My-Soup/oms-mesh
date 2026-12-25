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
    assert_eq!(scout_rights.mesh_caps, MeshCap::worker());
    assert!(!scout_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::ADMIN_POLICY));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::EXPOSE_SERVICE));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::ROUTE_RELAY));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::INVOKE_TOOL));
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
    // only basic worker mesh caps (never `INVOKE_TOOL`, `SPAWN_WORKER`, or admin caps).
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
    assert_eq!(stripped.mesh_caps, MeshCap::worker());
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

#[test]
fn delegate_max_depth_decrements_every_spawn_hop_and_strips_when_exhausted() {
    let root_handle = ResourceHandleId::new("workspace-root").unwrap();
    let fs_read = CapabilitySpec::FsRead {
        root_handle: root_handle.clone(),
        subpath: None,
        constraints: FsConstraints::default(),
    };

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

    // 1-hop Delegate { max_depth: 1 } under a deep root (max_spawn_depth = 5) is consumed by the
    // root -> alpha hop and MUST be stripped from alpha, beta, and gamma.
    let one_hop_root = ParentSpawnContext::root(
        5,
        false,
        vec![
            fs_read.clone(),
            CapabilitySpec::Delegate {
                delegatable: vec![fs_read.clone()],
                max_depth: 1,
            },
        ],
        tool_set(&["read", "task"]),
    );

    let alpha_one = attenuate_rights_for_profile(&one_hop_root, &alpha).unwrap();
    assert!(alpha_one.is_strictly_within(&one_hop_root));
    assert_eq!(alpha_one.depth, 1);
    assert_eq!(alpha_one.remaining_spawn_depth, 4);
    assert!(
        !alpha_one
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. })),
        "Delegate with max_depth=1 must be stripped after the first spawn hop"
    );

    // Forging Delegate with child_depth == parent_depth (or max_depth == 0) fails is_strictly_within.
    let mut forged_same_depth = alpha_one.clone();
    forged_same_depth
        .capabilities
        .push(CapabilitySpec::Delegate {
            delegatable: vec![fs_read.clone()],
            max_depth: 1,
        });
    assert!(
        !forged_same_depth.is_strictly_within(&one_hop_root),
        "is_strictly_within must reject Delegate with child_depth == parent_depth"
    );

    let mut forged_zero_depth = alpha_one.clone();
    forged_zero_depth
        .capabilities
        .push(CapabilitySpec::Delegate {
            delegatable: vec![fs_read.clone()],
            max_depth: 0,
        });
    assert!(
        !forged_zero_depth.is_strictly_within(&one_hop_root),
        "is_strictly_within must reject Delegate with max_depth == 0"
    );

    let beta_one = attenuate_rights_for_profile(&alpha_one.to_child_context(), &beta).unwrap();
    assert!(beta_one.is_strictly_within(&alpha_one.to_child_context()));
    assert!(
        !beta_one
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. }))
    );

    let gamma_one = attenuate_rights_for_profile(&beta_one.to_child_context(), &gamma).unwrap();
    assert!(gamma_one.is_strictly_within(&beta_one.to_child_context()));
    assert!(
        !gamma_one
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. }))
    );

    // 2-hop Delegate { max_depth: 2 } drops 2 -> 1 at alpha, then is stripped at beta and gamma.
    let two_hop_root = ParentSpawnContext::root(
        5,
        false,
        vec![
            fs_read.clone(),
            CapabilitySpec::Delegate {
                delegatable: vec![fs_read.clone()],
                max_depth: 2,
            },
        ],
        tool_set(&["read", "task"]),
    );

    let alpha_two = attenuate_rights_for_profile(&two_hop_root, &alpha).unwrap();
    assert!(alpha_two.is_strictly_within(&two_hop_root));
    let alpha_delegate_depth = alpha_two
        .capabilities
        .iter()
        .find_map(|cap| match cap {
            CapabilitySpec::Delegate { max_depth, .. } => Some(*max_depth),
            _ => None,
        })
        .expect("alpha must retain Delegate decremented from max_depth=2 to max_depth=1");
    assert_eq!(alpha_delegate_depth, 1);

    let mut tampered_alpha = alpha_two.clone();
    tampered_alpha.capabilities = vec![
        fs_read.clone(),
        CapabilitySpec::Delegate {
            delegatable: vec![fs_read.clone()],
            max_depth: 2,
        },
    ];
    assert!(
        !tampered_alpha.is_strictly_within(&two_hop_root),
        "is_strictly_within must reject undecremented Delegate max_depth=2 under parent max_depth=2"
    );

    let alpha_two_ctx = alpha_two.to_child_context();
    let beta_two = attenuate_rights_for_profile(&alpha_two_ctx, &beta).unwrap();
    assert!(beta_two.is_strictly_within(&alpha_two_ctx));
    assert_eq!(beta_two.depth, 2);
    assert_eq!(beta_two.remaining_spawn_depth, 3);
    assert!(
        !beta_two
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. })),
        "Delegate decremented to max_depth=1 at alpha must be stripped at beta"
    );

    let beta_two_ctx = beta_two.to_child_context();
    let gamma_two = attenuate_rights_for_profile(&beta_two_ctx, &gamma).unwrap();
    assert!(gamma_two.is_strictly_within(&beta_two_ctx));
    assert!(
        !gamma_two
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. }))
    );

    // Nested Delegate keeps inner depth bounded while outer depth strictly decrements each hop.
    let nested_root = ParentSpawnContext::root(
        5,
        false,
        vec![CapabilitySpec::Delegate {
            delegatable: vec![CapabilitySpec::Delegate {
                delegatable: vec![fs_read],
                max_depth: 1,
            }],
            max_depth: 3,
        }],
        tool_set(&["read", "task"]),
    );
    let alpha_nested = attenuate_rights_for_profile(&nested_root, &alpha).unwrap();
    assert!(alpha_nested.is_strictly_within(&nested_root));
    assert_eq!(
        alpha_nested.capabilities,
        vec![CapabilitySpec::Delegate {
            delegatable: vec![CapabilitySpec::Delegate {
                delegatable: vec![CapabilitySpec::FsRead {
                    root_handle,
                    subpath: None,
                    constraints: FsConstraints::default(),
                }],
                max_depth: 1,
            }],
            max_depth: 2,
        }]
    );
    let beta_nested =
        attenuate_rights_for_profile(&alpha_nested.to_child_context(), &beta).unwrap();
    assert!(beta_nested.is_strictly_within(&alpha_nested.to_child_context()));
    assert!(
        beta_nested.capabilities.is_empty(),
        "outer Delegate dropping to max_depth=1 cannot carry a nested Delegate and is stripped"
    );
}

#[test]
fn empty_tool_allowlist_without_read_only_field_attenuates_to_read_only_under_mutable_parent() {
    let mutable_parent = ParentSpawnContext::root(
        2,
        false,
        full_capabilities(),
        tool_set(&["read", "write", "shell", "task"]),
    );

    for (name, tools_line) in [
        ("zero-flow", "tools: []"),
        ("zero-none", "tools: none"),
        ("zero-empty", "tools:"),
    ] {
        let doc = format!(
            "---\nname: {name}\ndescription: Zero-tool specialist\n{tools_line}\n---\nReason without tools.\n"
        );
        let profile = parse_profile_markdown(&doc, AgentProfileSource::Project).unwrap();
        assert!(
            profile.read_only,
            "`{tools_line}` without explicit read_only must infer read_only=true"
        );

        let rights = attenuate_rights_for_profile(&mutable_parent, &profile).unwrap();
        assert!(rights.is_strictly_within(&mutable_parent));
        assert!(rights.read_only);
        assert!(rights.tools.is_empty());
        assert!(!rights.mesh_caps.contains(MeshCap::INVOKE_TOOL));
        assert!(!rights.mesh_caps.contains(MeshCap::ADMIN_POLICY));
        assert!(!rights.mesh_caps.contains(MeshCap::EXPOSE_SERVICE));
        assert!(!rights.mesh_caps.contains(MeshCap::ROUTE_RELAY));
        assert!(rights.capabilities.iter().all(is_read_only_capability));
        assert!(!rights.capabilities.iter().any(|cap| matches!(
            cap,
            CapabilitySpec::FsWrite { .. }
                | CapabilitySpec::ProcessSpawn { .. }
                | CapabilitySpec::NetworkConnect { .. }
                | CapabilitySpec::SecretUse { .. }
                | CapabilitySpec::SessionAppend { .. }
        )));
    }
}

#[test]
fn spawn_depth_enforcement_clamps_against_effective_ancestor_chain_length() {
    let cap = oms_mesh::profiles::MAX_SPAWN_DEPTH_CAP;
    let sixteen_ancestors: Vec<AgentProfileName> = (0..usize::from(cap))
        .map(|idx| profile_name(&format!("ancestor-{idx}")))
        .collect();
    let candidate = custom_profile(
        "next-child",
        true,
        4,
        SpawnTargets::Any,
        ToolAllowlist::InheritParent,
        AgentProfileSource::User,
    );

    // Caller supplies current_depth = 0 alongside 16 ancestors: effective_depth = 16 >= 16 MUST
    // deny spawning instead of producing a 17-ancestor chain.
    let mut sixteen_parent = ParentSpawnContext::root(cap, false, Vec::new(), tool_set(&["read"]));
    sixteen_parent.current_depth = 0;
    sixteen_parent.ancestor_profiles = sixteen_ancestors;
    assert_eq!(
        attenuate_rights_for_profile(&sixteen_parent, &candidate),
        Err(SpawnDenial::MaxDepthExceeded {
            current_depth: cap,
            max_depth: cap,
        })
    );

    // Caller supplies current_depth = 0 alongside 15 ancestors: one spawn is allowed, producing
    // depth = 16, 16 ancestors, remaining_spawn_depth = 0, and no further spawn authority.
    let fifteen_ancestors: Vec<AgentProfileName> = (0..usize::from(cap - 1))
        .map(|idx| profile_name(&format!("ancestor-{idx}")))
        .collect();
    let mut fifteen_parent = ParentSpawnContext::root(cap, false, Vec::new(), tool_set(&["read"]));
    fifteen_parent.current_depth = 0;
    fifteen_parent.ancestor_profiles = fifteen_ancestors;
    let leaf_rights = attenuate_rights_for_profile(&fifteen_parent, &candidate).unwrap();
    assert!(leaf_rights.is_strictly_within(&fifteen_parent));
    assert_eq!(leaf_rights.depth, cap);
    assert_eq!(leaf_rights.ancestor_profiles.len(), usize::from(cap));
    assert_eq!(leaf_rights.remaining_spawn_depth, 0);
    assert_eq!(leaf_rights.allowed_spawn_targets, SpawnTargets::None);
    assert!(!leaf_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));

    // Even if a caller supplies current_depth = 0 with 5 ancestors under max_spawn_depth = 5,
    // effective_depth = 5 >= 5 blocks the spawn.
    let mut five_parent = ParentSpawnContext::root(5, false, Vec::new(), tool_set(&["read"]));
    five_parent.current_depth = 0;
    five_parent.ancestor_profiles = (0..5)
        .map(|idx| profile_name(&format!("hop-{idx}")))
        .collect();
    assert_eq!(
        attenuate_rights_for_profile(&five_parent, &candidate),
        Err(SpawnDenial::MaxDepthExceeded {
            current_depth: 5,
            max_depth: 5,
        })
    );
}

#[test]
fn mutable_subagents_receive_only_worker_caps_plus_optional_spawn_never_admin_relay_or_expose() {
    let root = ParentSpawnContext::root(
        2,
        false,
        full_capabilities(),
        tool_set(&["read", "write", "edit", "swarm"]),
    );

    // Non-read-only `task` (can spawn) gets ONLY `MeshCap::worker() | SPAWN_WORKER`.
    let task = bundled_profile(&profile_name("task")).unwrap();
    let task_rights = attenuate_rights_for_profile(&root, &task).unwrap();
    assert!(task_rights.is_strictly_within(&root));
    assert!(!task_rights.read_only);
    assert_eq!(
        task_rights.mesh_caps,
        MeshCap::worker().union(MeshCap::SPAWN_WORKER)
    );
    for forbidden in [
        MeshCap::ADMIN_POLICY,
        MeshCap::ROUTE_RELAY,
        MeshCap::EXPOSE_SERVICE,
        MeshCap::INVOKE_TOOL,
    ] {
        assert!(
            !task_rights.mesh_caps.contains(forbidden),
            "mutable `task` subagent must never inherit {forbidden:?}"
        );
    }

    // Tampered child carrying `ADMIN_POLICY` fails `is_strictly_within`.
    let mut escalated_caps = task_rights;
    escalated_caps.mesh_caps = escalated_caps.mesh_caps.union(MeshCap::ADMIN_POLICY);
    assert!(!escalated_caps.is_strictly_within(&root));

    // Non-read-only `sonic` (cannot spawn) gets ONLY `MeshCap::worker()`.
    let sonic = bundled_profile(&profile_name("sonic")).unwrap();
    let sonic_rights = attenuate_rights_for_profile(&root, &sonic).unwrap();
    assert!(sonic_rights.is_strictly_within(&root));
    assert!(!sonic_rights.read_only);
    assert_eq!(sonic_rights.mesh_caps, MeshCap::worker());
    assert!(!sonic_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));

    // Intersection with a narrower parent mesh cap set never widens beyond parent.
    let mut narrow_parent = root;
    narrow_parent.granted_mesh_caps = MeshCap::DISCOVER | MeshCap::SPAWN_WORKER;
    let narrow_task = attenuate_rights_for_profile(&narrow_parent, &task).unwrap();
    assert!(narrow_task.is_strictly_within(&narrow_parent));
    assert_eq!(
        narrow_task.mesh_caps,
        MeshCap::DISCOVER | MeshCap::SPAWN_WORKER
    );
    assert!(!narrow_task.mesh_caps.contains(MeshCap::SEND_A2A));
}

#[test]
fn reviewer_retains_swarm_tool_to_delegate_to_scout_and_keeps_swarm_when_spawn_depth_exhausted() {
    let root = ParentSpawnContext::root(
        2,
        false,
        full_capabilities(),
        tool_set(&["read", "grep", "swarm", "mesh", "write"]),
    );
    let reviewer = bundled_profile(&profile_name("reviewer")).unwrap();
    let scout = bundled_profile(&profile_name("scout")).unwrap();

    let reviewer_rights = attenuate_rights_for_profile(&root, &reviewer).unwrap();
    assert!(reviewer_rights.is_strictly_within(&root));
    assert!(reviewer_rights.read_only);
    assert!(reviewer_rights.tools.contains(&tool_name("swarm")));
    assert_eq!(
        reviewer_rights.mesh_caps,
        MeshCap::worker().union(MeshCap::SPAWN_WORKER)
    );

    // `reviewer` can actually delegate to `scout`.
    let scout_rights =
        attenuate_rights_for_profile(&reviewer_rights.to_child_context(), &scout).unwrap();
    assert!(scout_rights.is_strictly_within(&reviewer_rights.to_child_context()));
    assert_eq!(scout_rights.mesh_caps, MeshCap::worker());

    // When `reviewer` cannot spawn further (depth 1 parent), it loses `SPAWN_WORKER` but retains
    // `swarm` so it can still send messages.
    let shallow_root = ParentSpawnContext::root(
        1,
        false,
        full_capabilities(),
        tool_set(&["read", "grep", "swarm"]),
    );
    let shallow_reviewer = attenuate_rights_for_profile(&shallow_root, &reviewer).unwrap();
    assert!(shallow_reviewer.is_strictly_within(&shallow_root));
    assert_eq!(shallow_reviewer.remaining_spawn_depth, 0);
    assert_eq!(shallow_reviewer.mesh_caps, MeshCap::worker());
    assert!(!shallow_reviewer.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert!(shallow_reviewer.tools.contains(&tool_name("swarm")));
}

#[test]
fn read_only_profiles_strip_web_search_alongside_network_and_secret_capabilities() {
    let parent = ParentSpawnContext::root(
        2,
        false,
        full_capabilities(),
        tool_set(&["read", "grep", "swarm", "web_search"]),
    );

    for name in ["scout", "reviewer", "security-reviewer"] {
        let profile = bundled_profile(&profile_name(name)).unwrap();
        let rights = attenuate_rights_for_profile(&parent, &profile).unwrap();
        assert!(rights.is_strictly_within(&parent));
        assert!(
            !rights.tools.contains(&tool_name("web_search")),
            "{name} must not receive `web_search` without NetworkConnect/SecretUse"
        );
        assert!(!rights.capabilities.iter().any(|cap| matches!(
            cap,
            CapabilitySpec::NetworkConnect { .. } | CapabilitySpec::SecretUse { .. }
        )));
    }

    // Even a custom read-only profile explicitly listing `web_search` has it stripped.
    let custom_ro = custom_profile(
        "web-reader",
        true,
        0,
        SpawnTargets::None,
        ToolAllowlist::AllowOnly {
            tools: tool_set(&["read", "web_search"]),
        },
        AgentProfileSource::User,
    );
    let rights = attenuate_rights_for_profile(&parent, &custom_ro).unwrap();
    assert!(rights.is_strictly_within(&parent));
    assert_eq!(rights.tools, tool_set(&["read"]));
    assert!(rights.stripped_tools.contains(&tool_name("web_search")));
}
