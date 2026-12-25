//! Integration tests for strictly attenuating spawn policy (`attenuate_rights_for_profile`),
//! capability/tool/skill narrowing (`RFC-0001` `R13`), depth clamping, delegation consistency,
//! and cycle prevention.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::{
    CapabilitySpec, FsConstraints, ModelRole, NetworkProtocol, RedirectPolicy, ResourceHandleId,
    SchedulingClass, SecretHandleId,
};
use oms_mesh::{
    caps::MeshCap,
    profiles::{
        AgentProfile, AgentProfileName, AgentProfileSource, AttenuatedSpawnRights,
        MAX_SPAWN_DEPTH_CAP, ModelSelection, ParentSpawnContext, SkillAllowlist, SkillName,
        SpawnDenial, SpawnTargets, ToolAllowlist, ToolName, attenuate_rights_for_profile,
        bundled_profile, is_read_only_capability, parse_profile_markdown,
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
fn tool_allowlist(names: &[&str]) -> ToolAllowlist {
    ToolAllowlist::only(names.iter().map(|name| tool_name(name))).unwrap()
}

#[cfg(test)]
fn tool_map(entries: &[(&str, SchedulingClass)]) -> BTreeMap<ToolName, SchedulingClass> {
    entries
        .iter()
        .map(|(name, class)| (tool_name(name), *class))
        .collect()
}

#[cfg(test)]
fn skill_set(names: &[&str]) -> BTreeSet<SkillName> {
    names
        .iter()
        .map(|name| SkillName::parse(name).unwrap())
        .collect()
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum DelegateDepthCheck {
    StrictlyLess,
    AtMost,
}

/// Independent verification oracle for the non-amplification invariant `G_subagent ⊆ G_parent`
/// (`R13`). Lives in tests so production policy rules are not duplicated in the library.
#[cfg(test)]
fn is_within(rights: &AttenuatedSpawnRights, parent: &ParentSpawnContext) -> bool {
    let parent_cap = parent.max_spawn_depth.min(MAX_SPAWN_DEPTH_CAP);
    let parent_depth = parent.depth();
    if parent.read_only && !rights.read_only {
        return false;
    }
    if !parent.granted_mesh_caps.contains(rights.mesh_caps) {
        return false;
    }
    let has_delegate = rights
        .capabilities
        .iter()
        .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. }));
    let can_spawn = rights.remaining_spawn_depth() > 0 && !rights.allowed_spawn_targets.is_empty();
    let max_worker_caps = if can_spawn && has_delegate {
        MeshCap::worker().union(MeshCap::SPAWN_WORKER)
    } else {
        MeshCap::worker()
    };
    if !max_worker_caps.contains(rights.mesh_caps) {
        return false;
    }
    if !rights
        .tools
        .iter()
        .all(|(name, class)| parent.granted_tools.get(name) == Some(class))
    {
        return false;
    }
    if !rights.skills.is_subset(&parent.granted_skills) {
        return false;
    }
    if rights.read_only {
        if !rights
            .tools
            .values()
            .all(|class| *class == SchedulingClass::Read)
        {
            return false;
        }
        if !rights.capabilities.iter().all(is_read_only_capability) {
            return false;
        }
    }
    let has_exec = rights
        .tools
        .values()
        .any(|class| *class == SchedulingClass::Exec);
    let has_write = rights
        .tools
        .values()
        .any(|class| matches!(class, SchedulingClass::Write | SchedulingClass::Exec));
    if !has_exec
        && rights
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::ProcessSpawn { .. }))
    {
        return false;
    }
    if !has_write
        && rights.capabilities.iter().any(|cap| {
            matches!(
                cap,
                CapabilitySpec::FsWrite { .. } | CapabilitySpec::SessionAppend { .. }
            )
        })
    {
        return false;
    }
    if rights.depth() <= parent_depth
        || rights.ancestor_profiles.len() > usize::from(MAX_SPAWN_DEPTH_CAP)
    {
        return false;
    }
    if rights.max_spawn_depth > parent_cap {
        return false;
    }
    if !can_spawn {
        if rights.mesh_caps.contains(MeshCap::SPAWN_WORKER) {
            return false;
        }
        if has_delegate {
            return false;
        }
    } else if !has_delegate {
        return false;
    }
    if !rights
        .allowed_spawn_targets
        .is_subset_of(&parent.allowed_spawn_targets)
    {
        return false;
    }
    rights.capabilities.iter().all(|child_cap| {
        if let CapabilitySpec::Delegate { max_depth, .. } = child_cap {
            if *max_depth == 0 || *max_depth > rights.remaining_spawn_depth() {
                return false;
            }
        }
        parent.granted_capabilities.iter().any(|parent_cap| {
            capability_subsumed_by(
                child_cap,
                parent_cap,
                DelegateDepthCheck::StrictlyLess,
                usize::from(MAX_SPAWN_DEPTH_CAP),
            )
        })
    })
}

#[cfg(test)]
fn capability_subsumed_by(
    child: &CapabilitySpec,
    parent: &CapabilitySpec,
    depth_check: DelegateDepthCheck,
    fuel: usize,
) -> bool {
    match (child, parent) {
        (
            CapabilitySpec::Delegate {
                delegatable: child_inner,
                max_depth: child_depth,
            },
            CapabilitySpec::Delegate {
                delegatable: parent_inner,
                max_depth: parent_depth,
            },
        ) => {
            if *child_depth == 0 {
                return false;
            }
            match depth_check {
                DelegateDepthCheck::StrictlyLess => {
                    if *child_depth >= *parent_depth {
                        return false;
                    }
                }
                DelegateDepthCheck::AtMost => {
                    if *child_depth > *parent_depth {
                        return false;
                    }
                }
            }
            let Some(next_fuel) = fuel.checked_sub(1) else {
                return false;
            };
            child_inner.iter().all(|inner_child| {
                parent_inner.iter().any(|inner_parent| {
                    capability_subsumed_by(
                        inner_child,
                        inner_parent,
                        DelegateDepthCheck::AtMost,
                        next_fuel,
                    )
                })
            })
        }
        (
            CapabilitySpec::FsRead { .. }
            | CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::ProcessSpawn { .. }
            | CapabilitySpec::NetworkConnect { .. }
            | CapabilitySpec::SecretUse { .. }
            | CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::ArtifactRead { .. },
            CapabilitySpec::FsRead { .. }
            | CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::ProcessSpawn { .. }
            | CapabilitySpec::NetworkConnect { .. }
            | CapabilitySpec::SecretUse { .. }
            | CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::ArtifactRead { .. },
        ) => child == parent,
        (
            CapabilitySpec::Delegate { .. },
            CapabilitySpec::FsRead { .. }
            | CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::ProcessSpawn { .. }
            | CapabilitySpec::NetworkConnect { .. }
            | CapabilitySpec::SecretUse { .. }
            | CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::ArtifactRead { .. },
        )
        | (
            CapabilitySpec::FsRead { .. }
            | CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::ProcessSpawn { .. }
            | CapabilitySpec::NetworkConnect { .. }
            | CapabilitySpec::SecretUse { .. }
            | CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::ArtifactRead { .. },
            CapabilitySpec::Delegate { .. },
        ) => false,
    }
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
fn delegate_only_caps(max_depth: u8) -> Vec<CapabilitySpec> {
    vec![CapabilitySpec::Delegate {
        delegatable: Vec::new(),
        max_depth,
    }]
}

#[cfg(test)]
fn standard_tools() -> BTreeMap<ToolName, SchedulingClass> {
    tool_map(&[
        ("read", SchedulingClass::Read),
        ("grep", SchedulingClass::Read),
        ("lsp", SchedulingClass::Read),
        ("swarm", SchedulingClass::Read),
        ("mesh", SchedulingClass::Read),
        ("write", SchedulingClass::Write),
        ("edit", SchedulingClass::Write),
        ("bash", SchedulingClass::Exec),
        ("shell", SchedulingClass::Exec),
    ])
}

#[cfg(test)]
fn custom_profile(
    name: &str,
    read_only: bool,
    max_generations_below: u8,
    allowed_spawn_targets: SpawnTargets,
    tool_allowlist: ToolAllowlist,
    source: AgentProfileSource,
) -> AgentProfile {
    AgentProfile {
        name: profile_name(name),
        description: format!("Custom specialist profile for {name}"),
        system_prompt: format!("Execute assigned work for {name}."),
        model: Some(ModelSelection::Role(ModelRole::Task)),
        tool_allowlist,
        read_only,
        max_generations_below,
        allowed_spawn_targets,
        skill_allowlist: SkillAllowlist::All,
        source,
    }
}

#[test]
fn read_only_profile_strips_write_exec_capabilities_and_non_read_scheduling_classes() {
    let parent = ParentSpawnContext::root(2, false, full_capabilities(), standard_tools());

    let scout = bundled_profile(&profile_name("scout")).unwrap();
    let scout_rights = attenuate_rights_for_profile(&parent, &scout).unwrap();
    assert!(is_within(&scout_rights, &parent));
    assert!(scout_rights.read_only);
    assert_eq!(
        scout_rights.tools,
        tool_map(&[
            ("read", SchedulingClass::Read),
            ("grep", SchedulingClass::Read),
        ])
    );
    assert_eq!(scout_rights.mesh_caps, MeshCap::worker());
    assert!(!scout_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::ADMIN_POLICY));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::EXPOSE_SERVICE));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::ROUTE_RELAY));
    assert!(!scout_rights.mesh_caps.contains(MeshCap::INVOKE_TOOL));
    assert_eq!(scout_rights.remaining_spawn_depth(), 0);
    assert_eq!(scout_rights.allowed_spawn_targets, SpawnTargets::none());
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

    // SchedulingClass (not tool name!) decides whether a tool is read-only:
    // - `lsp` (`SchedulingClass::Read`) IS retained when allowed by a read-only profile.
    // - A mutating tool registered under a harmless name (`notes` with `SchedulingClass::Write`)
    //   is stripped by a read-only profile.
    let mut custom_parent = parent.clone();
    custom_parent
        .granted_tools
        .insert(tool_name("notes"), SchedulingClass::Write);
    let ro_with_lsp_and_notes = custom_profile(
        "ro-custom",
        true,
        0,
        SpawnTargets::none(),
        tool_allowlist(&["read", "lsp", "notes", "write", "shell"]),
        AgentProfileSource::User,
    );
    let custom_rights =
        attenuate_rights_for_profile(&custom_parent, &ro_with_lsp_and_notes).unwrap();
    assert!(is_within(&custom_rights, &custom_parent));
    assert_eq!(
        custom_rights.tools,
        tool_map(&[
            ("read", SchedulingClass::Read),
            ("lsp", SchedulingClass::Read),
        ])
    );
    assert!(custom_rights.stripped_tools.contains(&tool_name("notes")));
    assert!(custom_rights.stripped_tools.contains(&tool_name("write")));
    assert!(custom_rights.stripped_tools.contains(&tool_name("shell")));
    assert!(
        custom_rights
            .capabilities
            .iter()
            .all(is_read_only_capability)
    );
}

#[test]
fn tool_list_narrows_capabilities_so_sonic_drops_process_spawn_and_read_only_tools_drop_write() {
    let parent = ParentSpawnContext::root(2, false, full_capabilities(), standard_tools());

    // `sonic` allows `read`, `edit`, `write` (Read + Write, NO Exec) -> keeps `FsWrite` and
    // drops `ProcessSpawn`.
    let sonic = bundled_profile(&profile_name("sonic")).unwrap();
    let sonic_rights = attenuate_rights_for_profile(&parent, &sonic).unwrap();
    assert!(is_within(&sonic_rights, &parent));
    assert!(!sonic_rights.read_only);
    assert!(sonic_rights.tools.contains_key(&tool_name("edit")));
    assert!(sonic_rights.tools.contains_key(&tool_name("write")));
    assert!(!sonic_rights.tools.contains_key(&tool_name("bash")));
    assert!(!sonic_rights.tools.contains_key(&tool_name("shell")));
    assert!(
        sonic_rights
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsWrite { .. })),
        "sonic with edit/write tools should keep FsWrite"
    );
    assert!(
        !sonic_rights
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::ProcessSpawn { .. })),
        "sonic has no Exec tool and must not receive ProcessSpawn"
    );

    // Non-read-only profile whose remaining tools are all `SchedulingClass::Read` drops
    // `ProcessSpawn`, `FsWrite`, and `SessionAppend`.
    let read_tools_only = custom_profile(
        "read-only-tools",
        false,
        0,
        SpawnTargets::none(),
        tool_allowlist(&["read", "grep"]),
        AgentProfileSource::User,
    );
    let ro_tool_rights = attenuate_rights_for_profile(&parent, &read_tools_only).unwrap();
    assert!(is_within(&ro_tool_rights, &parent));
    assert!(!ro_tool_rights.capabilities.iter().any(|cap| matches!(
        cap,
        CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::ProcessSpawn { .. }
    )));

    // `task` inherits `bash`/`shell` (`SchedulingClass::Exec`) and retains `ProcessSpawn`.
    let task = bundled_profile(&profile_name("task")).unwrap();
    let task_rights = attenuate_rights_for_profile(&parent, &task).unwrap();
    assert!(is_within(&task_rights, &parent));
    assert!(
        task_rights
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::ProcessSpawn { .. }))
    );
}

#[test]
fn project_profile_requesting_write_and_shell_under_read_only_parent_intersects_down() {
    let mut read_only_parent =
        ParentSpawnContext::root(2, true, full_capabilities(), standard_tools());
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
    assert!(is_within(&attenuated, &read_only_parent));
    assert!(
        attenuated.read_only,
        "child of read-only parent must remain read-only"
    );
    assert_eq!(
        attenuated.tools,
        tool_map(&[("read", SchedulingClass::Read)])
    );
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
    // only basic worker mesh caps.
    let write_only_profile = custom_profile(
        "shell-only",
        false,
        0,
        SpawnTargets::none(),
        tool_allowlist(&["write", "shell"]),
        AgentProfileSource::Project,
    );
    let stripped = attenuate_rights_for_profile(&read_only_parent, &write_only_profile).unwrap();
    assert!(is_within(&stripped, &read_only_parent));
    assert!(stripped.read_only);
    assert!(stripped.tools.is_empty());
    assert_eq!(stripped.mesh_caps, MeshCap::worker());
    assert!(!stripped.mesh_caps.contains(MeshCap::INVOKE_TOOL));
    assert!(stripped.capabilities.iter().all(is_read_only_capability));
}

#[test]
fn empty_delegate_is_preserved_for_subagent_spawning_and_spawn_worker_requires_delegate() {
    let reviewer = bundled_profile(&profile_name("reviewer")).unwrap();
    let scout = bundled_profile(&profile_name("scout")).unwrap();
    let task = bundled_profile(&profile_name("task")).unwrap();

    // Parent holding `Delegate { delegatable: [], max_depth: 2 }` (the exact form required by
    // `SwarmTool::Subagent` in `oms-next`): `reviewer` retains `Delegate { [], max_depth: 1 }`,
    // `SPAWN_WORKER`, and `remaining_spawn_depth() == 1`, and can delegate to `scout`.
    let empty_delegate_parent = ParentSpawnContext::root(
        2,
        false,
        delegate_only_caps(2),
        tool_map(&[
            ("read", SchedulingClass::Read),
            ("grep", SchedulingClass::Read),
            ("swarm", SchedulingClass::Read),
        ]),
    );
    let reviewer_rights = attenuate_rights_for_profile(&empty_delegate_parent, &reviewer).unwrap();
    assert!(is_within(&reviewer_rights, &empty_delegate_parent));
    assert!(reviewer_rights.read_only);
    assert_eq!(reviewer_rights.remaining_spawn_depth(), 1);
    assert!(reviewer_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert_eq!(
        reviewer_rights.capabilities,
        vec![CapabilitySpec::Delegate {
            delegatable: Vec::new(),
            max_depth: 1,
        }]
    );
    assert!(
        reviewer_rights
            .capabilities
            .iter()
            .all(is_read_only_capability)
    );

    let reviewer_ctx = reviewer_rights.to_child_context();
    let scout_rights = attenuate_rights_for_profile(&reviewer_ctx, &scout).unwrap();
    assert!(is_within(&scout_rights, &reviewer_ctx));
    assert_eq!(scout_rights.remaining_spawn_depth(), 0);
    assert!(!scout_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert_eq!(scout_rights.capabilities, Vec::new());

    // Parent holding `Delegate { delegatable: [], max_depth: 1 }`: `Delegate` is consumed on the
    // first hop, so NEITHER `reviewer` NOR `task` gets `SPAWN_WORKER`, `allowed_spawn_targets`,
    // or non-zero `remaining_spawn_depth()`.
    let one_hop_parent =
        ParentSpawnContext::root(2, false, delegate_only_caps(1), standard_tools());
    for profile in [&reviewer, &task] {
        let rights = attenuate_rights_for_profile(&one_hop_parent, profile).unwrap();
        assert!(is_within(&rights, &one_hop_parent));
        assert!(
            !rights
                .capabilities
                .iter()
                .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. }))
        );
        assert!(
            !rights.mesh_caps.contains(MeshCap::SPAWN_WORKER),
            "{} must not receive spawn-worker without Delegate",
            profile.name
        );
        assert_eq!(rights.remaining_spawn_depth(), 0);
        assert_eq!(rights.allowed_spawn_targets, SpawnTargets::none());
    }

    // Parent holding NO `Delegate` capability at all also withholds `SPAWN_WORKER` from children.
    let no_delegate_parent = ParentSpawnContext::root(2, false, Vec::new(), standard_tools());
    let task_without_delegate = attenuate_rights_for_profile(&no_delegate_parent, &task).unwrap();
    assert!(is_within(&task_without_delegate, &no_delegate_parent));
    assert!(
        !task_without_delegate
            .mesh_caps
            .contains(MeshCap::SPAWN_WORKER)
    );
    assert_eq!(task_without_delegate.remaining_spawn_depth(), 0);
    assert_eq!(
        task_without_delegate.allowed_spawn_targets,
        SpawnTargets::none()
    );
}

#[test]
fn attenuation_intersects_nested_delegate_capabilities_and_requires_spawn_cap() {
    let parent = ParentSpawnContext::root(2, false, full_capabilities(), standard_tools());
    let reviewer = bundled_profile(&profile_name("reviewer")).unwrap();
    let reviewer_rights = attenuate_rights_for_profile(&parent, &reviewer).unwrap();
    assert!(is_within(&reviewer_rights, &parent));
    assert!(reviewer_rights.read_only);
    assert_eq!(reviewer_rights.remaining_spawn_depth(), 1);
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
    let partial_parent = ParentSpawnContext::root(
        1,
        false,
        full_capabilities(),
        tool_map(&[
            ("read", SchedulingClass::Read),
            ("edit", SchedulingClass::Write),
        ]),
    );
    let sonic = bundled_profile(&profile_name("sonic")).unwrap();
    let sonic_rights = attenuate_rights_for_profile(&partial_parent, &sonic).unwrap();
    assert!(is_within(&sonic_rights, &partial_parent));
    assert_eq!(
        sonic_rights.tools,
        tool_map(&[
            ("read", SchedulingClass::Read),
            ("edit", SchedulingClass::Write),
        ])
    );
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
    let zero_depth_parent = ParentSpawnContext::root(
        0,
        false,
        delegate_only_caps(2),
        tool_map(&[("read", SchedulingClass::Read)]),
    );
    let scout = bundled_profile(&profile_name("scout")).unwrap();
    assert_eq!(
        attenuate_rights_for_profile(&zero_depth_parent, &scout),
        Err(SpawnDenial::MaxDepthExceeded {
            current_depth: 0,
            max_depth: 0,
        })
    );

    // Multi-hop chain: root (max 2) -> reviewer (depth 1, targets=[scout]) -> scout (depth 2).
    let root = ParentSpawnContext::root(2, false, full_capabilities(), standard_tools());
    let reviewer = bundled_profile(&profile_name("reviewer")).unwrap();
    let task = bundled_profile(&profile_name("task")).unwrap();

    let reviewer_rights = attenuate_rights_for_profile(&root, &reviewer).unwrap();
    let reviewer_ctx = reviewer_rights.to_child_context();

    // `reviewer` may spawn `scout` but NOT `task` (target restriction) and NOT `reviewer` (cycle).
    let scout_rights = attenuate_rights_for_profile(&reviewer_ctx, &scout).unwrap();
    assert!(is_within(&scout_rights, &reviewer_ctx));
    assert_eq!(scout_rights.depth(), 2);
    assert_eq!(scout_rights.remaining_spawn_depth(), 0);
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
    exhausted_ctx.allowed_spawn_targets = SpawnTargets::All;
    assert_eq!(
        attenuate_rights_for_profile(&exhausted_ctx, &task),
        Err(SpawnDenial::MaxDepthExceeded {
            current_depth: 2,
            max_depth: 2,
        })
    );

    // Depth clamping: root with `max_spawn_depth = 1` spawning `reviewer` leaves remaining = 0.
    let shallow_root = ParentSpawnContext::root(
        1,
        false,
        full_capabilities(),
        tool_map(&[("read", SchedulingClass::Read)]),
    );
    let shallow_reviewer = attenuate_rights_for_profile(&shallow_root, &reviewer).unwrap();
    assert_eq!(shallow_reviewer.remaining_spawn_depth(), 0);
    assert_eq!(shallow_reviewer.allowed_spawn_targets, SpawnTargets::none());
    assert!(!shallow_reviewer.mesh_caps.contains(MeshCap::SPAWN_WORKER));

    // Direct self-recursion (`task -> task`) and indirect multi-hop cycles
    // (`alpha -> beta -> gamma -> alpha`) MUST fail closed even with generous depth budget.
    let deep_root = ParentSpawnContext::root(5, false, delegate_only_caps(5), standard_tools());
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
        SpawnTargets::All,
        ToolAllowlist::All,
        AgentProfileSource::User,
    );
    let beta = custom_profile(
        "beta",
        false,
        4,
        SpawnTargets::All,
        ToolAllowlist::All,
        AgentProfileSource::User,
    );
    let gamma = custom_profile(
        "gamma",
        false,
        4,
        SpawnTargets::All,
        ToolAllowlist::All,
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
fn targets_that_would_close_a_cycle_give_no_right_to_spawn() {
    let root = ParentSpawnContext::root(5, false, delegate_only_caps(5), standard_tools());
    let alpha = custom_profile(
        "alpha",
        false,
        4,
        SpawnTargets::All,
        ToolAllowlist::All,
        AgentProfileSource::User,
    );
    let alpha_ctx = attenuate_rights_for_profile(&root, &alpha)
        .unwrap()
        .to_child_context();
    let beta_with_targets = |targets: &[&str]| {
        custom_profile(
            "beta",
            false,
            4,
            SpawnTargets::only(targets.iter().map(|name| profile_name(name))).unwrap(),
            ToolAllowlist::All,
            AgentProfileSource::User,
        )
    };

    // Itself and its ancestor are always refused, so nothing is left to spawn.
    let stuck =
        attenuate_rights_for_profile(&alpha_ctx, &beta_with_targets(&["alpha", "beta"])).unwrap();
    assert!(is_within(&stuck, &alpha_ctx));
    assert_eq!(stuck.allowed_spawn_targets, SpawnTargets::none());
    assert_eq!(stuck.remaining_spawn_depth(), 0);
    assert_eq!(stuck.capabilities, Vec::new());
    assert!(!stuck.mesh_caps.contains(MeshCap::SPAWN_WORKER));

    // Another target next to them still counts.
    let useful =
        attenuate_rights_for_profile(&alpha_ctx, &beta_with_targets(&["alpha", "beta", "gamma"]))
            .unwrap();
    assert!(is_within(&useful, &alpha_ctx));
    assert_eq!(
        useful.allowed_spawn_targets,
        SpawnTargets::only([profile_name("gamma")]).unwrap()
    );
    assert!(useful.mesh_caps.contains(MeshCap::SPAWN_WORKER));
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
        SpawnTargets::All,
        ToolAllowlist::All,
        AgentProfileSource::User,
    );
    let beta = custom_profile(
        "beta",
        false,
        4,
        SpawnTargets::All,
        ToolAllowlist::All,
        AgentProfileSource::User,
    );
    let gamma = custom_profile(
        "gamma",
        false,
        4,
        SpawnTargets::All,
        ToolAllowlist::All,
        AgentProfileSource::User,
    );

    // 1-hop Delegate { max_depth: 1 } under a deep root (max_spawn_depth = 5) is consumed by the
    // root -> alpha hop: alpha gets NO Delegate, NO SPAWN_WORKER, and remaining_spawn_depth == 0.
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
        standard_tools(),
    );

    let alpha_one = attenuate_rights_for_profile(&one_hop_root, &alpha).unwrap();
    assert!(is_within(&alpha_one, &one_hop_root));
    assert_eq!(alpha_one.depth(), 1);
    assert_eq!(alpha_one.remaining_spawn_depth(), 0);
    assert!(!alpha_one.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert!(
        !alpha_one
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. })),
        "Delegate with max_depth=1 must be stripped after the first spawn hop"
    );
    assert_eq!(
        attenuate_rights_for_profile(&alpha_one.to_child_context(), &beta),
        Err(SpawnDenial::MissingSpawnCapability)
    );

    // Forging Delegate with child_depth == parent_depth (or max_depth == 0) fails `is_within`.
    let mut forged_same_depth = alpha_one.clone();
    forged_same_depth
        .capabilities
        .push(CapabilitySpec::Delegate {
            delegatable: vec![fs_read.clone()],
            max_depth: 1,
        });
    assert!(!is_within(&forged_same_depth, &one_hop_root));

    let mut forged_zero_depth = alpha_one;
    forged_zero_depth
        .capabilities
        .push(CapabilitySpec::Delegate {
            delegatable: vec![fs_read.clone()],
            max_depth: 0,
        });
    assert!(!is_within(&forged_zero_depth, &one_hop_root));

    // 2-hop Delegate { max_depth: 2 } drops 2 -> 1 at alpha (allowing 1 more hop), then is
    // stripped at beta (blocking gamma).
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
        standard_tools(),
    );

    let alpha_two = attenuate_rights_for_profile(&two_hop_root, &alpha).unwrap();
    assert!(is_within(&alpha_two, &two_hop_root));
    assert_eq!(alpha_two.remaining_spawn_depth(), 1);
    assert!(alpha_two.mesh_caps.contains(MeshCap::SPAWN_WORKER));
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
    assert!(!is_within(&tampered_alpha, &two_hop_root));

    let alpha_two_ctx = alpha_two.to_child_context();
    let beta_two = attenuate_rights_for_profile(&alpha_two_ctx, &beta).unwrap();
    assert!(is_within(&beta_two, &alpha_two_ctx));
    assert_eq!(beta_two.depth(), 2);
    assert_eq!(beta_two.remaining_spawn_depth(), 0);
    assert!(!beta_two.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert!(
        !beta_two
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. }))
    );
    assert_eq!(
        attenuate_rights_for_profile(&beta_two.to_child_context(), &gamma),
        Err(SpawnDenial::MissingSpawnCapability)
    );

    // Nested Delegate keeps inner depth bounded while outer depth strictly decrements each hop:
    // at beta (outer max_depth=1), the inner Delegate is stripped leaving an empty-delegatable
    // outer Delegate { [], max_depth: 1 } so beta can spawn leaf gamma without nested delegation.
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
        standard_tools(),
    );
    let alpha_nested = attenuate_rights_for_profile(&nested_root, &alpha).unwrap();
    assert!(is_within(&alpha_nested, &nested_root));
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
    assert!(is_within(&beta_nested, &alpha_nested.to_child_context()));
    assert_eq!(
        beta_nested.capabilities,
        vec![CapabilitySpec::Delegate {
            delegatable: Vec::new(),
            max_depth: 1,
        }]
    );
    let gamma_nested =
        attenuate_rights_for_profile(&beta_nested.to_child_context(), &gamma).unwrap();
    assert!(is_within(&gamma_nested, &beta_nested.to_child_context()));
    assert_eq!(gamma_nested.capabilities, Vec::new());
    assert!(!gamma_nested.mesh_caps.contains(MeshCap::SPAWN_WORKER));
}

#[test]
fn empty_tool_allowlist_without_read_only_field_attenuates_to_read_only_under_mutable_parent() {
    let mutable_parent = ParentSpawnContext::root(2, false, full_capabilities(), standard_tools());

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
        assert!(is_within(&rights, &mutable_parent));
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
fn spawn_depth_enforcement_uses_ancestor_chain_length_as_single_source_of_truth() {
    let cap = MAX_SPAWN_DEPTH_CAP;
    let sixteen_ancestors: Vec<AgentProfileName> = (0..usize::from(cap))
        .map(|idx| profile_name(&format!("ancestor-{idx}")))
        .collect();
    let candidate = custom_profile(
        "next-child",
        true,
        4,
        SpawnTargets::All,
        ToolAllowlist::All,
        AgentProfileSource::User,
    );

    // 16 ancestors == MAX_SPAWN_DEPTH_CAP blocks spawning.
    let mut sixteen_parent = ParentSpawnContext::root(
        cap,
        false,
        delegate_only_caps(cap),
        tool_map(&[("read", SchedulingClass::Read)]),
    );
    sixteen_parent.ancestor_profiles = sixteen_ancestors;
    assert_eq!(sixteen_parent.depth(), cap);
    assert_eq!(
        attenuate_rights_for_profile(&sixteen_parent, &candidate),
        Err(SpawnDenial::MaxDepthExceeded {
            current_depth: cap,
            max_depth: cap,
        })
    );

    // 15 ancestors allows one final leaf spawn producing depth = 16 and remaining = 0.
    let fifteen_ancestors: Vec<AgentProfileName> = (0..usize::from(cap - 1))
        .map(|idx| profile_name(&format!("ancestor-{idx}")))
        .collect();
    let mut fifteen_parent = ParentSpawnContext::root(
        cap,
        false,
        delegate_only_caps(cap),
        tool_map(&[("read", SchedulingClass::Read)]),
    );
    fifteen_parent.ancestor_profiles = fifteen_ancestors;
    let leaf_rights = attenuate_rights_for_profile(&fifteen_parent, &candidate).unwrap();
    assert!(is_within(&leaf_rights, &fifteen_parent));
    assert_eq!(leaf_rights.depth(), cap);
    assert_eq!(leaf_rights.ancestor_profiles.len(), usize::from(cap));
    assert_eq!(leaf_rights.remaining_spawn_depth(), 0);
    assert_eq!(leaf_rights.allowed_spawn_targets, SpawnTargets::none());
    assert!(!leaf_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));
}

#[test]
fn mutable_subagents_receive_only_worker_caps_plus_optional_spawn_never_admin_relay_or_expose() {
    let root = ParentSpawnContext::root(2, false, full_capabilities(), standard_tools());

    // Non-read-only `task` (can spawn) gets ONLY `MeshCap::worker() | SPAWN_WORKER`.
    let task = bundled_profile(&profile_name("task")).unwrap();
    let task_rights = attenuate_rights_for_profile(&root, &task).unwrap();
    assert!(is_within(&task_rights, &root));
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

    // Tampered child carrying `ADMIN_POLICY` fails `is_within`.
    let mut escalated_caps = task_rights;
    escalated_caps.mesh_caps = escalated_caps.mesh_caps.union(MeshCap::ADMIN_POLICY);
    assert!(!is_within(&escalated_caps, &root));

    // Non-read-only `sonic` (cannot spawn) gets ONLY `MeshCap::worker()`.
    let sonic = bundled_profile(&profile_name("sonic")).unwrap();
    let sonic_rights = attenuate_rights_for_profile(&root, &sonic).unwrap();
    assert!(is_within(&sonic_rights, &root));
    assert!(!sonic_rights.read_only);
    assert_eq!(sonic_rights.mesh_caps, MeshCap::worker());
    assert!(!sonic_rights.mesh_caps.contains(MeshCap::SPAWN_WORKER));

    // Intersection with a narrower parent mesh cap set never widens beyond parent.
    let mut narrow_parent = root;
    narrow_parent.granted_mesh_caps = MeshCap::DISCOVER | MeshCap::SPAWN_WORKER;
    let narrow_task = attenuate_rights_for_profile(&narrow_parent, &task).unwrap();
    assert!(is_within(&narrow_task, &narrow_parent));
    assert_eq!(
        narrow_task.mesh_caps,
        MeshCap::DISCOVER | MeshCap::SPAWN_WORKER
    );
    assert!(!narrow_task.mesh_caps.contains(MeshCap::SEND_A2A));
}

#[test]
fn reviewer_retains_swarm_tool_to_delegate_to_scout_and_keeps_swarm_when_spawn_depth_exhausted() {
    let root = ParentSpawnContext::root(2, false, full_capabilities(), standard_tools());
    let reviewer = bundled_profile(&profile_name("reviewer")).unwrap();
    let scout = bundled_profile(&profile_name("scout")).unwrap();

    let reviewer_rights = attenuate_rights_for_profile(&root, &reviewer).unwrap();
    assert!(is_within(&reviewer_rights, &root));
    assert!(reviewer_rights.read_only);
    assert!(reviewer_rights.tools.contains_key(&tool_name("swarm")));
    assert_eq!(
        reviewer_rights.mesh_caps,
        MeshCap::worker().union(MeshCap::SPAWN_WORKER)
    );

    // `reviewer` can actually delegate to `scout`.
    let scout_rights =
        attenuate_rights_for_profile(&reviewer_rights.to_child_context(), &scout).unwrap();
    assert!(is_within(
        &scout_rights,
        &reviewer_rights.to_child_context()
    ));
    assert_eq!(scout_rights.mesh_caps, MeshCap::worker());

    // When `reviewer` cannot spawn further (depth 1 parent), it loses `SPAWN_WORKER` but retains
    // `swarm` so it can still send messages.
    let shallow_root = ParentSpawnContext::root(1, false, full_capabilities(), standard_tools());
    let shallow_reviewer = attenuate_rights_for_profile(&shallow_root, &reviewer).unwrap();
    assert!(is_within(&shallow_reviewer, &shallow_root));
    assert_eq!(shallow_reviewer.remaining_spawn_depth(), 0);
    assert_eq!(shallow_reviewer.mesh_caps, MeshCap::worker());
    assert!(!shallow_reviewer.mesh_caps.contains(MeshCap::SPAWN_WORKER));
    assert!(shallow_reviewer.tools.contains_key(&tool_name("swarm")));
}

#[test]
fn read_only_profiles_strip_network_and_secret_capabilities_and_exclude_web_search() {
    let mut tools = standard_tools();
    tools.insert(tool_name("web_search"), SchedulingClass::Read);
    let parent = ParentSpawnContext::root(2, false, full_capabilities(), tools);

    for name in ["scout", "reviewer", "security-reviewer"] {
        let profile = bundled_profile(&profile_name(name)).unwrap();
        let rights = attenuate_rights_for_profile(&parent, &profile).unwrap();
        assert!(is_within(&rights, &parent));
        assert!(
            !rights.tools.contains_key(&tool_name("web_search")),
            "{name} must not receive `web_search`"
        );
        assert!(!rights.capabilities.iter().any(|cap| matches!(
            cap,
            CapabilitySpec::NetworkConnect { .. } | CapabilitySpec::SecretUse { .. }
        )));
    }
}
