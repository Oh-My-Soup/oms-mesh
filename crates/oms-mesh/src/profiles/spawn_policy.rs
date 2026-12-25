//! Strictly attenuating subagent spawn policy (`RFC-0001` `R13`: `G_subagent ⊆ G_parent`).
//!
//! [`attenuate_rights_for_profile`] enforces that spawning a profile can only narrow
//! capabilities, tools, skills, mesh rights, spawn depth, and spawn targets, and fails closed on
//! recursion depth overflow, spawn cycles, or disallowed targets.
//!
//! This policy is enforced in Rust and verified by tests rather than proved by Verus in
//! `oms-mesh-kernel`, and is not yet wired into [`crate::channels::ChannelBus::spawn`]. When
//! worker spawning adopts this policy, `TCB.md` should list it under "What the runtime has to do".

use std::collections::BTreeSet;

use oms_contracts::CapabilitySpec;
use thiserror::Error;

use crate::{
    caps::MeshCap,
    profiles::{
        AgentProfile, AgentProfileName, MAX_SPAWN_DEPTH_CAP, SkillSelector, SpawnTargets,
        ToolAllowlist, ToolName,
    },
};

/// Canonical sorted list of tools classified as strictly read-only.
///
/// Fail-closed (`CS-34`): any tool name not listed here (including unknown, custom, network, or
/// MCP tools) is treated as potentially mutating or secret/network-requiring and stripped whenever
/// `read_only` is active. Includes `mesh` and `swarm` (`crate::command::TOOL_NAMES`) so read-only
/// agents can exchange swarm messages and, when permitted by [`MeshCap::SPAWN_WORKER`], spawn
/// read-only children (for example, `reviewer` delegating to `scout`).
pub const READ_ONLY_TOOL_NAMES: &[&str] = &[
    "ask",
    "ast_grep",
    "changes",
    "context",
    "digest",
    "find",
    "glob",
    "grep",
    "impact",
    "list_dir",
    "mesh",
    "notes",
    "read",
    "read_file",
    "recall",
    "reflect",
    "slice",
    "stat",
    "survey",
    "swarm",
    "todo",
    "wait",
    "yield",
];

/// Returns `true` iff `tool` is in the strict fail-closed [`READ_ONLY_TOOL_NAMES`] allowlist.
pub fn is_read_only_tool(tool: &ToolName) -> bool {
    READ_ONLY_TOOL_NAMES.binary_search(&tool.as_str()).is_ok()
}

/// Returns `true` iff `cap` grants strictly read-only authority (or delegates only read-only
/// capabilities).
pub fn is_read_only_capability(cap: &CapabilitySpec) -> bool {
    is_read_only_capability_bounded(cap, usize::from(MAX_SPAWN_DEPTH_CAP))
}

fn is_read_only_capability_bounded(cap: &CapabilitySpec, fuel: usize) -> bool {
    match cap {
        CapabilitySpec::FsRead { .. }
        | CapabilitySpec::SessionRead { .. }
        | CapabilitySpec::ArtifactRead { .. } => true,
        CapabilitySpec::FsWrite { .. }
        | CapabilitySpec::ProcessSpawn { .. }
        | CapabilitySpec::NetworkConnect { .. }
        | CapabilitySpec::SecretUse { .. }
        | CapabilitySpec::SessionAppend { .. } => false,
        CapabilitySpec::Delegate {
            delegatable,
            max_depth,
        } => {
            if *max_depth == 0 || delegatable.is_empty() {
                return false;
            }
            let Some(next_fuel) = fuel.checked_sub(1) else {
                return false;
            };
            delegatable
                .iter()
                .all(|inner| is_read_only_capability_bounded(inner, next_fuel))
        }
    }
}

/// Reason a spawn request was refused fail-closed by [`attenuate_rights_for_profile`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpawnDenial {
    /// The parent lacks [`MeshCap::SPAWN_WORKER`] authority.
    #[error("parent lacks `spawn-worker` capability")]
    MissingSpawnCapability,

    /// Spawning another generation would exceed the effective recursion depth cap.
    #[error("cannot spawn at depth {current_depth}; maximum depth is {max_depth}")]
    MaxDepthExceeded { current_depth: u8, max_depth: u8 },

    /// Spawning `target` would close a direct or indirect recursion cycle.
    #[error(
        "spawn cycle detected for `{target}`: {}",
        format_chain(.chain)
    )]
    CycleDetected {
        target: AgentProfileName,
        chain: Vec<AgentProfileName>,
    },

    /// `target` is not permitted by the parent's `allowed_spawn_targets`.
    #[error("profile `{target}` is not permitted by parent spawn policy")]
    TargetNotAllowed {
        target: AgentProfileName,
        allowed: SpawnTargets,
    },

    /// The requested profile is disabled in [`crate::profiles::AgentProfileRegistry`].
    #[error("profile `{0}` is disabled")]
    ProfileDisabled(AgentProfileName),

    /// The requested profile does not exist in [`crate::profiles::AgentProfileRegistry`].
    #[error("unknown profile `{0}`")]
    UnknownProfile(AgentProfileName),
}

fn format_chain(chain: &[AgentProfileName]) -> String {
    chain
        .iter()
        .map(AgentProfileName::as_str)
        .collect::<Vec<_>>()
        .join(" -> ")
}

/// Effective rights and recursion state of the parent session or agent requesting a child spawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentSpawnContext {
    /// Current nesting depth (`0` for the root session, `1` for direct children, etc.).
    pub current_depth: u8,
    /// Absolute maximum spawn depth ceiling permitted from the root (`0` disables spawning).
    pub max_spawn_depth: u8,
    /// Active ancestor profile chain leading to this parent (empty for the root session).
    pub ancestor_profiles: Vec<AgentProfileName>,
    /// Whether the parent itself is constrained to read-only execution.
    pub read_only: bool,
    /// Resource-scoped capabilities currently held by the parent (`G_parent`).
    pub granted_capabilities: Vec<CapabilitySpec>,
    /// Mesh capabilities currently held by the parent.
    pub granted_mesh_caps: MeshCap,
    /// Tool identifiers currently granted to the parent.
    pub granted_tools: BTreeSet<ToolName>,
    /// Skill identifiers currently granted to the parent.
    pub granted_skills: BTreeSet<SkillSelector>,
    /// Profiles this parent is permitted to spawn.
    pub allowed_spawn_targets: SpawnTargets,
}

impl ParentSpawnContext {
    /// Convenience constructor for a root session (`current_depth = 0`, empty ancestor chain).
    pub fn root(
        max_spawn_depth: u8,
        read_only: bool,
        granted_capabilities: Vec<CapabilitySpec>,
        granted_tools: BTreeSet<ToolName>,
    ) -> Self {
        Self {
            current_depth: 0,
            max_spawn_depth: max_spawn_depth.min(MAX_SPAWN_DEPTH_CAP),
            ancestor_profiles: Vec::new(),
            read_only,
            granted_capabilities,
            granted_mesh_caps: MeshCap::ALL,
            granted_tools,
            granted_skills: BTreeSet::new(),
            allowed_spawn_targets: SpawnTargets::Any,
        }
    }
}

/// Strictly attenuated rights granted to a newly spawned subagent (`G_subagent ⊆ G_parent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttenuatedSpawnRights {
    /// Profile being spawned.
    pub profile_name: AgentProfileName,
    /// Effective read-only status (`parent.read_only || profile.read_only`).
    pub read_only: bool,
    /// Attenuated resource-scoped capabilities (`⊆ parent.granted_capabilities`).
    pub capabilities: Vec<CapabilitySpec>,
    /// Attenuated mesh capabilities (`⊆ parent.granted_mesh_caps ∩ (MeshCap::worker() [| SPAWN_WORKER])`).
    pub mesh_caps: MeshCap,
    /// Effective tool allowlist (`⊆ parent.granted_tools`, strictly read-only if `read_only`).
    pub tools: BTreeSet<ToolName>,
    /// Tools declared by the profile that were stripped by parent bounds or `read_only`.
    pub stripped_tools: BTreeSet<ToolName>,
    /// Effective skills (`⊆ parent.granted_skills`).
    pub skills: BTreeSet<SkillSelector>,
    /// Spawn depth assigned to this child
    /// (`max(parent.current_depth, parent.ancestor_profiles.len()) + 1`).
    pub depth: u8,
    /// Effective absolute maximum spawn depth ceiling (`<= parent.max_spawn_depth`).
    pub max_spawn_depth: u8,
    /// Remaining generations this child may spawn (`max_spawn_depth - depth`).
    pub remaining_spawn_depth: u8,
    /// Effective child spawn targets (`⊆ parent.allowed_spawn_targets`; `None` if remaining == 0).
    pub allowed_spawn_targets: SpawnTargets,
    /// Updated ancestor chain including this child's profile name (for downstream cycle checks).
    pub ancestor_profiles: Vec<AgentProfileName>,
}

impl AttenuatedSpawnRights {
    /// Convert these attenuated child rights into a [`ParentSpawnContext`] for any nested spawns
    /// initiated by this child.
    pub fn to_child_context(&self) -> ParentSpawnContext {
        ParentSpawnContext {
            current_depth: self.depth,
            max_spawn_depth: self.max_spawn_depth,
            ancestor_profiles: self.ancestor_profiles.clone(),
            read_only: self.read_only,
            granted_capabilities: self.capabilities.clone(),
            granted_mesh_caps: self.mesh_caps,
            granted_tools: self.tools.clone(),
            granted_skills: self.skills.clone(),
            allowed_spawn_targets: self.allowed_spawn_targets.clone(),
        }
    }

    /// Verify the non-amplification invariant `G_subagent ⊆ G_parent` (`R13`).
    pub fn is_strictly_within(&self, parent: &ParentSpawnContext) -> bool {
        let parent_cap = parent.max_spawn_depth.min(MAX_SPAWN_DEPTH_CAP);
        let parent_effective_depth = parent
            .current_depth
            .max(u8::try_from(parent.ancestor_profiles.len()).unwrap_or(u8::MAX));
        if parent.read_only && !self.read_only {
            return false;
        }
        if !parent.granted_mesh_caps.contains(self.mesh_caps) {
            return false;
        }
        let max_worker_caps =
            if self.remaining_spawn_depth == 0 || self.allowed_spawn_targets.is_none() {
                MeshCap::worker()
            } else {
                MeshCap::worker().union(MeshCap::SPAWN_WORKER)
            };
        if !max_worker_caps.contains(self.mesh_caps) {
            return false;
        }
        if !self.tools.is_subset(&parent.granted_tools) {
            return false;
        }
        if !self.skills.is_subset(&parent.granted_skills) {
            return false;
        }
        if self.read_only {
            if !self.tools.iter().all(is_read_only_tool) {
                return false;
            }
            if !self.capabilities.iter().all(is_read_only_capability) {
                return false;
            }
        }
        if self.depth <= parent_effective_depth
            || self.ancestor_profiles.len() > usize::from(MAX_SPAWN_DEPTH_CAP)
            || usize::from(self.depth) < self.ancestor_profiles.len()
        {
            return false;
        }
        if self.max_spawn_depth > parent_cap {
            return false;
        }
        if self.remaining_spawn_depth != self.max_spawn_depth.saturating_sub(self.depth) {
            return false;
        }
        if self.remaining_spawn_depth == 0 || self.allowed_spawn_targets.is_none() {
            if self.mesh_caps.contains(MeshCap::SPAWN_WORKER) {
                return false;
            }
            if self
                .capabilities
                .iter()
                .any(|cap| matches!(cap, CapabilitySpec::Delegate { .. }))
            {
                return false;
            }
        }
        if !self
            .allowed_spawn_targets
            .is_subset_of(&parent.allowed_spawn_targets)
        {
            return false;
        }
        self.capabilities.iter().all(|child_cap| {
            if let CapabilitySpec::Delegate { max_depth, .. } = child_cap {
                if *max_depth == 0 || *max_depth > self.remaining_spawn_depth {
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
}

/// Compute strictly attenuated rights for spawning `profile` under `parent` (`R13`).
///
/// Enforces:
/// 1. Parent holds [`MeshCap::SPAWN_WORKER`].
/// 2. No direct or indirect profile recursion cycle in `ancestor_profiles`.
/// 3. `max(parent.current_depth, parent.ancestor_profiles.len()) < min(parent.max_spawn_depth, MAX_SPAWN_DEPTH_CAP)`.
/// 4. `parent.allowed_spawn_targets` permits `profile.name`.
/// 5. Monotonic `read_only = parent.read_only || profile.read_only`: when `true`, strips all
///    write/shell/network/secret/mutate [`CapabilitySpec`]s and non-read-only tools.
/// 6. Least-privilege mesh capabilities: starts from [`MeshCap::worker()`], adds
///    [`MeshCap::SPAWN_WORKER`] only when the child may spawn further, and intersects with
///    `parent.granted_mesh_caps` (never forwarding `admin-policy`, `route-relay`,
///    `expose-service`, or `invoke-tool`).
/// 7. Strict intersection of tools, skills, spawn targets, and spawn depth, including
///    decrementing top-level `CapabilitySpec::Delegate.max_depth` on every spawn hop.
pub fn attenuate_rights_for_profile(
    parent: &ParentSpawnContext,
    profile: &AgentProfile,
) -> Result<AttenuatedSpawnRights, SpawnDenial> {
    if !parent.granted_mesh_caps.contains(MeshCap::SPAWN_WORKER) {
        return Err(SpawnDenial::MissingSpawnCapability);
    }

    let parent_cap = parent.max_spawn_depth.min(MAX_SPAWN_DEPTH_CAP);
    let ancestor_depth = u8::try_from(parent.ancestor_profiles.len()).unwrap_or(u8::MAX);
    let effective_depth = parent.current_depth.max(ancestor_depth);
    if parent.ancestor_profiles.len() > usize::from(MAX_SPAWN_DEPTH_CAP) {
        return Err(SpawnDenial::MaxDepthExceeded {
            current_depth: effective_depth,
            max_depth: parent_cap,
        });
    }

    // Reject corrupted/cyclic ancestor chains as well as cycles introduced by `profile.name`.
    let mut seen_ancestors = BTreeSet::new();
    for ancestor in &parent.ancestor_profiles {
        if !seen_ancestors.insert(ancestor) {
            return Err(SpawnDenial::CycleDetected {
                target: ancestor.clone(),
                chain: parent.ancestor_profiles.clone(),
            });
        }
    }
    if seen_ancestors.contains(&profile.name) {
        let mut chain = parent.ancestor_profiles.clone();
        chain.push(profile.name.clone());
        return Err(SpawnDenial::CycleDetected {
            target: profile.name.clone(),
            chain,
        });
    }

    if effective_depth >= parent_cap {
        return Err(SpawnDenial::MaxDepthExceeded {
            current_depth: effective_depth,
            max_depth: parent_cap,
        });
    }

    if !parent.allowed_spawn_targets.allows(&profile.name) {
        return Err(SpawnDenial::TargetNotAllowed {
            target: profile.name.clone(),
            allowed: parent.allowed_spawn_targets.clone(),
        });
    }

    let child_depth = effective_depth
        .checked_add(1)
        .ok_or(SpawnDenial::MaxDepthExceeded {
            current_depth: effective_depth,
            max_depth: parent_cap,
        })?;
    let parent_remaining = parent_cap.saturating_sub(child_depth);
    let profile_budget = profile.max_spawn_depth.min(MAX_SPAWN_DEPTH_CAP);
    let remaining_spawn_depth = parent_remaining.min(profile_budget);
    let max_spawn_depth = child_depth.saturating_add(remaining_spawn_depth);

    let effective_read_only = parent.read_only || profile.read_only;

    let allowed_spawn_targets = if remaining_spawn_depth == 0 {
        SpawnTargets::None
    } else {
        parent
            .allowed_spawn_targets
            .intersect(&profile.allowed_spawn_targets)
    };
    let can_spawn_further = remaining_spawn_depth > 0 && !allowed_spawn_targets.is_none();

    let (tools, stripped_tools) = attenuate_tools(
        &parent.granted_tools,
        &profile.tool_allowlist,
        effective_read_only,
    );

    let capabilities = attenuate_capabilities(
        &parent.granted_capabilities,
        effective_read_only,
        can_spawn_further,
        remaining_spawn_depth,
        DelegateDepthMode::DecrementHop,
        usize::from(MAX_SPAWN_DEPTH_CAP),
    );

    let mesh_mask = if can_spawn_further {
        MeshCap::worker().union(MeshCap::SPAWN_WORKER)
    } else {
        MeshCap::worker()
    };
    let mesh_caps = parent.granted_mesh_caps.intersection(mesh_mask);

    let skills = profile.skill_allowlist.attenuate(&parent.granted_skills);

    let mut ancestor_profiles =
        Vec::with_capacity(parent.ancestor_profiles.len().saturating_add(1));
    ancestor_profiles.extend(parent.ancestor_profiles.iter().cloned());
    ancestor_profiles.push(profile.name.clone());

    Ok(AttenuatedSpawnRights {
        profile_name: profile.name.clone(),
        read_only: effective_read_only,
        capabilities,
        mesh_caps,
        tools,
        stripped_tools,
        skills,
        depth: child_depth,
        max_spawn_depth,
        remaining_spawn_depth,
        allowed_spawn_targets,
        ancestor_profiles,
    })
}

fn attenuate_tools(
    parent_tools: &BTreeSet<ToolName>,
    profile_allowlist: &ToolAllowlist,
    read_only: bool,
) -> (BTreeSet<ToolName>, BTreeSet<ToolName>) {
    let mut effective: BTreeSet<ToolName> = match profile_allowlist {
        ToolAllowlist::InheritParent => parent_tools.clone(),
        ToolAllowlist::AllowOnly { tools } => parent_tools.intersection(tools).cloned().collect(),
    };

    if read_only {
        effective.retain(is_read_only_tool);
    }

    let stripped = match profile_allowlist {
        ToolAllowlist::InheritParent => parent_tools.difference(&effective).cloned().collect(),
        ToolAllowlist::AllowOnly { tools } => tools.difference(&effective).cloned().collect(),
    };

    (effective, stripped)
}

#[derive(Clone, Copy)]
enum DelegateDepthMode {
    DecrementHop,
    PreserveNested,
}

#[derive(Clone, Copy)]
enum DelegateDepthCheck {
    StrictlyLess,
    AtMost,
}

fn attenuate_capabilities(
    parent_caps: &[CapabilitySpec],
    read_only: bool,
    can_spawn_further: bool,
    remaining_spawn_depth: u8,
    depth_mode: DelegateDepthMode,
    fuel: usize,
) -> Vec<CapabilitySpec> {
    let mut out = Vec::with_capacity(parent_caps.len());
    for cap in parent_caps {
        match cap {
            CapabilitySpec::FsRead { .. }
            | CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::ArtifactRead { .. } => out.push(cap.clone()),
            CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::ProcessSpawn { .. }
            | CapabilitySpec::NetworkConnect { .. }
            | CapabilitySpec::SecretUse { .. }
            | CapabilitySpec::SessionAppend { .. } => {
                if !read_only {
                    out.push(cap.clone());
                }
            }
            CapabilitySpec::Delegate {
                delegatable,
                max_depth,
            } => {
                if !can_spawn_further || *max_depth == 0 {
                    continue;
                }
                let Some(next_fuel) = fuel.checked_sub(1) else {
                    continue;
                };
                let effective_max_depth = match depth_mode {
                    DelegateDepthMode::DecrementHop => {
                        let Some(after_hop) = max_depth.checked_sub(1) else {
                            continue;
                        };
                        after_hop
                    }
                    DelegateDepthMode::PreserveNested => *max_depth,
                };
                let next_max_depth = effective_max_depth.min(remaining_spawn_depth);
                if next_max_depth == 0 {
                    continue;
                }
                let nested = attenuate_capabilities(
                    delegatable,
                    read_only,
                    next_max_depth > 1,
                    next_max_depth.saturating_sub(1),
                    DelegateDepthMode::PreserveNested,
                    next_fuel,
                );
                if !nested.is_empty() {
                    out.push(CapabilitySpec::Delegate {
                        delegatable: nested,
                        max_depth: next_max_depth,
                    });
                }
            }
        }
    }
    out
}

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
