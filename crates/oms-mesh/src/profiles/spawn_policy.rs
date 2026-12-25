//! Strictly attenuating subagent spawn policy (`RFC-0001` `R13`: `G_subagent ⊆ G_parent`).
//!
//! [`attenuate_rights_for_profile`] enforces that spawning a profile can only narrow
//! capabilities, tools, skills, mesh rights, spawn depth, and spawn targets, and fails closed on
//! recursion depth overflow, spawn cycles, or disallowed targets.
//!
//! This policy is enforced in Rust and verified by tests rather than proved by Verus in
//! `oms-mesh-kernel`, and is not yet wired into [`crate::channels::ChannelBus::spawn`] (tracked in
//! `Oh-My-Soup/oms-mesh#5`). When worker spawning adopts this policy, `TCB.md` should list it
//! under "What the runtime has to do".

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::{CapabilitySpec, SchedulingClass};
use thiserror::Error;

use crate::{
    caps::MeshCap,
    profiles::{
        AgentProfile, AgentProfileName, Allowlist, BoundedSet, MAX_SPAWN_DEPTH_CAP, SkillName,
        SpawnTargets, ToolAllowlist, ToolName,
    },
};

/// Returns `true` iff `cap` grants strictly read-only authority (or delegates only read-only or
/// empty capability sets).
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
            if *max_depth == 0 {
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

    /// The requested profile is disabled or failed to load in
    /// [`crate::profiles::AgentProfileRegistry`].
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
    /// Absolute maximum spawn depth ceiling permitted from the root (`0` disables spawning).
    pub max_spawn_depth: u8,
    /// Active ancestor profile chain leading to this parent (empty for the root session).
    ///
    /// Its length is the parent's current nesting depth.
    pub ancestor_profiles: Vec<AgentProfileName>,
    /// Whether the parent itself is constrained to read-only execution.
    pub read_only: bool,
    /// Resource-scoped capabilities currently held by the parent (`G_parent`).
    pub granted_capabilities: Vec<CapabilitySpec>,
    /// Mesh capabilities currently held by the parent.
    pub granted_mesh_caps: MeshCap,
    /// Tools currently granted to the parent paired with their declared [`SchedulingClass`].
    pub granted_tools: BTreeMap<ToolName, SchedulingClass>,
    /// Concrete skills currently granted to the parent.
    pub granted_skills: BTreeSet<SkillName>,
    /// Profiles this parent is permitted to spawn.
    pub allowed_spawn_targets: SpawnTargets,
}

impl ParentSpawnContext {
    /// Convenience constructor for a root session (empty ancestor chain, depth `0`).
    pub fn root(
        max_spawn_depth: u8,
        read_only: bool,
        granted_capabilities: Vec<CapabilitySpec>,
        granted_tools: BTreeMap<ToolName, SchedulingClass>,
    ) -> Self {
        Self {
            max_spawn_depth: max_spawn_depth.min(MAX_SPAWN_DEPTH_CAP),
            ancestor_profiles: Vec::new(),
            read_only,
            granted_capabilities,
            granted_mesh_caps: MeshCap::ALL,
            granted_tools,
            granted_skills: BTreeSet::new(),
            allowed_spawn_targets: SpawnTargets::All,
        }
    }

    /// Current nesting depth of this parent (`ancestor_profiles.len()`, saturated to `u8::MAX`).
    pub fn depth(&self) -> u8 {
        u8::try_from(self.ancestor_profiles.len()).unwrap_or(u8::MAX)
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
    /// Effective tool allowlist (`⊆ parent.granted_tools`, `SchedulingClass::Read` only if
    /// `read_only`).
    pub tools: BTreeMap<ToolName, SchedulingClass>,
    /// Tools declared by the profile that were stripped by parent bounds or `read_only`.
    pub stripped_tools: BTreeSet<ToolName>,
    /// Effective concrete skills (`⊆ parent.granted_skills`).
    pub skills: BTreeSet<SkillName>,
    /// Effective absolute maximum spawn depth ceiling (`<= parent.max_spawn_depth`).
    pub max_spawn_depth: u8,
    /// Effective child spawn targets (`⊆ parent.allowed_spawn_targets`; empty if cannot spawn).
    pub allowed_spawn_targets: SpawnTargets,
    /// Updated ancestor chain including this child's profile name (for downstream cycle checks).
    pub ancestor_profiles: Vec<AgentProfileName>,
}

impl AttenuatedSpawnRights {
    /// Nesting depth assigned to this child (`ancestor_profiles.len()`).
    pub fn depth(&self) -> u8 {
        u8::try_from(self.ancestor_profiles.len()).unwrap_or(u8::MAX)
    }

    /// Remaining generations this child may spawn (`max_spawn_depth - depth`).
    pub fn remaining_spawn_depth(&self) -> u8 {
        self.max_spawn_depth.saturating_sub(self.depth())
    }

    /// Convert these attenuated child rights into a [`ParentSpawnContext`] for any nested spawns
    /// initiated by this child.
    pub fn to_child_context(&self) -> ParentSpawnContext {
        ParentSpawnContext {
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
}

/// Compute strictly attenuated rights for spawning `profile` under `parent` (`R13`).
///
/// Enforces:
/// 1. Parent holds [`MeshCap::SPAWN_WORKER`].
/// 2. No direct or indirect profile recursion cycle in `ancestor_profiles`.
/// 3. `parent.depth() < min(parent.max_spawn_depth, MAX_SPAWN_DEPTH_CAP)`.
/// 4. `parent.allowed_spawn_targets` permits `profile.name`.
/// 5. Monotonic `read_only = parent.read_only || profile.read_only`: when `true`, retains only
///    tools with [`SchedulingClass::Read`] and strips all write, exec, network, secret, and
///    session-append capabilities.
/// 6. Tool-driven capability narrowing: strips `ProcessSpawn` when no retained tool has
///    [`SchedulingClass::Exec`], strips `FsWrite`/`SessionAppend` when no retained tool has
///    `Write` or `Exec`, and strips `NetworkConnect`/`SecretUse` when no tools remain.
/// 7. Delegation consistency: preserves empty `CapabilitySpec::Delegate` capabilities (as
///    required by `SwarmTool` to start a subagent), decrements `Delegate.max_depth` on each hop,
///    and grants [`MeshCap::SPAWN_WORKER`] (and non-zero remaining depth / spawn targets) only
///    when the child actually retains a `Delegate` capability.
/// 8. Least-privilege mesh capabilities: starts from [`MeshCap::worker()`], adds
///    [`MeshCap::SPAWN_WORKER`] only when the child may spawn further, and intersects with
///    `parent.granted_mesh_caps` (never forwarding `admin-policy`, `route-relay`,
///    `expose-service`, or `invoke-tool`).
pub fn attenuate_rights_for_profile(
    parent: &ParentSpawnContext,
    profile: &AgentProfile,
) -> Result<AttenuatedSpawnRights, SpawnDenial> {
    if !parent.granted_mesh_caps.contains(MeshCap::SPAWN_WORKER) {
        return Err(SpawnDenial::MissingSpawnCapability);
    }

    let parent_cap = parent.max_spawn_depth.min(MAX_SPAWN_DEPTH_CAP);
    let effective_depth = parent.depth();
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
    let profile_budget = profile.max_generations_below.min(MAX_SPAWN_DEPTH_CAP);
    let budget_remaining = parent_remaining.min(profile_budget);

    let effective_read_only = parent.read_only || profile.read_only;

    let candidate_targets = if budget_remaining == 0 {
        SpawnTargets::none()
    } else {
        spawnable_targets(parent, profile)
    };
    let budget_allows_spawn = budget_remaining > 0 && !candidate_targets.is_empty();

    let (tools, stripped_tools) = attenuate_tools(
        &parent.granted_tools,
        &profile.tool_allowlist,
        effective_read_only,
    );

    let cap_policy = CapabilityAttenuation {
        allow_write: !effective_read_only
            && tools
                .values()
                .any(|class| matches!(class, SchedulingClass::Write | SchedulingClass::Exec)),
        allow_exec: !effective_read_only
            && tools.values().any(|class| *class == SchedulingClass::Exec),
        allow_network_or_secret: !effective_read_only && !tools.is_empty(),
    };

    let capabilities = attenuate_capabilities(
        &parent.granted_capabilities,
        cap_policy,
        budget_allows_spawn,
        budget_remaining,
        DelegateDepthMode::DecrementHop,
        usize::from(MAX_SPAWN_DEPTH_CAP),
    );

    let delegate_depth = max_delegate_depth(&capabilities);
    let effective_remaining = budget_remaining.min(delegate_depth);
    let can_spawn_further = effective_remaining > 0 && !candidate_targets.is_empty();
    let allowed_spawn_targets = if can_spawn_further {
        candidate_targets
    } else {
        SpawnTargets::none()
    };
    let max_spawn_depth = child_depth.saturating_add(if can_spawn_further {
        effective_remaining
    } else {
        0
    });

    let mesh_mask = if can_spawn_further {
        MeshCap::worker().union(MeshCap::SPAWN_WORKER)
    } else {
        MeshCap::worker()
    };
    let mesh_caps = parent.granted_mesh_caps.intersection(mesh_mask);

    let skills = profile
        .skill_allowlist
        .attenuate_skills(&parent.granted_skills);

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
        max_spawn_depth,
        allowed_spawn_targets,
        ancestor_profiles,
    })
}

/// Targets that both `parent` and `profile` allow, without those that are always refused because
/// they close a cycle. A list of only those must not look like a right to spawn.
fn spawnable_targets(parent: &ParentSpawnContext, profile: &AgentProfile) -> SpawnTargets {
    match parent
        .allowed_spawn_targets
        .intersect(&profile.allowed_spawn_targets)
    {
        Allowlist::All => Allowlist::All,
        Allowlist::Only(names) => {
            let spawnable = names
                .iter()
                .filter(|name| **name != profile.name && !parent.ancestor_profiles.contains(name))
                .cloned()
                .collect();
            Allowlist::Only(BoundedSet::from_trusted_set(spawnable))
        }
    }
}

fn attenuate_tools(
    parent_tools: &BTreeMap<ToolName, SchedulingClass>,
    profile_allowlist: &ToolAllowlist,
    read_only: bool,
) -> (BTreeMap<ToolName, SchedulingClass>, BTreeSet<ToolName>) {
    let mut effective: BTreeMap<ToolName, SchedulingClass> = match profile_allowlist {
        Allowlist::All => parent_tools.clone(),
        Allowlist::Only(tools) => parent_tools
            .iter()
            .filter(|(name, _)| tools.contains(name))
            .map(|(name, class)| (name.clone(), *class))
            .collect(),
    };

    if read_only {
        effective.retain(|_, class| *class == SchedulingClass::Read);
    }

    let stripped = match profile_allowlist {
        Allowlist::All => parent_tools
            .keys()
            .filter(|name| !effective.contains_key(*name))
            .cloned()
            .collect(),
        Allowlist::Only(tools) => tools
            .iter()
            .filter(|name| !effective.contains_key(*name))
            .cloned()
            .collect(),
    };

    (effective, stripped)
}

#[derive(Clone, Copy)]
struct CapabilityAttenuation {
    allow_write: bool,
    allow_exec: bool,
    allow_network_or_secret: bool,
}

#[derive(Clone, Copy)]
enum DelegateDepthMode {
    DecrementHop,
    PreserveNested,
}

fn attenuate_capabilities(
    parent_caps: &[CapabilitySpec],
    policy: CapabilityAttenuation,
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
            CapabilitySpec::FsWrite { .. } | CapabilitySpec::SessionAppend { .. } => {
                if policy.allow_write {
                    out.push(cap.clone());
                }
            }
            CapabilitySpec::ProcessSpawn { .. } => {
                if policy.allow_exec {
                    out.push(cap.clone());
                }
            }
            CapabilitySpec::NetworkConnect { .. } | CapabilitySpec::SecretUse { .. } => {
                if policy.allow_network_or_secret {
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
                    policy,
                    next_max_depth > 1,
                    next_max_depth.saturating_sub(1),
                    DelegateDepthMode::PreserveNested,
                    next_fuel,
                );
                out.push(CapabilitySpec::Delegate {
                    delegatable: nested,
                    max_depth: next_max_depth,
                });
            }
        }
    }
    out
}

fn max_delegate_depth(caps: &[CapabilitySpec]) -> u8 {
    caps.iter()
        .filter_map(|cap| match cap {
            CapabilitySpec::Delegate { max_depth, .. } => Some(*max_depth),
            CapabilitySpec::FsRead { .. }
            | CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::ProcessSpawn { .. }
            | CapabilitySpec::NetworkConnect { .. }
            | CapabilitySpec::SecretUse { .. }
            | CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::ArtifactRead { .. } => None,
        })
        .max()
        .unwrap_or(0)
}
