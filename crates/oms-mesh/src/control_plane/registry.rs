//! What the control plane remembers: nodes, invitations and the policy.

use std::{collections::BTreeMap, fs, io::ErrorKind, path::Path};

use oms_mesh_kernel::{FenceState, MeshKernelError, next_sequence};
use oms_platform_user::private;
use serde::{Deserialize, Serialize};

use super::{
    AdminCommand, AdminReply, ControlPlaneStatus, Grant, InviteOptions, MAX_INVITE_LIFETIME_MS,
    NodeEntry, OpenInvitation,
};
use crate::{
    address::{NodeName, NodeRef, serde_as_text},
    error::MeshError,
    identity::{NodeId, decode_hex},
    invite::{Invite, InviteId},
    policy::{
        MAX_NODES, MAX_POLICY_RULES, NumberedRule, PolicyRule, PolicySnapshot, Revocation,
        SubjectPattern,
    },
};

/// The version of the file format.
const FORMAT: u32 = 1;
/// Most invitations that nobody has used yet.
const MAX_INVITES: usize = 256;
/// Most grants in one invitation.
const MAX_GRANTS: usize = 32;

/// The digest of the secret of an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SecretDigest([u8; 32]);

impl std::fmt::Display for SecretDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl std::str::FromStr for SecretDigest {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        decode_hex("digest", text).map(Self)
    }
}

serde_as_text!(SecretDigest);

/// Whose rights a command uses.
#[derive(Debug)]
pub(super) struct Author {
    /// The node that the control plane gave the credential to.
    pub(super) node: NodeId,
    /// Everybody to whom the credential was passed on.
    pub(super) holders: Vec<NodeId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingInvite {
    digest: SecretDigest,
    issuer: NodeId,
    /// Everybody to whom the issuer had passed on the right to invite.
    holders: Vec<NodeId>,
    expires_at_ms: u64,
    name: Option<NodeName>,
    grants: Vec<Grant>,
}

impl PendingInvite {
    /// Whether a node had a part in the invitation, so that it ends with the rights of the node.
    fn involves(&self, node: NodeId) -> bool {
        self.issuer == node || self.holders.contains(&node)
    }
}

/// The state of the control plane. Each method either succeeds or leaves a value that has to be
/// thrown away.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registry {
    format: u32,
    policy: PolicySnapshot,
    last_rule: u64,
    nodes: BTreeMap<NodeId, NodeEntry>,
    invites: BTreeMap<InviteId, PendingInvite>,
}

impl Default for Registry {
    fn default() -> Self {
        let fence = FenceState::new();
        Self {
            format: FORMAT,
            policy: PolicySnapshot {
                revision: 1,
                policy_epoch: fence.policy_epoch,
                revocation_epoch: fence.issue_epoch,
                rules: Vec::new(),
                revocations: Vec::new(),
            },
            last_rule: 0,
            nodes: BTreeMap::new(),
            invites: BTreeMap::new(),
        }
    }
}

impl Registry {
    /// Reads the file, or starts empty if there is none.
    pub(super) fn load(path: &Path) -> Result<Self, MeshError> {
        let json = match fs::read(path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            read => read?,
        };
        private::check_owner_only(path)?;
        let registry: Self = serde_json::from_slice(&json)
            .map_err(|error| MeshError::malformed("control plane state", &error))?;
        if registry.format != FORMAT {
            return Err(MeshError::invalid(
                "control plane state",
                format!("version {} of its format is not supported", registry.format),
            ));
        }
        Ok(registry)
    }

    pub(super) fn save(&self, path: &Path) -> Result<(), MeshError> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|error| MeshError::malformed("control plane state", &error))?;
        private::replace_file(path, &json)?;
        Ok(())
    }

    pub(super) fn policy(&self) -> &PolicySnapshot {
        &self.policy
    }

    pub(super) fn node(&self, node: &NodeId) -> Option<&NodeEntry> {
        self.nodes.get(node)
    }

    pub(super) fn status(&self, now_ms: u64) -> ControlPlaneStatus {
        let invitations = self
            .invites
            .iter()
            .filter(|(_, invite)| invite.expires_at_ms > now_ms)
            .map(|(id, invite)| OpenInvitation {
                id: *id,
                issuer: invite.issuer,
                expires_at_ms: invite.expires_at_ms,
                name: invite.name.clone(),
            })
            .collect();
        ControlPlaneStatus {
            policy: self.policy.clone(),
            nodes: self.nodes.values().cloned().collect(),
            invitations,
        }
    }

    /// Carries out a command that `author` is allowed to give.
    pub(super) fn execute(
        &mut self,
        control_plane: NodeId,
        author: Author,
        command: AdminCommand,
        now_ms: u64,
    ) -> Result<AdminReply, MeshError> {
        Ok(match command {
            AdminCommand::AddRule(rule) => AdminReply::RuleAdded(self.add_rule(rule)?),
            AdminCommand::RemoveRule(id) => {
                self.remove_rule(id)?;
                AdminReply::Done
            }
            AdminCommand::RevokeNode(node) => AdminReply::Revoked(self.revoke_node(&node)?),
            AdminCommand::RevokeCredentials(node) => {
                AdminReply::Revoked(self.revoke_credentials(&node)?)
            }
            AdminCommand::BumpPolicyEpoch => AdminReply::PolicyEpoch(self.bump_policy_epoch()?),
            AdminCommand::Invite(options) => {
                AdminReply::Invited(self.invite(control_plane, author, options, now_ms)?)
            }
            AdminCommand::WithdrawInvite(id) => {
                self.withdraw_invite(id)?;
                AdminReply::Done
            }
            AdminCommand::RegisterNode { node, name } => {
                self.register(node, name, author.node, now_ms)?;
                AdminReply::Done
            }
            AdminCommand::Status => AdminReply::Status(self.status(now_ms)),
        })
    }

    fn next_revision(&mut self) -> Result<(), MeshError> {
        self.policy.revision =
            next_sequence(self.policy.revision).map_err(MeshError::Credential)?;
        Ok(())
    }

    pub(super) fn add_rule(&mut self, rule: PolicyRule) -> Result<u64, MeshError> {
        if rule.caps.is_empty() {
            return Err(MeshError::invalid("rule", "it names no capability"));
        }
        if self.policy.rules.len() >= MAX_POLICY_RULES {
            return Err(MeshError::LimitReached {
                what: "policy rules",
                limit: MAX_POLICY_RULES,
            });
        }
        self.last_rule = next_sequence(self.last_rule).map_err(MeshError::Credential)?;
        self.policy.rules.push(NumberedRule {
            id: self.last_rule,
            rule,
        });
        self.next_revision()?;
        Ok(self.last_rule)
    }

    pub(super) fn remove_rule(&mut self, id: u64) -> Result<(), MeshError> {
        let index = self
            .policy
            .rules
            .iter()
            .position(|entry| entry.id == id)
            .ok_or_else(|| MeshError::not_found("rule", &id))?;
        self.policy.rules.remove(index);
        self.next_revision()
    }

    /// Changes the epochs and revocations with the verified rules, which never take one back.
    fn change_fence<T>(
        &mut self,
        change: impl FnOnce(&mut FenceState) -> Result<T, MeshKernelError>,
    ) -> Result<T, MeshError> {
        let mut fence = self.policy.kernel_fence();
        let result = change(&mut fence).map_err(MeshError::Credential)?;
        self.policy.policy_epoch = fence.policy_epoch;
        self.policy.revocation_epoch = fence.issue_epoch;
        self.policy.revocations = fence
            .fences
            .iter()
            .map(|entry| Revocation {
                node: NodeId::from_principal(entry.principal),
                revoked_through: entry.revoked_through,
            })
            .collect();
        self.next_revision()?;
        Ok(result)
    }

    pub(super) fn bump_policy_epoch(&mut self) -> Result<u64, MeshError> {
        self.change_fence(FenceState::raise_policy_epoch)
    }

    fn find(&mut self, node: &NodeRef) -> Result<&mut NodeEntry, MeshError> {
        let found = match node {
            NodeRef::Id(id) => self.nodes.get_mut(id),
            // The name of a revoked node can belong to a new one.
            NodeRef::Name(name) => self
                .nodes
                .values_mut()
                .filter(|entry| entry.name == *name)
                .min_by_key(|entry| entry.is_revoked),
        };
        found.ok_or_else(|| MeshError::not_found("node", node))
    }

    pub(super) fn revoke_node(&mut self, node: &NodeRef) -> Result<NodeEntry, MeshError> {
        let entry = self.find(node)?;
        entry.is_revoked = true;
        let entry = entry.clone();
        let principal = entry.node.principal();
        self.change_fence(|fence| {
            fence.revoke_forever(principal);
            Ok(())
        })?;
        self.invites
            .retain(|_, invite| !invite.involves(entry.node));
        Ok(entry)
    }

    pub(super) fn revoke_credentials(&mut self, node: &NodeRef) -> Result<NodeEntry, MeshError> {
        let entry = self.find(node)?.clone();
        let principal = entry.node.principal();
        self.change_fence(|fence| fence.revoke_issued(principal))?;
        self.invites
            .retain(|_, invite| !invite.involves(entry.node));
        Ok(entry)
    }

    /// Creates an invitation and keeps only the digest of its secret.
    pub(super) fn invite(
        &mut self,
        control_plane: NodeId,
        author: Author,
        options: InviteOptions,
        now_ms: u64,
    ) -> Result<Invite, MeshError> {
        self.invites
            .retain(|_, invite| invite.expires_at_ms > now_ms);
        if self.invites.len() >= MAX_INVITES {
            return Err(MeshError::LimitReached {
                what: "open invitations",
                limit: MAX_INVITES,
            });
        }
        if options.grants.len() > MAX_GRANTS {
            return Err(MeshError::LimitReached {
                what: "grants of an invitation",
                limit: MAX_GRANTS,
            });
        }
        if options.grants.iter().any(|grant| grant.caps.is_empty()) {
            return Err(MeshError::invalid("grant", "it names no capability"));
        }
        if options.lifetime_ms > MAX_INVITE_LIFETIME_MS {
            return Err(MeshError::TooLarge {
                what: "invitation lifetime",
                size: usize::try_from(options.lifetime_ms).unwrap_or(usize::MAX),
                limit: usize::try_from(MAX_INVITE_LIFETIME_MS).unwrap_or(usize::MAX),
            });
        }
        if let Some(name) = &options.name {
            self.check_free(name)?;
        }
        let expires_at_ms = now_ms
            .checked_add(options.lifetime_ms)
            .ok_or_else(|| MeshError::invalid("lifetime", "it is too long"))?;
        let invite = Invite::new(control_plane)?;
        self.invites.insert(
            invite.id,
            PendingInvite {
                digest: SecretDigest(invite.secret.digest()),
                issuer: author.node,
                holders: author.holders,
                expires_at_ms,
                name: options.name,
                grants: options.grants,
            },
        );
        Ok(invite)
    }

    fn withdraw_invite(&mut self, id: InviteId) -> Result<(), MeshError> {
        self.invites
            .remove(&id)
            .map(|_| ())
            .ok_or_else(|| MeshError::not_found("invitation", &id))
    }

    fn check_free(&self, name: &NodeName) -> Result<(), MeshError> {
        let is_taken = self
            .nodes
            .values()
            .any(|entry| entry.name == *name && !entry.is_revoked);
        if is_taken {
            return Err(MeshError::AlreadyExists {
                what: "node",
                name: name.to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn register(
        &mut self,
        node: NodeId,
        name: NodeName,
        registered_by: NodeId,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        if self.nodes.contains_key(&node) {
            return Err(MeshError::AlreadyExists {
                what: "node",
                name: node.to_string(),
            });
        }
        self.check_free(&name)?;
        if self.nodes.len() >= MAX_NODES {
            return Err(MeshError::LimitReached {
                what: "nodes",
                limit: MAX_NODES,
            });
        }
        self.nodes.insert(
            node,
            NodeEntry {
                node,
                name,
                registered_at_ms: now_ms,
                registered_by,
                is_revoked: false,
            },
        );
        Ok(())
    }

    /// Lets a node in that is not registered yet, and uses up its invitation.
    pub(super) fn join(
        &mut self,
        node: NodeId,
        name: Option<NodeName>,
        invite: Option<(InviteId, [u8; 32])>,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        if self.nodes.contains_key(&node) {
            return Ok(());
        }
        let refused = |reason: &str| MeshError::EnrollmentRefused(reason.to_owned());
        let (id, digest) =
            invite.ok_or_else(|| refused("this node is not registered and has no invitation"))?;
        let pending = self
            .invites
            .get(&id)
            .filter(|pending| pending.digest == SecretDigest(digest))
            .ok_or_else(|| refused("the invitation is unknown or was used already"))?;
        if pending.expires_at_ms <= now_ms {
            return Err(refused("the invitation has expired"));
        }
        let name = match pending.name.clone().or(name) {
            Some(name) => name,
            None => format!("node-{}", node.short()).parse()?,
        };
        let (grants, issuer) = (pending.grants.clone(), pending.issuer);
        self.register(node, name, issuer, now_ms)?;
        self.invites.remove(&id);
        for grant in grants {
            let subject = SubjectPattern::Node(node);
            self.add_rule(PolicyRule::allow(subject, grant.target, grant.caps))?;
        }
        Ok(())
    }
}
