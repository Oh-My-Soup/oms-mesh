//! What a member may do. This depends on whose credential it acts with.

use std::sync::Arc;

use oms_mesh_kernel::{DelegationHop, RootGrant, scope_within};

use super::{BusState, LocalMember, MemberCredential, MemberKey};
use crate::{
    address::{ChannelName, MemberAddress, MemberId, NodeName},
    caps::MeshCap,
    channels::{BusMessage, Destination, message::same_name},
    error::MeshError,
    identity::{MeshIdentity, NodeId, PublicKey},
    policy::{Access, SharedPolicy, Target},
    roster::{ChannelRecord, MemberRecord},
    runtime::lock,
    token::{Attenuation, MeshToken, VerifiedToken},
};

/// The credential and local spawn ancestry captured atomically for a member.
#[derive(Debug, Clone)]
pub(crate) struct MemberAuthority {
    pub(crate) credential: Option<Arc<OwnCredential>>,
    /// Members of this node in the member's immutable spawn chain (not including the member itself).
    pub(crate) local_ancestors: Vec<MemberId>,
}

impl MemberAuthority {
    /// Returns `[actor]` followed by all distinct local ancestors, for stamping `delegators` on a
    /// delegation hop signed by this node.
    pub(crate) fn delegators(&self, actor: &MemberId) -> Vec<MemberId> {
        let mut delegators = Vec::with_capacity(self.local_ancestors.len().saturating_add(1));
        delegators.push(actor.clone());
        for ancestor in &self.local_ancestors {
            if !delegators
                .iter()
                .any(|existing| same_name(existing, ancestor))
            {
                delegators.push(ancestor.clone());
            }
        }
        delegators
    }
}

/// The credential of a member, with signatures that have been checked.
#[derive(Debug)]
pub(crate) struct OwnCredential {
    pub(crate) token: MeshToken,
    /// The key of the member, or `None` if the credential was made out to its node.
    pub(crate) identity: Option<MeshIdentity>,
    verified: VerifiedToken,
}

impl OwnCredential {
    /// Checks that a member of this node can act with a credential.
    pub(in crate::channels) fn verify(
        credential: MemberCredential,
        member: &MemberAddress,
        trust_root: &PublicKey,
    ) -> Result<Self, MeshError> {
        let MemberCredential { token, identity } = credential;
        let verified = token.verify(trust_root)?;
        let holder = identity.as_ref().map_or(member.node, MeshIdentity::node_id);
        if verified.holder() != holder || !verified.speaks_for(member) {
            return Err(MeshError::invalid(
                "credential",
                format!("its holder may not speak for `{}`", member.member),
            ));
        }
        Ok(Self {
            token,
            identity,
            verified,
        })
    }

    /// What a worker gets that the member starts on the same node: the same rights. The worker has
    /// no key, so it uses that of the node.
    pub(in crate::channels) fn for_worker(
        &self,
        node: NodeId,
    ) -> Result<MemberCredential, MeshError> {
        let token = match &self.identity {
            None => self.token.clone(),
            Some(identity) => self.token.attenuate(
                identity,
                Attenuation {
                    delegate: node,
                    agent: None,
                    caps: self.token.caps(),
                    scope: self.token.scope().to_vec(),
                    not_after_ms: self.token.not_after_ms(),
                },
            )?,
        };
        Ok(MemberCredential {
            token,
            identity: None,
        })
    }

    /// Whether `renewed` is a valid non-widening replacement for this credential: same root
    /// subject and holder, no capability, scope, or remaining delegation-hop budget widening,
    /// bound task preserved, and every `(signer, delegator)`, `(signer, agent)`, and intermediate
    /// delegate in `self` remains present in `renewed`.
    fn can_be_renewed_by(&self, renewed: &Self) -> bool {
        let (old_root, old_hops) = self.verified.kernel();
        let (new_root, new_hops) = renewed.verified.kernel();
        if old_root.subject != new_root.subject
            || self.verified.holder() != renewed.verified.holder()
            || self.identity.is_some()
            || renewed.identity.is_some()
        {
            return false;
        }
        let (Some(old_remaining_hops), Some(new_remaining_hops)) = (
            remaining_delegation_hops(old_root, old_hops),
            remaining_delegation_hops(new_root, new_hops),
        ) else {
            return false;
        };
        if new_remaining_hops > old_remaining_hops {
            return false;
        }
        let old_caps = old_hops.last().map_or(old_root.caps, |hop| hop.caps);
        let new_caps = new_hops.last().map_or(new_root.caps, |hop| hop.caps);
        if !new_caps.subset_of(old_caps) {
            return false;
        }
        let old_scope = old_hops
            .last()
            .map_or(old_root.scope.as_slice(), |hop| hop.scope.as_slice());
        let new_scope = new_hops
            .last()
            .map_or(new_root.scope.as_slice(), |hop| hop.scope.as_slice());
        if !scope_within(new_scope, old_scope) {
            return false;
        }
        let old_task = old_hops.last().and_then(|hop| hop.task.as_ref());
        let new_task = new_hops.last().and_then(|hop| hop.task.as_ref());
        if old_task.is_some() && new_task != old_task {
            return false;
        }
        let keeps_participants = old_hops.iter().all(|old_hop| {
            old_hop.delegate == new_root.subject
                || new_hops
                    .iter()
                    .any(|new_hop| new_hop.delegate == old_hop.delegate)
        });
        let keeps_delegators = old_hops.iter().all(|old_hop| {
            old_hop.delegators.iter().all(|delegator| {
                new_hops.iter().any(|new_hop| {
                    new_hop.signer == old_hop.signer && new_hop.delegators.contains(delegator)
                })
            })
        });
        let keeps_agents = old_hops.iter().all(|old_hop| {
            old_hop.agent.as_ref().is_none_or(|agent| {
                new_hops.iter().any(|new_hop| {
                    new_hop.signer == old_hop.signer && new_hop.agent.as_ref() == Some(agent)
                })
            })
        });
        keeps_participants && keeps_delegators && keeps_agents
    }
}

/// Remaining cross-principal or agent-bound delegation hops allowed by `root.max_hops`, matching
/// `oms_mesh_kernel::chain`'s hop counting semantics (pure same-principal hops with
/// `signer == delegate && agent.is_none()` do not consume `max_hops`). Returns `None` if `hops`
/// already exceeds `root.max_hops`.
fn remaining_delegation_hops(root: &RootGrant, hops: &[DelegationHop]) -> Option<usize> {
    let counted = hops
        .iter()
        .filter(|hop| !(hop.signer == hop.delegate && hop.agent.is_none()))
        .count();
    root.max_hops.checked_sub(counted)
}

impl BusState {
    /// Sets the policy that decides about members with a credential of their own.
    pub(in crate::channels) fn set_policy(&mut self, policy: SharedPolicy) {
        self.policy = Some(policy);
    }

    /// The key that credentials have to be signed with.
    pub(in crate::channels) fn trust_root(&self) -> Result<PublicKey, MeshError> {
        let policy = self.policy.as_ref().ok_or(MeshError::NotConnected)?;
        Ok(*lock(policy).trust_root())
    }

    pub(in crate::channels) fn credential(&self, id: &MemberId) -> Option<Arc<OwnCredential>> {
        self.members.get(id)?.live.as_ref()?.credential.clone()
    }

    /// The own credential of a specific live member generation, or `None` if that generation has
    /// ended or uses the credential of this node.
    pub(in crate::channels) fn credential_of_key(
        &self,
        key: &MemberKey,
    ) -> Option<Arc<OwnCredential>> {
        self.is_current(key)
            .then(|| self.credential(&key.id))
            .flatten()
    }

    /// Atomically captures the live member's credential and local spawn ancestry. Fails with
    /// [`MeshError::NotRunning`] if the member has ended.
    pub(in crate::channels) fn authority_of(
        &self,
        key: &MemberKey,
    ) -> Result<MemberAuthority, MeshError> {
        self.ensure_current(key)?;
        Ok(MemberAuthority {
            credential: self.credential(&key.id),
            local_ancestors: self.local_ancestors(&key.id),
        })
    }

    /// The authority to use when sending an automatic reply: the member's live credential (so a
    /// renewal is picked up) while it still runs, or the authority captured when the reply was
    /// created once it has ended.
    pub(super) fn authority_for_reply(
        &self,
        key: &MemberKey,
        captured: &MemberAuthority,
    ) -> MemberAuthority {
        if self.is_current(key) {
            MemberAuthority {
                credential: self.credential(&key.id),
                local_ancestors: self.local_ancestors(&key.id),
            }
        } else {
            captured.clone()
        }
    }

    /// Replaces the credential of a member that another node has started, and that of the live
    /// local descendants which the member has started here in turn. Returns all of them with their
    /// live generations.
    pub(in crate::channels) fn renew_credential(
        &mut self,
        id: &MemberId,
        expected_starter: Option<&MemberAddress>,
        renewed: &Arc<OwnCredential>,
    ) -> Result<Vec<MemberKey>, MeshError> {
        let target_key = self.key(id)?;
        if let Some(expected) = expected_starter {
            if self.record(id)?.spawned_by.as_ref() != Some(expected) {
                return Err(MeshError::NotItsWorker {
                    member: expected.to_string(),
                    target: id.to_string(),
                });
            }
        }
        let old = self
            .credential(id)
            .filter(|old| old.token.grant().subject == renewed.token.grant().subject)
            // It belongs to this node or to a third one, whose rights nobody else may replace.
            .ok_or_else(|| {
                MeshError::invalid(
                    "credential",
                    format!("`{id}` was not started by the node that sends it"),
                )
            })?;
        if !old.can_be_renewed_by(renewed) {
            return Err(MeshError::invalid(
                "credential",
                format!(
                    "the renewed credential for `{id}` widens its rights or drops delegation restrictions"
                ),
            ));
        }
        let mut members = Vec::new();
        for (member_id, member) in &mut self.members {
            let is_target_or_descendant =
                member_id == id || member.ancestry.local_controllers.contains(&target_key);
            if !is_target_or_descendant {
                continue;
            }
            let Some(live) = member.live.as_mut() else {
                continue;
            };
            if let Some(own) = live
                .credential
                .as_mut()
                .filter(|own| own.token == old.token)
            {
                *own = Arc::clone(renewed);
                members.push(MemberKey {
                    id: member_id.clone(),
                    generation: live.generation,
                });
            }
        }
        Ok(members)
    }

    /// Fails unless a member runs and has all of these capabilities.
    pub(in crate::channels) fn require(
        &self,
        id: &MemberId,
        caps: MeshCap,
    ) -> Result<(), MeshError> {
        self.capable(id, caps).map(|_| ())
    }

    /// Atomically checks that a live member has all of `caps` and returns its authority (own
    /// credential and local spawn ancestry), avoiding TOCTOU fallback if the member ends right
    /// afterward.
    pub(in crate::channels) fn require_authority(
        &self,
        id: &MemberId,
        caps: MeshCap,
    ) -> Result<MemberAuthority, MeshError> {
        let own = self.capable(id, caps)?.cloned();
        Ok(MemberAuthority {
            credential: own,
            local_ancestors: self.local_ancestors(id),
        })
    }

    /// Fails with [`MeshError::Refused`] if any explicit deny rule in the local policy denies `caps`
    /// on `target` to `id` or to any of its local spawn ancestors.
    pub(super) fn check_not_denied(
        &self,
        id: &MemberId,
        ancestors: &[MemberId],
        target: &Target,
        caps: MeshCap,
    ) -> Result<(), MeshError> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        let policy = lock(policy);
        policy.check_not_denied(self.node, id, target, caps)?;
        for ancestor in ancestors {
            policy.check_not_denied(self.node, ancestor, target, caps)?;
        }
        Ok(())
    }

    fn capable_member(
        &self,
        id: &MemberId,
        caps: MeshCap,
    ) -> Result<(&LocalMember, Option<&Arc<OwnCredential>>), MeshError> {
        let member = self
            .members
            .get(id)
            .ok_or_else(|| MeshError::not_found("member", id))?;
        let live = member
            .live
            .as_ref()
            .ok_or_else(|| MeshError::NotRunning(id.to_string()))?;
        if !member.record.capabilities.contains(caps) {
            return Err(MeshError::MissingCapability {
                member: id.to_string(),
                capability: caps.to_string(),
            });
        }
        Ok((member, live.credential.as_ref()))
    }

    fn capable(
        &self,
        id: &MemberId,
        caps: MeshCap,
    ) -> Result<Option<&Arc<OwnCredential>>, MeshError> {
        self.capable_member(id, caps).map(|(_, own)| own)
    }

    /// Fails unless a member may use these capabilities on a target.
    ///
    /// If a member acts in the name of this node, its capabilities and any explicit deny rules for
    /// it or its local spawn ancestors decide, and what it does to other nodes is checked again on
    /// the way. If it has a credential of its own, the policy also has to allow the act with that
    /// credential, even if it concerns this node only. A worker that another node has started can
    /// therefore not borrow the rights of the node that runs it.
    pub(in crate::channels) fn check(
        &self,
        id: &MemberId,
        target: &Target,
        caps: MeshCap,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let (member, own) = self.capable_member(id, caps)?;
        self.check_not_denied(id, &member.ancestry.local_ancestors, target, caps)?;
        match own {
            Some(own) => self.authorize(id, own, target, caps, now_ms),
            None => Ok(()),
        }
    }

    pub(super) fn authorize(
        &self,
        id: &MemberId,
        own: &OwnCredential,
        target: &Target,
        caps: MeshCap,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let policy = self.policy.as_ref().ok_or(MeshError::NotConnected)?;
        let access = Access {
            member: Some(id),
            target,
            caps,
            task: None,
        };
        lock(policy)
            .authorize(&own.verified, &access, now_ms)
            .map(|_| ())
    }

    /// Fails if a member must not get the messages of a channel.
    pub(super) fn may_read(
        &self,
        member: &LocalMember,
        channel: &ChannelName,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let target = Target::Channel(channel.clone());
        self.check_not_denied(
            &member.record.member_id,
            &member.ancestry.local_ancestors,
            &target,
            MeshCap::SEND_A2A,
        )?;
        let own = member
            .live
            .as_ref()
            .and_then(|live| live.credential.as_ref());
        match own {
            Some(own) => self.authorize(
                &member.record.member_id,
                own,
                &target,
                MeshCap::SEND_A2A,
                now_ms,
            ),
            None => Ok(()),
        }
    }

    /// Fails if a member must not get a message. Whoever writes to one member has been checked, and
    /// the member itself needs no right to read it.
    pub(super) fn may_receive(
        &self,
        member: &LocalMember,
        message: &BusMessage,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        match &message.to {
            Destination::Channel(channel) => self.may_read(member, channel, now_ms),
            Destination::Member(_) => Ok(()),
        }
    }

    /// Fails if a member must not give an automatic answer. Its capabilities do not matter, because
    /// whoever started it wants its result. Once the member has ended, the authority captured when
    /// the reply was produced still governs whether it may answer.
    pub(in crate::channels) fn may_answer(
        &self,
        key: &MemberKey,
        captured: &MemberAuthority,
        target: &Target,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let authority = self.authority_for_reply(key, captured);
        self.check_not_denied(
            &key.id,
            &authority.local_ancestors,
            target,
            MeshCap::SEND_A2A,
        )?;
        match authority.credential {
            Some(own) => self.authorize(&key.id, &own, target, MeshCap::SEND_A2A, now_ms),
            None => Ok(()),
        }
    }

    /// Fails unless a member runs, and if it has a credential of its own, that credential is not
    /// out of date or revoked.
    pub(in crate::channels) fn check_credential(
        &self,
        id: &MemberId,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let member = self
            .members
            .get(id)
            .ok_or_else(|| MeshError::not_found("member", id))?;
        let live = member
            .live
            .as_ref()
            .ok_or_else(|| MeshError::NotRunning(id.to_string()))?;
        match (&live.credential, &self.policy) {
            (Some(own), Some(policy)) => lock(policy).check_credential(&own.verified, now_ms),
            (Some(_), None) => Err(MeshError::NotConnected),
            (None, _) => Ok(()),
        }
    }

    /// Whether `viewer` may know that `member` exists.
    ///
    /// Every live member sees itself and any member it is permitted to `DISCOVER` under its
    /// capabilities, policy deny rules (including its local spawn ancestors), and own credential.
    pub(super) fn can_discover(
        &self,
        viewer: &MemberId,
        member: &MemberAddress,
        now_ms: u64,
    ) -> bool {
        let is_live = self
            .members
            .get(viewer)
            .is_some_and(|local| local.live.is_some());
        if !is_live {
            return false;
        }
        if member.node == self.node && member.member == *viewer {
            return true;
        }
        self.check(
            viewer,
            &Target::Member(member.clone()),
            MeshCap::DISCOVER,
            now_ms,
        )
        .is_ok()
    }

    /// Whether `viewer` may target `member` in a named `wait`: anyone permitted to `DISCOVER` or
    /// `SEND_A2A` to `member` (matching `post`).
    pub(super) fn can_wait_for(
        &self,
        viewer: &MemberId,
        member: &MemberAddress,
        now_ms: u64,
    ) -> bool {
        if self.can_discover(viewer, member, now_ms) {
            return true;
        }
        let is_live = self
            .members
            .get(viewer)
            .is_some_and(|local| local.live.is_some());
        if !is_live {
            return false;
        }
        self.check(
            viewer,
            &Target::Member(member.clone()),
            MeshCap::SEND_A2A,
            now_ms,
        )
        .is_ok()
    }

    /// Whether `viewer` may know that another node exists (it is live and can `DISCOVER` at least
    /// one member there, matching [`Self::visible_nodes`]).
    pub(super) fn can_discover_node(&self, viewer: &MemberId, node: NodeId, now_ms: u64) -> bool {
        let is_live = self
            .members
            .get(viewer)
            .is_some_and(|local| local.live.is_some());
        if !is_live {
            return false;
        }
        if node == self.node {
            return true;
        }
        self.remote.get(&node).is_some_and(|remote| {
            remote
                .members
                .values()
                .any(|record| self.can_discover(viewer, &record.address(), now_ms))
        })
    }

    /// `viewer` itself and the members that it may know about.
    pub(in crate::channels) fn visible_members(
        &self,
        viewer: &MemberId,
        now_ms: u64,
    ) -> Vec<MemberRecord> {
        let knows = |member: &MemberAddress| self.can_discover(viewer, member, now_ms);
        let uses = |channel: &ChannelName| {
            self.check(
                viewer,
                &Target::Channel(channel.clone()),
                MeshCap::SEND_A2A,
                now_ms,
            )
            .is_ok()
        };
        self.all_records()
            .filter(|record| knows(&record.address()))
            .map(|record| record.shown_to(knows, uses))
            .collect()
    }

    /// The other nodes that `viewer` may know about, with the number of members that it sees there.
    /// Fails if it may not look for anybody.
    pub(in crate::channels) fn visible_nodes(
        &self,
        viewer: &MemberId,
        now_ms: u64,
    ) -> Result<Vec<(NodeId, NodeName, usize)>, MeshError> {
        self.capable(viewer, MeshCap::DISCOVER)?;
        let members = self.visible_members(viewer, now_ms);
        let mut nodes = self.nodes();
        nodes.retain_mut(|(node, _, count)| {
            *count = members
                .iter()
                .filter(|record| record.node_id == *node)
                .count();
            *count > 0
        });
        Ok(nodes)
    }

    /// The channels that `viewer` may read.
    pub(in crate::channels) fn visible_channels(
        &self,
        viewer: &MemberId,
        now_ms: u64,
    ) -> Vec<ChannelRecord> {
        let mut channels = self.channel_records();
        channels.retain(|channel| {
            let target = Target::Channel(channel.name.clone());
            self.check(viewer, &target, MeshCap::SEND_A2A, now_ms)
                .is_ok()
        });
        channels
    }
}
