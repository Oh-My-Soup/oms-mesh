//! What a member may do. This depends on whose credential it acts with.

use std::sync::Arc;

use super::{BusState, LocalMember, MemberCredential, MemberKey};
use crate::{
    address::{ChannelName, MemberAddress, MemberId, NodeName},
    caps::MeshCap,
    channels::{BusMessage, Destination},
    error::MeshError,
    identity::{MeshIdentity, NodeId, PublicKey},
    policy::{Access, SharedPolicy, Target},
    roster::{ChannelRecord, MemberRecord},
    runtime::lock,
    token::{Attenuation, MeshToken, VerifiedToken},
};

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

    /// Like [`Self::credential`], but fails with [`MeshError::NotRunning`] if the member has
    /// ended rather than conflating an ended member with one that uses this node's credential.
    pub(in crate::channels) fn credential_of(
        &self,
        key: &MemberKey,
    ) -> Result<Option<Arc<OwnCredential>>, MeshError> {
        self.ensure_current(key)?;
        Ok(self.credential(&key.id))
    }

    /// The credential to use when sending an automatic reply: the member's live credential (so a
    /// renewal is picked up) while it still runs, or the credential captured when the reply was
    /// created once it has ended.
    pub(in crate::channels) fn credential_for_reply(
        &self,
        key: &MemberKey,
        captured: &Option<Arc<OwnCredential>>,
    ) -> Option<Arc<OwnCredential>> {
        if self.is_current(key) {
            self.credential(&key.id)
        } else {
            captured.clone()
        }
    }

    /// Replaces the credential of a member that another node has started, and that of the workers
    /// which the member has started here in turn. Returns all of them.
    pub(in crate::channels) fn renew_credential(
        &mut self,
        id: &MemberId,
        renewed: &Arc<OwnCredential>,
    ) -> Result<Vec<MemberId>, MeshError> {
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
        let mut members = Vec::new();
        for (member_id, member) in &mut self.members {
            let own = member
                .live
                .as_mut()
                .and_then(|live| live.credential.as_mut())
                .filter(|own| own.token == old.token);
            if let Some(own) = own {
                *own = Arc::clone(renewed);
                members.push(member_id.clone());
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

    /// Atomically checks that a live member has all of `caps` and returns its own credential, if
    /// any, avoiding a TOCTOU fallback to the node credential if the member ends immediately after.
    pub(in crate::channels) fn require_credential(
        &self,
        id: &MemberId,
        caps: MeshCap,
    ) -> Result<Option<Arc<OwnCredential>>, MeshError> {
        self.capable(id, caps).map(|own| own.cloned())
    }

    fn capable(
        &self,
        id: &MemberId,
        caps: MeshCap,
    ) -> Result<Option<&Arc<OwnCredential>>, MeshError> {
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
        Ok(live.credential.as_ref())
    }

    /// Fails unless a member may use these capabilities on a target.
    ///
    /// If a member acts in the name of this node, its capabilities decide, and what it does to other
    /// nodes is checked again on the way. If it has a credential of its own, the policy also has to
    /// allow the act with that credential, even if it concerns this node only. A worker that another
    /// node has started can therefore not borrow the rights of the node that runs it.
    pub(in crate::channels) fn check(
        &self,
        id: &MemberId,
        target: &Target,
        caps: MeshCap,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        match self.capable(id, caps)? {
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
        let own = member
            .live
            .as_ref()
            .and_then(|live| live.credential.as_ref());
        match own {
            Some(own) => self.authorize(
                &member.record.member_id,
                own,
                &Target::Channel(channel.clone()),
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
    /// whoever started it wants its result. Once the member has ended, the credential captured when
    /// the reply was produced still governs whether it may answer.
    pub(in crate::channels) fn may_answer(
        &self,
        key: &MemberKey,
        captured: &Option<Arc<OwnCredential>>,
        target: &Target,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        match self.credential_for_reply(key, captured) {
            Some(own) => self.authorize(&key.id, &own, target, MeshCap::SEND_A2A, now_ms),
            None => Ok(()),
        }
    }

    /// Fails if a member has a credential of its own that is out of date or revoked.
    pub(in crate::channels) fn check_credential(
        &self,
        id: &MemberId,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        match (self.credential(id), &self.policy) {
            (Some(own), Some(policy)) => lock(policy).check_credential(&own.verified, now_ms),
            (Some(_), None) => Err(MeshError::NotConnected),
            (None, _) => Ok(()),
        }
    }

    /// `viewer` itself and the members that it may know about.
    pub(in crate::channels) fn visible_members(
        &self,
        viewer: &MemberId,
        now_ms: u64,
    ) -> Vec<MemberRecord> {
        let own = MemberAddress::new(self.node, viewer.clone());
        let may = |target: Target, caps| self.check(viewer, &target, caps, now_ms).is_ok();
        let knows = |member: &MemberAddress| {
            *member == own || may(Target::Member(member.clone()), MeshCap::DISCOVER)
        };
        let uses = |channel: &ChannelName| may(Target::Channel(channel.clone()), MeshCap::SEND_A2A);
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
        let own = self.capable(viewer, MeshCap::DISCOVER)?;
        let mut nodes = self.nodes();
        if own.is_some() {
            let members = self.visible_members(viewer, now_ms);
            nodes.retain_mut(|(node, _, count)| {
                *count = members
                    .iter()
                    .filter(|record| record.node_id == *node)
                    .count();
                *count > 0
            });
        }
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
