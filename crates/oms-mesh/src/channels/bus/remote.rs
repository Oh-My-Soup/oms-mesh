//! What the bus and the node that connects it to others want from each other.

use std::{
    collections::BTreeSet,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    sync::oneshot,
    time::{sleep, timeout},
};

use super::{ChannelBus, SETTLING_TIME};
use crate::{
    address::{ChannelName, MemberAddress, MemberId, MemberRef, NodeName, NodeRef},
    caps::MeshCap,
    channels::{
        DeliveryOutcome, Destination, MemberCredential, MemberSpec, SteerNote,
        state::{BusState, ChannelPlan, Incoming, MemberAuthority, MemberKey, OwnCredential},
    },
    error::MeshError,
    identity::NodeId,
    policy::SharedPolicy,
    protocol::{
        ChannelEvent, DirectMessage, EnvelopeBody, EnvelopeTarget, MessageFlags, ReplyBody,
        RosterSync, SpawnWorker, WaitRefusal,
    },
    roster::{ChannelRecord, MemberRecord},
    runtime::lock,
    text::{Body, Label},
    token::MeshToken,
};

/// The connection of this node to others.
#[async_trait]
pub(crate) trait Uplink: Send + Sync {
    /// Signs an envelope and puts it in line. Envelopes are sent in the order of these calls.
    fn relay(&self, outgoing: Outgoing) -> Result<RelayTicket, MeshError>;

    /// Waits until the credential of this node is good.
    async fn await_credential(&self) -> Result<(), MeshError>;

    /// Attenuates a worker's credential and sends `SpawnWorker` atomically. The worker is tracked
    /// for credential renewals once `ReplyBody::Spawned` confirms it (or speculatively if a router
    /// error or link drop interrupts the spawn before a signed refusal arrives).
    fn spawn_worker(&self, spawn: RemoteSpawn) -> Result<RelayTicket, MeshError>;
}

/// Everything the uplink needs to narrow a worker's credential and send `SpawnWorker`.
#[derive(Debug)]
pub(crate) struct RemoteSpawn {
    pub(crate) from: MemberId,
    pub(crate) credential: Option<Arc<OwnCredential>>,
    pub(crate) local_ancestors: Vec<MemberId>,
    pub(crate) worker: MemberAddress,
    pub(crate) role: Label,
    pub(crate) model: Option<Label>,
    pub(crate) task: Body,
    pub(crate) rights: WorkerRights,
}

/// The content of an envelope that is not signed yet.
#[derive(Debug)]
pub(crate) struct Outgoing {
    pub(crate) from: MemberId,
    /// The live member generation that owns `credential`, set whenever `credential` is `Some`.
    pub(crate) from_key: Option<MemberKey>,
    pub(crate) credential: Option<Arc<OwnCredential>>,
    /// Local spawn ancestors of `from` on this node, stamped as `delegators` when this node signs.
    pub(crate) local_ancestors: Vec<MemberId>,
    pub(crate) to: EnvelopeTarget,
    pub(crate) body: EnvelopeBody,
}

/// What a worker on another node may do in the name of whoever started it.
#[derive(Debug, Clone)]
pub(crate) struct WorkerRights {
    /// The member of this node that started the worker.
    pub(crate) spawner: MemberId,
    /// The member generation whose own credential the worker gets a part of, if it is not that of
    /// this node.
    pub(crate) giver: Option<MemberKey>,
    /// Local spawn ancestors of `spawner` on this node, stamped on renewal envelopes when this
    /// node signs them.
    pub(crate) local_ancestors: Vec<MemberId>,
    /// Members of this node (`spawner` and its local spawn ancestors) recorded on the delegated
    /// hop whenever this node signs the worker's credential.
    pub(crate) delegators: Vec<MemberId>,
    pub(crate) caps: MeshCap,
    pub(crate) channels: BTreeSet<ChannelName>,
}

/// An answer that will arrive. A channel event is answered by the router and brings no content.
#[derive(Debug)]
pub(crate) struct RelayTicket {
    pub(crate) answer: oneshot::Receiver<Result<Option<ReplyBody>, MeshError>>,
    pub(crate) deadline: Duration,
}

impl RelayTicket {
    pub(crate) async fn outcome(self) -> Result<Option<ReplyBody>, MeshError> {
        timeout(self.deadline, self.answer)
            .await
            .map_err(|_| MeshError::Timeout("the answer of the other node"))?
            .map_err(|_| MeshError::Closed)?
    }
}

impl ChannelBus {
    pub(crate) fn session(&self) -> u64 {
        self.with_state(|state, _| state.session())
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.0.clock.now_unix_ms()
    }

    /// Fails unless a member of this node runs and has all of these capabilities.
    pub(crate) fn require(&self, member: &MemberId, caps: MeshCap) -> Result<(), MeshError> {
        self.with_state(|state, _| state.require(member, caps))
    }

    /// Atomically checks capabilities of a live member and captures its authority.
    pub(crate) fn require_authority(
        &self,
        member: &MemberId,
        caps: MeshCap,
    ) -> Result<MemberAuthority, MeshError> {
        self.with_state(|state, _| state.require_authority(member, caps))
    }

    pub(crate) fn resolve_node(&self, node: &NodeRef) -> Result<NodeId, MeshError> {
        self.with_state(|state, _| state.resolve_node(Some(node)))
    }

    pub(crate) fn resolve_node_for_now(
        &self,
        viewer: &MemberId,
        node: &NodeRef,
    ) -> Result<NodeId, MeshError> {
        self.with_state(|state, now_ms| state.resolve_node_for(viewer, Some(node), now_ms))
    }

    pub(crate) async fn resolve_node_for(
        &self,
        viewer: &MemberId,
        node: &NodeRef,
    ) -> Result<NodeId, MeshError> {
        self.await_credential(viewer).await?;
        self.resolve_node_for_now(viewer, node)
    }

    pub(crate) async fn resolve_for_wait(
        &self,
        viewer: &MemberId,
        member: &MemberRef,
    ) -> Result<MemberAddress, MeshError> {
        self.await_credential(viewer).await?;
        self.with_state(|state, now_ms| state.resolve_for_wait(viewer, member, now_ms))
    }

    pub(crate) fn set_node_name(&self, name: NodeName) {
        self.with_state(|state, _| state.set_node_name(name));
    }

    pub(crate) fn set_policy(&self, policy: SharedPolicy) {
        self.with_state(|state, _| state.set_policy(policy));
    }

    /// Waits until a member can use its credential, if it has one of its own.
    pub(crate) async fn await_credential(&self, member: &MemberId) -> Result<(), MeshError> {
        self.when_renewed(|state, now_ms| state.check_credential(member, now_ms))
            .await
    }

    /// The members that `viewer` may know about.
    pub(crate) async fn visible_members(
        &self,
        viewer: &MemberId,
    ) -> Result<Vec<MemberRecord>, MeshError> {
        self.await_credential(viewer).await?;
        Ok(self.with_state(|state, now_ms| state.visible_members(viewer, now_ms)))
    }

    pub(crate) async fn visible_nodes(
        &self,
        viewer: &MemberId,
    ) -> Result<Vec<(NodeId, NodeName, usize)>, MeshError> {
        self.await_credential(viewer).await?;
        self.with_state(|state, now_ms| state.visible_nodes(viewer, now_ms))
    }

    pub(crate) async fn visible_channels(
        &self,
        viewer: &MemberId,
    ) -> Result<Vec<ChannelRecord>, MeshError> {
        self.await_credential(viewer).await?;
        Ok(self.with_state(|state, now_ms| state.visible_channels(viewer, now_ms)))
    }

    /// Starts to send messages to other nodes. Returns all members of this node, which the others
    /// have to know first.
    pub(crate) fn connect(&self, uplink: Arc<dyn Uplink>) -> Vec<MemberRecord> {
        *lock(&self.0.uplink) = Some(uplink);
        self.with_state(|state, _| state.connect())
    }

    /// Forgets the other nodes. A wait for one of their members goes on, because the connection may
    /// come back in time.
    pub(crate) fn disconnect(&self) {
        *lock(&self.0.uplink) = None;
        self.with_state(BusState::disconnect);
    }

    /// Waits until something about the members of this node has changed.
    pub(crate) async fn roster_changed(&self) {
        self.0.roster_changed.notified().await;
    }

    pub(crate) fn take_changes(&self) -> (Vec<MemberRecord>, Vec<MemberId>) {
        self.with_state(|state, _| state.take_changes())
    }

    pub(crate) fn apply_roster(&self, sync: RosterSync) -> Result<(), MeshError> {
        let applied = self.with_state(|state, now_ms| state.apply_roster(sync, now_ms));
        self.0.news.notify_waiters();
        if !self.0.is_check_due.swap(true, Ordering::AcqRel) {
            let bus = self.clone();
            tokio::spawn(async move {
                sleep(SETTLING_TIME).await;
                bus.0.is_check_due.store(false, Ordering::Release);
                bus.with_state(BusState::end_hanging_waits);
            });
        }
        applied
    }

    /// Ends a wait that only the router knows to be hopeless, because it knows all members. Does
    /// nothing if the member has a newer record than the router has seen.
    pub(crate) fn refuse_wait(&self, member: &MemberId, updated_at_ms: u64, refusal: WaitRefusal) {
        self.with_state(|state, now_ms| {
            let is_current = state
                .record(member)
                .is_ok_and(|record| record.updated_at_ms == updated_at_ms);
            if !is_current {
                return;
            }
            let refusal = state.sanitize_wait_refusal(member, refusal, now_ms);
            state.refuse_wait(member, refusal.into(), now_ms);
        });
    }

    /// Takes over a channel that the router or another node knows.
    pub(crate) async fn adopt_channel(&self, record: ChannelRecord) -> Result<(), MeshError> {
        self.change_known_channel(|state| state.plan_adoption(record))
            .await
    }

    /// Delivers a message from a member of another node. `wake_source` is the enrolled node that
    /// pays for any turn started here (the enrolled signer, or the root subject if unenrolled).
    pub(crate) async fn receive_direct(
        &self,
        from: MemberAddress,
        to: MemberAddress,
        sent_at_ms: u64,
        message: DirectMessage,
        wake_source: NodeId,
    ) -> DeliveryOutcome {
        self.receive(Incoming {
            id: message.id,
            from,
            to: Destination::Member(to),
            body: message.body,
            reply_to: message.reply_to,
            flags: message.flags,
            mentions: Vec::new(),
            sent_at_ms,
            wake_source,
        })
        .await
        .unwrap_or_else(|error| DeliveryOutcome::Failed {
            reason: error.to_string(),
        })
    }

    async fn receive(&self, incoming: Incoming) -> Result<DeliveryOutcome, MeshError> {
        let compose = |state: &mut BusState, _| state.compose_incoming(incoming);
        let published = self.publish(compose).await?;
        let receipt = published.receipt.deliveries.into_iter().next();
        Ok(receipt.map_or(DeliveryOutcome::Queued, |receipt| receipt.outcome))
    }

    /// Takes over what happened to a channel on another node. `caps` is what the policy allows the
    /// sender to do beyond writing to the channel.
    pub(crate) async fn receive_channel_event(
        &self,
        from: MemberAddress,
        channel: ChannelName,
        sent_at_ms: u64,
        event: ChannelEvent,
        caps: MeshCap,
        wake_source: NodeId,
    ) -> Result<(), MeshError> {
        let record = match event {
            ChannelEvent::Post(post) => {
                let incoming = Incoming {
                    id: post.id,
                    from,
                    to: Destination::Channel(channel),
                    body: post.body,
                    reply_to: post.reply_to,
                    flags: post.flags,
                    mentions: post.mentions,
                    sent_at_ms,
                    wake_source,
                };
                return self.receive(incoming).await.map(|_| ());
            }
            ChannelEvent::Create { topic, created_by } => ChannelRecord {
                name: channel,
                topic,
                created_by,
                created_at_ms: sent_at_ms,
                archived: false,
            },
            ChannelEvent::Topic { topic } => {
                return self
                    .change_known_channel(|state| state.plan_topic(&channel, topic).map(Some))
                    .await;
            }
            ChannelEvent::Archive => {
                return self
                    .change_known_channel(|state| {
                        state.plan_archive(&channel, &from, caps).map(Some)
                    })
                    .await;
            }
        };
        self.adopt_channel(record).await
    }

    /// Changes a channel because another node has, if there is anything new.
    async fn change_known_channel(
        &self,
        plan: impl FnOnce(&BusState) -> Result<Option<ChannelPlan>, MeshError>,
    ) -> Result<(), MeshError> {
        let publishing = self.publishing().await?;
        if let Some(plan) = self.with_state(|state, _| plan(state))? {
            self.change_channel(publishing, plan, None).await?;
        }
        Ok(())
    }

    /// Starts a worker for a member of another node, with the credential that it was given.
    pub(crate) async fn receive_spawn(
        &self,
        from: MemberAddress,
        worker: MemberId,
        sent_at_ms: u64,
        request: SpawnWorker,
        wake_source: NodeId,
    ) -> Result<MemberId, MeshError> {
        let spec = MemberSpec {
            model: request.model,
            channels: request.channels.into_iter().collect(),
            capabilities: request.capabilities.intersection(request.credential.caps()),
            spawned_by: Some(from.clone()),
            credential: Some(MemberCredential {
                token: request.credential,
                identity: None,
            }),
            ..MemberSpec::worker(worker.clone(), request.role)
        };
        let started = self.start_worker(spec, None).await?;
        let task = Incoming {
            id: self.with_state(|state, _| state.next_message_id())?,
            from,
            to: Destination::Member(self.address(&worker)),
            body: request.task,
            reply_to: None,
            flags: MessageFlags::default(),
            mentions: Vec::new(),
            sent_at_ms,
            wake_source,
        };
        match self.receive(task).await? {
            DeliveryOutcome::Failed { reason } => {
                self.stop_unused(&started, &reason).await;
                Err(MeshError::Busy(reason))
            }
            _ => Ok(worker),
        }
    }

    /// Replaces the credential of a worker that another node has started. When `expected_starter`
    /// is provided, verifies atomically under the bus state lock that the worker was started by
    /// that exact member. Returns all live member generations that received it.
    pub(crate) fn renew_credential(
        &self,
        worker: &MemberId,
        expected_starter: Option<&MemberAddress>,
        token: MeshToken,
    ) -> Result<Vec<MemberKey>, MeshError> {
        let trust_root = self.with_state(|state, _| state.trust_root())?;
        let credential = MemberCredential {
            token,
            identity: None,
        };
        let renewed = OwnCredential::verify(credential, &self.address(worker), &trust_root)?;
        let members = self.with_state(|state, _| {
            state.renew_credential(worker, expected_starter, &Arc::new(renewed))
        })?;
        self.0.credential_renewed.notify_waiters();
        Ok(members)
    }

    pub(crate) fn receive_steer(
        &self,
        member: &MemberId,
        note: SteerNote,
        wake_source: NodeId,
    ) -> Result<(), MeshError> {
        self.with_state(|state, now_ms| {
            if !state.is_controlled_by(member, &note.from) {
                return Err(MeshError::NotItsWorker {
                    member: note.from.to_string(),
                    target: member.to_string(),
                });
            }
            state.steer(member, note, Some(wake_source), now_ms)
        })
    }

    /// Ends a member. Does not wait for its last answers to arrive, because their way back can lead
    /// through the caller.
    pub(crate) fn receive_stop(
        &self,
        from: &MemberAddress,
        member: &MemberId,
        reason: Label,
    ) -> Result<(), MeshError> {
        let (member, owed) = self.with_state(|state, now_ms| {
            if !state.is_controlled_by(member, from) {
                return Err(MeshError::NotItsWorker {
                    member: from.to_string(),
                    target: member.to_string(),
                });
            }
            let key = state.key(member)?;
            let owed = state.kill(member, reason, now_ms)?;
            Ok((key, owed))
        })?;
        self.0.credential_renewed.notify_waiters();
        self.send_replies_later(&member, owed);
        Ok(())
    }
}
