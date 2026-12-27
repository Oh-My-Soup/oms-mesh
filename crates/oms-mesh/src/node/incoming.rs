//! What the node receives from its router, and how it answers other nodes.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
};

use oms_mesh_kernel::{MeshKernelError, SequenceGate};

use super::Inner;
use crate::{
    address::{MemberAddress, MemberId},
    caps::MeshCap,
    channels::SteerNote,
    error::MeshError,
    identity::NodeId,
    policy::{Access, MAX_NODES, Target},
    protocol::{
        EnvelopeBody, EnvelopeHeader, EnvelopeId, EnvelopeTarget, Frame, MAX_CLOCK_SKEW_MS,
        MAX_ENVELOPE_AGE_MS, OpenedEnvelope, RelayEnvelope, RelayReply, ReplyBody, RosterSync,
        SpawnWorker,
    },
    roster::MAX_MEMBERS_PER_NODE,
    runtime::lock,
    text::Label,
    token::{MeshToken, VerifiedToken},
};

/// What this node has accepted from one signer.
///
/// A router can keep channel events back until this node has renewed its credential, and envelopes
/// for this node alone overtake them then. Each kind is in order, so each one has a gate. The
/// signature covers the target, so nobody can bring an envelope to the other gate.
#[derive(Debug, Default)]
pub(super) struct Gates {
    channels: SequenceGate,
    directed: SequenceGate,
    /// When the newest envelope was sent.
    last_sent_at_ms: u64,
}

impl Gates {
    fn accept(&mut self, header: &EnvelopeHeader) -> Result<(), MeshKernelError> {
        let gate = match header.to {
            EnvelopeTarget::Channel(_) => &mut self.channels,
            EnvelopeTarget::Member(_) | EnvelopeTarget::Service { .. } => &mut self.directed,
        };
        gate.accept(header.session, header.seq)?;
        self.last_sent_at_ms = self.last_sent_at_ms.max(header.sent_at_ms);
        Ok(())
    }

    /// Whether any envelope that was accepted could still pass the check of its age. The additional
    /// time is for a clock that was set back.
    fn is_needed(&self, now_ms: u64) -> bool {
        let needed_for_ms = MAX_ENVELOPE_AGE_MS.saturating_add(MAX_CLOCK_SKEW_MS);
        self.last_sent_at_ms.saturating_add(needed_for_ms) >= now_ms
    }
}

/// Replay gates for one enrolled root subject and all delegated signers acting under its grant.
#[derive(Debug)]
pub(super) struct SubjectGates {
    signers: BTreeMap<NodeId, Gates>,
    /// Lower bound on `last_sent_at_ms` across non-subject signers so full scans only run when at
    /// least one delegate gate can have expired.
    earliest_delegate_ms: u64,
}

impl Default for SubjectGates {
    fn default() -> Self {
        Self {
            signers: BTreeMap::new(),
            earliest_delegate_ms: u64::MAX,
        }
    }
}

impl SubjectGates {
    fn prune(&mut self, subject: NodeId, now_ms: u64) {
        self.signers.retain(|_, gate| gate.is_needed(now_ms));
        self.earliest_delegate_ms = self
            .signers
            .iter()
            .filter(|(key, _)| **key != subject)
            .map(|(_, gate)| gate.last_sent_at_ms)
            .min()
            .unwrap_or(u64::MAX);
    }

    fn may_have_expired_delegate(&self, now_ms: u64) -> bool {
        let needed_for_ms = MAX_ENVELOPE_AGE_MS.saturating_add(MAX_CLOCK_SKEW_MS);
        self.earliest_delegate_ms.saturating_add(needed_for_ms) < now_ms
    }
}

pub(super) fn refused(error: &MeshError) -> ReplyBody {
    ReplyBody::Refused {
        code: error.code(),
        message: Label::shortened(&error.to_string()).to_string(),
    }
}

fn done(result: Result<(), MeshError>) -> ReplyBody {
    result.map_or_else(|error| refused(&error), |()| ReplyBody::Done)
}

impl Inner {
    /// Handles one frame. An error ends the connection.
    pub(super) async fn receive(self: &Arc<Self>, frame: Frame) -> Result<(), MeshError> {
        match frame {
            Frame::Heartbeat => Ok(()),
            Frame::RevokeEpoch(policy) => self.adopt_policy(&policy),
            Frame::Channels(channels) => {
                let known = self.adopt_channels(channels).await;
                let mut state = lock(&self.state);
                self.announce_channels(&mut state, &known);
                if let Err(error) = state.register_offers() {
                    self.report
                        .problem("the router does not know all services", &error);
                }
                Ok(())
            }
            Frame::RosterSync(sync) => {
                // The router cannot give a node the name of another one.
                sync.node.verify(&self.trust_root)?;
                if sync.members.len() > MAX_MEMBERS_PER_NODE
                    || sync.removed.len() > MAX_MEMBERS_PER_NODE
                {
                    return Err(MeshError::LimitReached {
                        what: "members in one roster update",
                        limit: MAX_MEMBERS_PER_NODE,
                    });
                }
                self.note_session(&sync);

                // A complete roster can be policy-filtered, so only explicit removals are hints
                // that a tracked worker ended. A re-listed member wins over a contradictory hint.
                // The hint is ephemeral and never weakens the signed spawn confirmation sequence.
                let (removed, running) = if sync.left {
                    (BTreeSet::new(), BTreeSet::new())
                } else {
                    let node = sync.node.node;
                    let listed: BTreeSet<_> = sync
                        .members
                        .iter()
                        .map(|record| record.member_id.clone())
                        .collect();
                    let removed = sync
                        .removed
                        .iter()
                        .filter(|member| !listed.contains(*member))
                        .cloned()
                        .map(|member| MemberAddress::new(node, member))
                        .collect();
                    let running = sync
                        .members
                        .iter()
                        .filter(|record| !record.state.has_ended())
                        .map(crate::roster::MemberRecord::address)
                        .collect();
                    (removed, running)
                };

                // Serialize roster application with worker admission. `spawn_worker` takes these
                // locks in the same state-then-roster order.
                let mut state = lock(&self.state);
                let applied = self.bus.apply_roster(*sync);
                if applied.is_ok() {
                    state.clear_router_removed_workers(&running);
                    state.mark_router_removed_workers(&removed);
                }
                applied
            }
            Frame::RouterCredential(credential) => self.adopt_router_credential(&credential),
            Frame::WaitRefused {
                member,
                updated_at_ms,
                refusal,
            } => {
                self.bus.refuse_wait(&member, updated_at_ms, refusal);
                Ok(())
            }
            Frame::RelayEnvelope(envelope) => {
                self.receive_envelope(&envelope).await;
                Ok(())
            }
            Frame::RelayReply(reply) => self.receive_reply(&reply),
            Frame::Error {
                request: None,
                code,
                message,
            } => Err(MeshError::Remote {
                code,
                message: Label::shortened(&message).to_string(),
            }),
            Frame::Ack { request }
            | Frame::Services { request, .. }
            | Frame::Error {
                request: Some(request),
                ..
            } => {
                self.complete(request, frame);
                Ok(())
            }
            _ => Err(MeshError::malformed(
                "frame",
                "a node does not expect it from a router",
            )),
        }
    }

    /// Learns in which run another node is, so that messages can be made out to it.
    fn note_session(&self, sync: &RosterSync) {
        let node = sync.node.node;
        let mut state = lock(&self.state);
        state.note_enrolled(node);
        if sync.left {
            state.sessions.remove(&node);
            return;
        }
        // A wrong number does no harm, because the node itself refuses it.
        let known = state.sessions.insert(node, sync.session);
        if known != Some(sync.session) {
            // Nobody could reach the node before, so its workers may have missed a new credential.
            self.renew_workers(&mut state, |worker, _| worker.node == node);
        }
    }

    async fn receive_envelope(self: &Arc<Self>, envelope: &RelayEnvelope) {
        let id = envelope.header.id();
        let is_for_channel = matches!(envelope.header.to, EnvelopeTarget::Channel(_));
        match self.admit(envelope) {
            Ok(opened) => self.dispatch(id, opened).await,
            // Only messages to somebody in particular are answered.
            Err(Refusal::Because(error)) if is_for_channel => {
                self.report.detail("a channel event was refused", &error);
            }
            Err(refusal) => self.reply(id, &refusal.into()),
        }
    }

    /// Checks everything that the router should have checked, and that the envelope is new.
    fn admit(&self, envelope: &RelayEnvelope) -> Result<OpenedEnvelope, Refusal> {
        let now_ms = self.bus.now_ms();
        let opened = envelope.open(&self.trust_root, now_ms)?;
        let header = &opened.header;
        let malformed = |reason: &str| Refusal::Because(MeshError::malformed("envelope", reason));
        if header.from.node == self.node() {
            return Err(malformed("it comes from this node itself"));
        }
        lock(&self.policy).authorize(
            &opened.token,
            &Access {
                member: Some(&header.from.member),
                target: &header.to.policy_target(),
                caps: opened.body.capability(),
                task: None,
            },
            now_ms,
        )?;
        match header.to.node() {
            Some(node) if node != self.node() => {
                return Err(malformed("it is for another node"));
            }
            // After a restart, this node does not remember which envelopes it had.
            Some(_) if header.to_session != Some(self.bus.session()) => {
                return Err(Refusal::WrongSession(self.bus.session()));
            }
            None if header.sent_at_ms.saturating_add(MAX_CLOCK_SKEW_MS) < self.started_at_ms => {
                return Err(malformed("it was sent before this node started"));
            }
            _ => {}
        }
        self.accept_once(&opened, now_ms)?;
        Ok(opened)
    }

    /// Fails if this node has accepted the envelope before.
    ///
    /// Gates are keyed by the enrolled `root.subject` (control-plane signed, bounded by
    /// `MAX_NODES`) and then by the envelope's signing key (`token.holder()`). Each enrolled
    /// subject may have at most `MAX_MEMBERS_PER_NODE` concurrent non-subject signers, so fresh
    /// delegated keys under an untrusted router cannot grow memory or trigger O(N^2) pruning.
    fn accept_once(&self, envelope: &OpenedEnvelope, now_ms: u64) -> Result<(), MeshError> {
        let header = &envelope.header;
        let (subject, signer) = (envelope.token.subject(), envelope.token.holder());
        let mut state = lock(&self.state);
        state.note_enrolled(subject);
        let gates = &mut state.gates;
        if !gates.contains_key(&subject) && gates.len() >= MAX_NODES {
            gates.retain(|root, entry| {
                entry.prune(*root, now_ms);
                !entry.signers.is_empty()
            });
        }
        let entry = gates.entry(subject).or_default();
        if let Some(gate) = entry.signers.get_mut(&signer) {
            return gate.accept(header).map_err(MeshError::Credential);
        }
        if signer != subject {
            let count_delegates = |signers: &BTreeMap<NodeId, Gates>| {
                signers.keys().filter(|key| **key != subject).count()
            };
            if count_delegates(&entry.signers) >= MAX_MEMBERS_PER_NODE
                && entry.may_have_expired_delegate(now_ms)
            {
                entry.prune(subject, now_ms);
            }
            if count_delegates(&entry.signers) >= MAX_MEMBERS_PER_NODE {
                return Err(MeshError::LimitReached {
                    what: "agents of one node with keys of their own",
                    limit: MAX_MEMBERS_PER_NODE,
                });
            }
        }
        let mut gate = Gates::default();
        gate.accept(header).map_err(MeshError::Credential)?;
        if signer != subject {
            entry.earliest_delegate_ms = entry.earliest_delegate_ms.min(gate.last_sent_at_ms);
        }
        entry.signers.insert(signer, gate);
        Ok(())
    }

    /// Which node pays for wakes caused by this envelope: the enrolled node that signed it, or
    /// the credential's root subject if the signer is not enrolled (such as an agent with its own
    /// key).
    fn wake_source(&self, token: &VerifiedToken) -> NodeId {
        let signer = token.holder();
        if lock(&self.state).is_enrolled(&signer) {
            signer
        } else {
            token.subject()
        }
    }

    async fn dispatch(self: &Arc<Self>, id: EnvelopeId, opened: OpenedEnvelope) {
        let OpenedEnvelope {
            header,
            token,
            body,
        } = opened;
        let from = header.from;
        let wake_source = self.wake_source(&token);
        let reply = match (body, header.to) {
            (EnvelopeBody::DirectMessage(message), EnvelopeTarget::Member(to)) => {
                let received =
                    self.bus
                        .receive_direct(from, to, header.sent_at_ms, message, wake_source);
                ReplyBody::Delivered(received.await)
            }
            (EnvelopeBody::ChannelEvent(event), EnvelopeTarget::Channel(channel)) => {
                let access = Access {
                    member: Some(&from.member),
                    target: &Target::Policy,
                    caps: MeshCap::ADMIN_POLICY,
                    task: None,
                };
                let now_ms = self.bus.now_ms();
                let is_admin = lock(&self.policy)
                    .authorize(&token, &access, now_ms)
                    .is_ok();
                let caps = if is_admin {
                    MeshCap::ADMIN_POLICY
                } else {
                    MeshCap::NONE
                };
                let received = self.bus.receive_channel_event(
                    from,
                    channel,
                    header.sent_at_ms,
                    event,
                    caps,
                    wake_source,
                );
                if let Err(error) = received.await {
                    self.report.detail("a channel event was ignored", &error);
                }
                return;
            }
            (EnvelopeBody::SteerMember(steer), EnvelopeTarget::Member(to)) => {
                let note = SteerNote {
                    from,
                    note: steer.note,
                };
                done(self.bus.receive_steer(&to.member, note, wake_source))
            }
            (EnvelopeBody::StopMember(stop), EnvelopeTarget::Member(to)) => {
                done(self.bus.receive_stop(&from, &to.member, stop.reason))
            }
            (EnvelopeBody::RenewCredential(credential), EnvelopeTarget::Member(to)) => {
                let renewed = self
                    .check_starter(&from, &to.member)
                    .and_then(|()| self.check_delegated(&credential, token.subject()))
                    .and_then(|()| {
                        self.bus
                            .renew_credential(&to.member, Some(&from), *credential)
                    });
                let mut state = lock(&self.state);
                if let Ok(members) = &renewed {
                    self.renew_workers(&mut state, |_, giver| {
                        giver.is_some_and(|giver| members.contains(giver))
                    });
                }
                self.resend_stalled(&mut state);
                drop(state);
                done(renewed.map(|_| ()))
            }
            (EnvelopeBody::SpawnWorker(request), EnvelopeTarget::Member(to)) => {
                let checked = self.check_delegated(&request.credential, token.subject());
                match checked {
                    Ok(()) => {
                        return self.start_job(id, move |node| {
                            node.spawn_worker(from, to, header.sent_at_ms, *request, wake_source)
                        });
                    }
                    Err(error) => refused(&error),
                }
            }
            (EnvelopeBody::InvokeService(call), EnvelopeTarget::Service { service, .. }) => {
                return self.start_job(id, |node| node.serve_call(from, service, call));
            }
            _ => refused(&MeshError::malformed(
                "envelope",
                "its content does not fit its target",
            )),
        };
        self.reply(id, &reply);
    }

    /// Fails unless `from` itself has started this worker here. Another member of the same node or
    /// another node can act with rights of the same origin, but must not replace those of the
    /// worker.
    fn check_starter(&self, from: &MemberAddress, worker: &MemberId) -> Result<(), MeshError> {
        let starter = self.bus.member(worker)?.spawned_by;
        if starter.is_some_and(|starter| starter == *from) {
            Ok(())
        } else {
            Err(MeshError::NotItsWorker {
                member: from.to_string(),
                target: worker.to_string(),
            })
        }
    }

    /// Checks a credential that another node passes on to a worker here. It has to come from the
    /// rights of that node and be made out to this one.
    fn check_delegated(&self, credential: &MeshToken, giver: NodeId) -> Result<(), MeshError> {
        let token = credential.verify(&self.trust_root)?;
        for (expected, actual) in [(self.node(), token.holder()), (giver, token.subject())] {
            if expected != actual {
                return Err(MeshError::WrongPeer { expected, actual });
            }
        }
        lock(&self.policy).check_credential(&token, self.bus.now_ms())
    }

    /// Works on a request without holding up the messages behind it.
    fn start_job<F>(self: &Arc<Self>, id: EnvelopeId, work: impl FnOnce(Arc<Self>) -> F)
    where
        F: Future<Output = ReplyBody> + Send + 'static,
    {
        let Ok(slot) = Arc::clone(&self.jobs).try_acquire_owned() else {
            return self.reply(id, &refused(&MeshError::Busy("the node".into())));
        };
        let node = Arc::downgrade(self);
        let work = work(Arc::clone(self));
        tokio::spawn(async move {
            let _slot = slot;
            let reply = work.await;
            if let Some(node) = node.upgrade() {
                node.reply(id, &reply);
            }
        });
    }

    async fn spawn_worker(
        self: Arc<Self>,
        from: MemberAddress,
        to: MemberAddress,
        sent_at_ms: u64,
        request: SpawnWorker,
        wake_source: NodeId,
    ) -> ReplyBody {
        self.bus
            .receive_spawn(from, to.member, sent_at_ms, request, wake_source)
            .await
            .map_or_else(|error| refused(&error), ReplyBody::Spawned)
    }

    /// Answers an envelope. If that is not possible, the other node waits until its deadline.
    fn reply(&self, id: EnvelopeId, body: &ReplyBody) {
        let result = self.send_reply(id, body).or_else(|error| match error {
            MeshError::TooLarge { .. } => self.send_reply(id, &refused(&error)),
            other => Err(other),
        });
        if let Err(error) = result {
            self.report.problem("an answer was not sent", &error);
        }
    }

    fn send_reply(&self, id: EnvelopeId, body: &ReplyBody) -> Result<(), MeshError> {
        let token = lock(&self.state).token.clone();
        let reply = RelayReply::seal(id, token, body, &self.identity)?;
        let mut state = lock(&self.state);
        self.send_changes(&mut state)?;
        let link = state.link.as_ref().ok_or(MeshError::NotConnected)?;
        link.outbox.send(&Frame::RelayReply(Box::new(reply)))
    }
}

/// Why an envelope is not accepted.
enum Refusal {
    /// It was made for another run of this node, or its sender does not know the present one.
    WrongSession(u64),
    Because(MeshError),
}

impl From<MeshError> for Refusal {
    fn from(error: MeshError) -> Self {
        Self::Because(error)
    }
}

impl From<Refusal> for ReplyBody {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::WrongSession(session) => Self::WrongSession { session },
            Refusal::Because(error) => refused(&error),
        }
    }
}

#[cfg(test)]
mod tests {
    use oms_sdk::FixedClock;

    use super::*;
    use crate::{
        channels::{MemberCredential, MemberSpec, MessageId},
        identity::MeshIdentity,
        node::{
            MeshNode, RouterChoice,
            test_mesh::{SESSION, TestMesh, identity},
        },
        policy::{PolicyRule, SubjectPattern, TargetPattern},
        protocol::{ChannelEvent, DirectMessage, MessageFlags},
        token::Attenuation,
    };

    /// A desktop that gets envelopes from a laptop and from a server.
    struct Desk {
        clock: Arc<FixedClock>,
        mesh: TestMesh,
        node: MeshNode,
        laptop: MeshIdentity,
        server: MeshIdentity,
    }

    impl Desk {
        async fn start() -> Self {
            let clock = Arc::new(FixedClock::new(1_800_000_000_000));
            let [desktop, laptop, server] = [2, 3, 4].map(identity);
            let everything =
                PolicyRule::allow(SubjectPattern::Any, TargetPattern::Any, MeshCap::ALL);
            let mesh = TestMesh::start(
                Arc::<FixedClock>::clone(&clock),
                &[
                    (&desktop, "desktop"),
                    (&laptop, "laptop"),
                    (&server, "server"),
                ],
                vec![everything],
            )
            .await;
            let node = mesh.node(&desktop, RouterChoice::Assigned).await;
            Self {
                clock,
                mesh,
                node,
                laptop,
                server,
            }
        }

        fn member(&self, name: &str) -> EnvelopeTarget {
            EnvelopeTarget::Member(MemberAddress::new(self.node.node(), name.parse().unwrap()))
        }

        fn seal(
            &self,
            from: MemberAddress,
            to: EnvelopeTarget,
            body: &EnvelopeBody,
            (token, signer): (&MeshToken, &MeshIdentity),
            number: u64,
        ) -> RelayEnvelope {
            let header = EnvelopeHeader {
                from,
                to_session: to.node().map(|_| SESSION),
                to,
                session: 1,
                seq: number,
                sent_at_ms: self.node.bus().now_ms(),
            };
            RelayEnvelope::seal(header, token.clone(), body, signer).unwrap()
        }

        /// A message of a member of the laptop to one here.
        fn direct(
            &self,
            from: &str,
            holder: (&MeshToken, &MeshIdentity),
            number: u64,
        ) -> RelayEnvelope {
            let laptop = self.laptop.node_id();
            let body = EnvelopeBody::DirectMessage(DirectMessage {
                id: MessageId::new(&laptop, 1, number),
                body: "hello".parse().unwrap(),
                reply_to: None,
                flags: MessageFlags::default(),
            });
            let from = MemberAddress::new(laptop, from.parse().unwrap());
            self.seal(from, self.member("Scout"), &body, holder, number)
        }

        fn admits(&self, envelope: &RelayEnvelope) -> bool {
            self.node.inner.admit(envelope).is_ok()
        }
    }

    /// Everything that `parent` allows, or a part of it, for somebody else.
    fn rights(delegate: &MeshIdentity, parent: &MeshToken, caps: MeshCap) -> Attenuation {
        Attenuation {
            delegate: delegate.node_id(),
            agent: None,
            caps,
            scope: parent.scope().to_vec(),
            not_after_ms: parent.not_after_ms(),
        }
    }

    /// An agent with a key of its own can sign any numbers that it likes.
    #[tokio::test]
    async fn an_agent_cannot_use_up_the_numbers_of_its_node() {
        let desk = Desk::start().await;
        let (laptop, courier) = (&desk.laptop, identity(5));
        let own = desk.mesh.token_of(laptop);
        let to_courier = Attenuation {
            agent: Some("Courier".parse().unwrap()),
            ..rights(&courier, &own, MeshCap::SEND_A2A)
        };
        let passed_on = own.attenuate(laptop, to_courier).unwrap();

        let last = desk.direct("Courier", (&passed_on, &courier), u64::MAX);
        assert!(desk.admits(&last));
        assert!(!desk.admits(&last), "it was accepted before");
        let first = desk.direct("Lead", (&own, laptop), 1);
        assert!(desk.admits(&first));
        assert!(!desk.admits(&first), "it was accepted before");
    }

    /// The router keeps channel events back while the credential of this node is out of date, and
    /// passes direct messages on at once.
    #[tokio::test]
    async fn a_channel_event_is_accepted_after_a_message_that_was_sent_later() {
        let desk = Desk::start().await;
        let laptop = &desk.laptop;
        let own = desk.mesh.token_of(laptop);
        let event = |number| {
            let topic = "news".parse().unwrap();
            desk.seal(
                MemberAddress::new(laptop.node_id(), MemberId::main()),
                EnvelopeTarget::Channel("#main".parse().unwrap()),
                &EnvelopeBody::ChannelEvent(ChannelEvent::Topic { topic }),
                (&own, laptop),
                number,
            )
        };
        let held = event(10);
        let direct = desk.direct("Lead", (&own, laptop), 11);
        assert!(desk.admits(&direct));
        assert!(desk.admits(&held));
        for repeated in [&direct, &held, &event(9)] {
            assert!(!desk.admits(repeated));
        }
        assert!(!desk.admits(&desk.direct("Lead", (&own, laptop), 10)));
    }

    #[tokio::test]
    async fn agents_whose_envelopes_are_too_old_make_room_for_others() {
        let desk = Desk::start().await;
        let laptop = &desk.laptop;
        let own = desk.mesh.token_of(laptop);
        let agents: Vec<_> = (0..=MAX_MEMBERS_PER_NODE)
            .map(|number| {
                let mut secret = [9; 32];
                secret[..8].copy_from_slice(&number.to_be_bytes());
                let agent = MeshIdentity::from_secret_bytes(&secret);
                let to_agent = Attenuation {
                    agent: Some("Courier".parse().unwrap()),
                    ..rights(&agent, &own, MeshCap::SEND_A2A)
                };
                (own.attenuate(laptop, to_agent).unwrap(), agent)
            })
            .collect();
        let message =
            |(token, agent): &(MeshToken, MeshIdentity)| desk.direct("Courier", (token, agent), 1);
        let (last, others) = agents.split_last().unwrap();
        let first = message(&others[0]);
        assert!(desk.admits(&first));
        for agent in &others[1..] {
            assert!(desk.admits(&message(agent)));
        }
        assert!(!desk.admits(&message(last)), "there is no room");

        desk.clock
            .advance_ms(MAX_ENVELOPE_AGE_MS + MAX_CLOCK_SKEW_MS + 1);
        assert!(desk.admits(&message(last)));
        assert!(!desk.admits(&first), "it is too old now");
    }

    /// The server holds rights of the laptop too, but it has not started the worker.
    #[tokio::test]
    async fn only_the_node_that_started_a_worker_can_replace_its_credential() {
        let desk = Desk::start().await;
        let (laptop, server) = (&desk.laptop, &desk.server);
        let desktop = identity(2);
        let own = desk.mesh.token_of(laptop);
        let caps = MeshCap::worker() | MeshCap::SPAWN_WORKER;
        let given = own.attenuate(laptop, rights(&desktop, &own, caps)).unwrap();
        let lead = MemberAddress::new(laptop.node_id(), "Lead".parse().unwrap());
        let worker = desk
            .node
            .bus()
            .register(MemberSpec {
                spawned_by: Some(lead.clone()),
                credential: Some(MemberCredential {
                    token: given.clone(),
                    identity: None,
                }),
                ..MemberSpec::worker("Scout".parse().unwrap(), "agent".parse().unwrap())
            })
            .unwrap();
        let held = || {
            let credential = desk.node.bus().credential(worker.id()).unwrap();
            credential.token.clone()
        };
        let renew = |from, token: &MeshToken, holder| {
            let body = EnvelopeBody::RenewCredential(Box::new(token.clone()));
            desk.seal(from, desk.member("Scout"), &body, holder, 1)
        };

        let to_server = own.attenuate(laptop, rights(server, &own, caps)).unwrap();
        let narrower = to_server
            .attenuate(server, rights(&desktop, &to_server, MeshCap::DISCOVER))
            .unwrap();
        let stranger = MemberAddress::new(server.node_id(), "Lead".parse().unwrap());
        let foreign = renew(stranger, &narrower, (&to_server, server));
        desk.node.inner.receive_envelope(&foreign).await;
        assert_eq!(held(), given);

        let renewed = own
            .attenuate(laptop, rights(&desktop, &own, MeshCap::worker()))
            .unwrap();
        let proper = renew(lead, &renewed, (&own, laptop));
        desk.node.inner.receive_envelope(&proper).await;
        assert_eq!(held(), renewed);
    }

    #[tokio::test]
    async fn a_different_member_on_the_spawner_node_or_a_widened_renewal_is_refused() {
        let desk = Desk::start().await;
        let laptop = &desk.laptop;
        let desktop = identity(2);
        let own = desk.mesh.token_of(laptop);
        let narrow_scope = vec![
            "#main".parse().unwrap(),
            TargetPattern::members_of(desktop.node_id()),
        ];
        let muted_attenuation = Attenuation {
            delegate: desktop.node_id(),
            agent: None,
            caps: MeshCap::SEND_A2A,
            scope: narrow_scope.clone(),
            not_after_ms: own.not_after_ms() - 1_000,
        };
        let given = own
            .attenuate_as(laptop, vec!["Muted".parse().unwrap()], muted_attenuation)
            .unwrap();
        let muted = MemberAddress::new(laptop.node_id(), "Muted".parse().unwrap());
        let lead = MemberAddress::new(laptop.node_id(), "Lead".parse().unwrap());
        let worker = desk
            .node
            .bus()
            .register(MemberSpec {
                spawned_by: Some(muted.clone()),
                credential: Some(MemberCredential {
                    token: given.clone(),
                    identity: None,
                }),
                ..MemberSpec::worker("Scout".parse().unwrap(), "agent".parse().unwrap())
            })
            .unwrap();
        let held = || {
            desk.node
                .bus()
                .credential(worker.id())
                .unwrap()
                .token
                .clone()
        };
        let renew = |from, token: &MeshToken, seq| {
            let body = EnvelopeBody::RenewCredential(Box::new(token.clone()));
            desk.seal(from, desk.member("Scout"), &body, (&own, laptop), seq)
        };

        // 1. Another member on the SAME spawner node (`laptop/Lead`) with wider rights is refused.
        let lead_token = own
            .attenuate_as(
                laptop,
                vec!["Lead".parse().unwrap()],
                rights(&desktop, &own, MeshCap::ALL),
            )
            .unwrap();
        desk.node
            .inner
            .receive_envelope(&renew(lead.clone(), &lead_token, 1))
            .await;
        assert_eq!(held(), given);

        // 2. Another member on the SAME spawner node (`laptop/Lead`) is refused even with a valid
        // non-widening token preserving `Muted`.
        let valid_renewal = own
            .attenuate_as(
                laptop,
                vec!["Muted".parse().unwrap()],
                Attenuation {
                    delegate: desktop.node_id(),
                    agent: None,
                    caps: MeshCap::SEND_A2A,
                    scope: narrow_scope.clone(),
                    not_after_ms: own.not_after_ms(),
                },
            )
            .unwrap();
        desk.node
            .inner
            .receive_envelope(&renew(lead, &valid_renewal, 2))
            .await;
        assert_eq!(held(), given);

        // 3. Exact spawner (`laptop/Muted`) dropping `Muted` from delegators is refused.
        desk.node
            .inner
            .receive_envelope(&renew(muted.clone(), &lead_token, 3))
            .await;
        assert_eq!(held(), given);

        // 4. Exact spawner (`laptop/Muted`) widening caps is refused.
        let wider_caps = own
            .attenuate_as(
                laptop,
                vec!["Muted".parse().unwrap()],
                Attenuation {
                    delegate: desktop.node_id(),
                    agent: None,
                    caps: MeshCap::SEND_A2A | MeshCap::DISCOVER,
                    scope: narrow_scope,
                    not_after_ms: own.not_after_ms(),
                },
            )
            .unwrap();
        desk.node
            .inner
            .receive_envelope(&renew(muted.clone(), &wider_caps, 4))
            .await;
        assert_eq!(held(), given);

        // 5. Exact spawner (`laptop/Muted`) widening scope is refused.
        let wider_scope = own
            .attenuate_as(
                laptop,
                vec!["Muted".parse().unwrap()],
                Attenuation {
                    delegate: desktop.node_id(),
                    agent: None,
                    caps: MeshCap::SEND_A2A,
                    scope: vec!["#main".parse().unwrap(), "#ops".parse().unwrap()],
                    not_after_ms: own.not_after_ms(),
                },
            )
            .unwrap();
        desk.node
            .inner
            .receive_envelope(&renew(muted.clone(), &wider_scope, 5))
            .await;
        assert_eq!(held(), given);

        // 6. Control: exact spawner (`laptop/Muted`) preserving delegators and non-widening rights
        // succeeds.
        desk.node
            .inner
            .receive_envelope(&renew(muted, &valid_renewal, 6))
            .await;
        assert_eq!(held(), valid_renewal);
    }

    #[tokio::test]
    async fn renewal_envelope_refuses_compressed_chain_that_widens_delegation_budget() {
        let desk = Desk::start().await;
        let laptop = &desk.laptop;
        let desktop = identity(2);
        let own = desk.mesh.token_of(laptop);
        let narrow_scope = vec![
            "#main".parse().unwrap(),
            TargetPattern::members_of(desktop.node_id()),
        ];
        let hop = |delegate: NodeId, not_after_ms: u64| Attenuation {
            delegate,
            agent: None,
            caps: MeshCap::SEND_A2A,
            scope: narrow_scope.clone(),
            not_after_ms,
        };
        let lead = MemberAddress::new(laptop.node_id(), "Lead".parse().unwrap());

        // 3 counted hops: laptop -> desktop -> laptop -> desktop (remaining budget = 4 - 3 = 1).
        let initial = own
            .attenuate_as(
                laptop,
                vec!["Lead".parse().unwrap()],
                hop(desktop.node_id(), own.not_after_ms() - 1_000),
            )
            .unwrap()
            .attenuate(&desktop, hop(laptop.node_id(), own.not_after_ms() - 1_000))
            .unwrap()
            .attenuate(laptop, hop(desktop.node_id(), own.not_after_ms() - 1_000))
            .unwrap();
        let worker = desk
            .node
            .bus()
            .register(MemberSpec {
                spawned_by: Some(lead.clone()),
                credential: Some(MemberCredential {
                    token: initial.clone(),
                    identity: None,
                }),
                ..MemberSpec::worker("Scout".parse().unwrap(), "agent".parse().unwrap())
            })
            .unwrap();
        let held = || {
            desk.node
                .bus()
                .credential(worker.id())
                .unwrap()
                .token
                .clone()
        };
        let renew = |token: &MeshToken, seq| {
            let body = EnvelopeBody::RenewCredential(Box::new(token.clone()));
            desk.seal(
                lead.clone(),
                desk.member("Scout"),
                &body,
                (&own, laptop),
                seq,
            )
        };

        // Compressed equivalent chain: laptop -> desktop (1 counted hop, remaining = 4 - 1 = 3).
        // Same caps, scope, holder, participant set, and delegator: must still be refused.
        let compressed = own
            .attenuate_as(
                laptop,
                vec!["Lead".parse().unwrap()],
                hop(desktop.node_id(), own.not_after_ms()),
            )
            .unwrap();
        desk.node
            .inner
            .receive_envelope(&renew(&compressed, 1))
            .await;
        assert_eq!(held(), initial);

        // Preserving all 3 counted hops (remaining = 4 - 3 = 1) succeeds.
        let preserved = own
            .attenuate_as(
                laptop,
                vec!["Lead".parse().unwrap()],
                hop(desktop.node_id(), own.not_after_ms()),
            )
            .unwrap()
            .attenuate(&desktop, hop(laptop.node_id(), own.not_after_ms()))
            .unwrap()
            .attenuate(laptop, hop(desktop.node_id(), own.not_after_ms()))
            .unwrap();
        desk.node
            .inner
            .receive_envelope(&renew(&preserved, 2))
            .await;
        assert_eq!(held(), preserved);
    }

    #[tokio::test]
    async fn fresh_delegated_keys_cannot_grow_gates_past_the_per_subject_limit() {
        let desk = Desk::start().await;
        let laptop = &desk.laptop;
        let own = desk.mesh.token_of(laptop);
        let delegates: Vec<_> = (0..=MAX_MEMBERS_PER_NODE)
            .map(|number| {
                let mut secret = [11; 32];
                secret[..8].copy_from_slice(&number.to_be_bytes());
                let key = MeshIdentity::from_secret_bytes(&secret);
                let token = own
                    .attenuate(laptop, rights(&key, &own, MeshCap::SEND_A2A))
                    .unwrap();
                (token, key)
            })
            .collect();
        let envelope = |(token, key): &(MeshToken, MeshIdentity)| {
            let from = MemberAddress::new(key.node_id(), "bot".parse().unwrap());
            let body = EnvelopeBody::DirectMessage(DirectMessage {
                id: MessageId::new(&key.node_id(), 1, 1),
                body: "hello".parse().unwrap(),
                reply_to: None,
                flags: MessageFlags::default(),
            });
            desk.seal(from, desk.member("Scout"), &body, (token, key), 1)
        };
        let (last, others) = delegates.split_last().unwrap();
        for delegate in others {
            assert!(desk.admits(&envelope(delegate)));
        }
        assert_eq!(
            lock(&desk.node.inner.state).gates.len(),
            1,
            "gates must be keyed by enrolled token subject"
        );
        assert!(
            !desk.admits(&envelope(last)),
            "fresh delegated keys bypassed MAX_MEMBERS_PER_NODE"
        );

        desk.clock
            .advance_ms(MAX_ENVELOPE_AGE_MS + MAX_CLOCK_SKEW_MS + 1);
        assert!(desk.admits(&envelope(last)));
    }

    #[tokio::test]
    async fn fresh_delegated_keys_cannot_bypass_the_wake_budget() {
        use crate::{channels::TurnOutcome, roster::MemberState};

        let desk = Desk::start().await;
        let laptop = &desk.laptop;
        let own = desk.mesh.token_of(laptop);
        let scout = desk
            .node
            .bus()
            .register(MemberSpec {
                answers_automatically: false,
                ..MemberSpec::worker("Scout".parse().unwrap(), "agent".parse().unwrap())
            })
            .unwrap();
        let make = |number: usize| {
            let mut secret = [13; 32];
            secret[..8].copy_from_slice(&number.to_be_bytes());
            let key = MeshIdentity::from_secret_bytes(&secret);
            let token = own
                .attenuate(laptop, rights(&key, &own, MeshCap::SEND_A2A))
                .unwrap();
            let from = MemberAddress::new(key.node_id(), "bot".parse().unwrap());
            let body = EnvelopeBody::DirectMessage(DirectMessage {
                id: MessageId::new(&key.node_id(), 1, 1),
                body: "wake up".parse().unwrap(),
                reply_to: None,
                flags: MessageFlags::default(),
            });
            desk.seal(from, desk.member("Scout"), &body, (&token, &key), 1)
        };

        for number in 0..20 {
            desk.node.inner.receive_envelope(&make(number)).await;
            assert!(scout.next_event().await.is_some());
            scout
                .finish_turn(TurnOutcome::Finished("done".into()))
                .await;
        }
        desk.node.inner.receive_envelope(&make(20)).await;
        assert_eq!(
            desk.node.bus().member(scout.id()).unwrap().state,
            MemberState::Idle,
            "21st fresh delegated key bypassed WAKE_BUDGET"
        );
    }

    #[tokio::test]
    async fn enrolled_signers_under_a_delegated_credential_each_have_their_own_wake_budget() {
        use crate::{channels::TurnOutcome, roster::MemberState};

        let desk = Desk::start().await;
        let desktop = identity(2);
        let own = desk.mesh.token_of(&desktop);
        let lead = desk
            .node
            .bus()
            .register(MemberSpec {
                answers_automatically: false,
                ..MemberSpec::worker("Lead".parse().unwrap(), "agent".parse().unwrap())
            })
            .unwrap();

        // Register laptop and server as known enrolled nodes via verified RosterSync certificates.
        for peer in [&desk.laptop, &desk.server] {
            let cert = desk
                .mesh
                .control_plane
                .issue(peer.node_id())
                .unwrap()
                .certificate;
            desk.node
                .inner
                .receive(Frame::RosterSync(Box::new(RosterSync {
                    node: cert,
                    session: 1,
                    complete: true,
                    members: Vec::new(),
                    removed: Vec::new(),
                    left: false,
                })))
                .await
                .unwrap();
        }

        // Both laptop and server act with credentials delegated from desktop (token.subject == desktop).
        let laptop_token = own
            .attenuate(&desktop, rights(&desk.laptop, &own, MeshCap::SEND_A2A))
            .unwrap();
        let server_token = own
            .attenuate(&desktop, rights(&desk.server, &own, MeshCap::SEND_A2A))
            .unwrap();

        let send_from = |peer: &MeshIdentity, token: &MeshToken, seq: u64| {
            let from = MemberAddress::new(peer.node_id(), format!("W{seq}").parse().unwrap());
            let body = EnvelopeBody::DirectMessage(DirectMessage {
                id: MessageId::new(&peer.node_id(), 1, seq),
                body: format!("done {seq}").parse().unwrap(),
                reply_to: None,
                flags: MessageFlags::default(),
            });
            desk.seal(from, desk.member("Lead"), &body, (token, peer), seq)
        };

        // 12 wakes from laptop + 12 wakes from server = 24 wakes total (> 20), all under desktop's
        // root grant, must all wake the idle Lead because each enrolled signer has its own 20.
        let wake_wait = std::time::Duration::from_secs(2);
        for seq in 1..=12_u64 {
            desk.node
                .inner
                .receive_envelope(&send_from(&desk.laptop, &laptop_token, seq))
                .await;
            assert!(
                tokio::time::timeout(wake_wait, lead.next_event())
                    .await
                    .expect("laptop wake timed out")
                    .is_some()
            );
            lead.finish_turn(TurnOutcome::Finished("ok".into())).await;

            desk.node
                .inner
                .receive_envelope(&send_from(&desk.server, &server_token, seq))
                .await;
            assert!(
                tokio::time::timeout(wake_wait, lead.next_event())
                    .await
                    .expect("server wake timed out")
                    .is_some()
            );
            lead.finish_turn(TurnOutcome::Finished("ok".into())).await;
        }

        // Sending 8 more from laptop fills laptop's 20-wake budget; the 21st from laptop is blocked.
        for seq in 13..=20_u64 {
            desk.node
                .inner
                .receive_envelope(&send_from(&desk.laptop, &laptop_token, seq))
                .await;
            assert!(
                tokio::time::timeout(wake_wait, lead.next_event())
                    .await
                    .expect("laptop wake timed out")
                    .is_some()
            );
            lead.finish_turn(TurnOutcome::Finished("ok".into())).await;
        }
        desk.node
            .inner
            .receive_envelope(&send_from(&desk.laptop, &laptop_token, 21))
            .await;
        assert_eq!(
            desk.node.bus().member(lead.id()).unwrap().state,
            MemberState::Idle,
            "21st wake from enrolled signer exceeded WAKE_BUDGET"
        );
    }
}
