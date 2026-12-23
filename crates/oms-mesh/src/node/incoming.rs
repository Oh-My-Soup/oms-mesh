//! What the node receives from its router, and how it answers other nodes.

use std::{future::Future, sync::Arc};

use super::Inner;
use crate::{
    address::MemberAddress,
    caps::MeshCap,
    channels::SteerNote,
    error::MeshError,
    identity::NodeId,
    policy::{Access, Target},
    protocol::{
        EnvelopeBody, EnvelopeId, EnvelopeTarget, Frame, MAX_CLOCK_SKEW_MS, OpenedEnvelope,
        RelayEnvelope, RelayReply, ReplyBody, RosterSync, SpawnWorker,
    },
    roster::MAX_MEMBERS_PER_NODE,
    runtime::lock,
    text::Label,
    token::MeshToken,
};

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
                self.note_session(&sync);
                self.bus.apply_roster(*sync)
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
        self.accept_once(&opened)?;
        Ok(opened)
    }

    /// Fails if this node has accepted the envelope before.
    ///
    /// An agent with a key of its own signs its numbers itself. They count for that key only, so it
    /// cannot use up those of its node.
    fn accept_once(&self, envelope: &OpenedEnvelope) -> Result<(), MeshError> {
        let header = &envelope.header;
        let (node, signer) = (header.from.node, envelope.token.holder());
        let mut state = lock(&self.state);
        let gates = state.gates.entry(node).or_default();
        let agents = gates.keys().filter(|key| **key != node).count();
        if signer != node && !gates.contains_key(&signer) && agents >= MAX_MEMBERS_PER_NODE {
            return Err(MeshError::LimitReached {
                what: "agents of one node with keys of their own",
                limit: MAX_MEMBERS_PER_NODE,
            });
        }
        gates
            .entry(signer)
            .or_default()
            .accept(header.session, header.seq)
            .map_err(MeshError::Credential)
    }

    async fn dispatch(self: &Arc<Self>, id: EnvelopeId, opened: OpenedEnvelope) {
        let OpenedEnvelope {
            header,
            token,
            body,
        } = opened;
        let from = header.from;
        let reply = match (body, header.to) {
            (EnvelopeBody::DirectMessage(message), EnvelopeTarget::Member(to)) => {
                let received = self
                    .bus
                    .receive_direct(from, to, header.sent_at_ms, message);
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
                let received =
                    self.bus
                        .receive_channel_event(from, channel, header.sent_at_ms, event, caps);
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
                done(self.bus.receive_steer(&to.member, note))
            }
            (EnvelopeBody::StopMember(stop), EnvelopeTarget::Member(to)) => {
                done(self.bus.receive_stop(&from, &to.member, stop.reason))
            }
            (EnvelopeBody::RenewCredential(credential), EnvelopeTarget::Member(to)) => {
                let renewed = self
                    .check_delegated(&credential, token.subject())
                    .and_then(|()| self.bus.renew_credential(&to.member, *credential));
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
                        return self.start_job(id, |node| {
                            node.spawn_worker(from, to, header.sent_at_ms, *request)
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
    ) -> ReplyBody {
        self.bus
            .receive_spawn(from, to.member, sent_at_ms, request)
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
        let reply = RelayReply::seal(id, body, &self.identity)?;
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
    use oms_sdk::{Clock, SystemClock};

    use super::*;
    use crate::{
        channels::{BusConfig, ChannelBus, MessageId},
        control_plane::{ControlPlane, ControlPlaneConfig, ControlPlaneLink},
        identity::MeshIdentity,
        node::{MeshNode, NodeConfig, RouterChoice},
        policy::{PolicyRule, SubjectPattern, TargetPattern},
        protocol::{DirectMessage, EnvelopeHeader, MessageFlags},
        report::Report,
        token::Attenuation,
    };

    /// An agent with a key of its own can sign any numbers that it likes.
    #[tokio::test]
    async fn an_agent_cannot_use_up_the_numbers_of_its_node() {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let [root, desktop, laptop, courier] =
            [1, 2, 3, 4].map(|byte| MeshIdentity::from_secret_bytes(&[byte; 32]));
        let control_plane =
            ControlPlane::open(ControlPlaneConfig::in_memory(root, Arc::clone(&clock)))
                .await
                .unwrap();
        for (node, name) in [(&desktop, "desktop"), (&laptop, "laptop")] {
            control_plane
                .register_node(node.node_id(), name.parse().unwrap())
                .await
                .unwrap();
        }
        control_plane
            .add_rule(PolicyRule::allow(
                SubjectPattern::Any,
                TargetPattern::Any,
                MeshCap::ALL,
            ))
            .await
            .unwrap();
        let bus = ChannelBus::open(BusConfig {
            node: desktop.node_id(),
            session: 7,
            clock,
            transcript: None,
            host: None,
        })
        .await
        .unwrap();
        let config = NodeConfig {
            identity: desktop,
            control_plane: ControlPlaneLink::Local(control_plane.clone()),
            router: RouterChoice::Assigned,
            name: None,
            invite: None,
        };
        let node = MeshNode::start(config, bus, Report::silent())
            .await
            .unwrap();

        let own = control_plane.issue(laptop.node_id()).unwrap().token;
        let rights = Attenuation {
            delegate: courier.node_id(),
            agent: Some("Courier".parse().unwrap()),
            caps: MeshCap::SEND_A2A,
            scope: vec![TargetPattern::Any],
            not_after_ms: own.not_after_ms(),
        };
        let passed_on = own.attenuate(&laptop, rights).unwrap();
        let envelope = |from: &str, token: &MeshToken, signer: &MeshIdentity, number: u64| {
            let header = EnvelopeHeader {
                from: MemberAddress::new(laptop.node_id(), from.parse().unwrap()),
                to: EnvelopeTarget::Member(MemberAddress::new(
                    node.node(),
                    "Scout".parse().unwrap(),
                )),
                session: number,
                seq: number,
                to_session: Some(7),
                sent_at_ms: node.bus().now_ms(),
            };
            let body = EnvelopeBody::DirectMessage(DirectMessage {
                id: MessageId::new(&laptop.node_id(), 1, number),
                body: "hello".parse().unwrap(),
                reply_to: None,
                flags: MessageFlags::default(),
            });
            RelayEnvelope::seal(header, token.clone(), &body, signer).unwrap()
        };
        let admits = |envelope: &RelayEnvelope| node.inner.admit(envelope).is_ok();

        let last = envelope("Courier", &passed_on, &courier, u64::MAX);
        assert!(admits(&last));
        assert!(!admits(&last), "it was accepted before");
        let first = envelope("Lead", &own, &laptop, 1);
        assert!(admits(&first));
        assert!(!admits(&first), "it was accepted before");
    }
}
