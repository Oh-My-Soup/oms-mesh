//! What the node sends: signed envelopes, requests to the router, and their answers.

use std::{
    collections::BTreeSet,
    sync::{Arc, Weak},
};

use async_trait::async_trait;
use tokio::{
    sync::oneshot,
    time::{Instant, timeout},
};

use super::{Inner, State};
use crate::{
    address::{ChannelName, MemberAddress, MemberId},
    channels::{Outgoing, OwnCredential, RelayTicket, Uplink, WorkerRights},
    error::{ErrorCode, MeshError},
    policy::{Target, TargetPattern},
    protocol::{
        EnvelopeBody, EnvelopeHeader, EnvelopeTarget, Frame, OpenedReply, REPLY_DEADLINE,
        RelayEnvelope, RelayReply, ReplyBody,
    },
    runtime::lock,
    token::{Attenuation, MeshToken},
};

/// Most requests that wait for an answer. A new connection may begin with one for each channel and
/// one for each worker.
const MAX_PENDING: usize = 1024;
/// Most workers on other nodes.
const MAX_WORKERS: usize = 256;
/// How often one message is sent, if the receiver has started again or the credential was renewed.
const MAX_ATTEMPTS: u8 = 3;

type Answer = Result<Option<ReplyBody>, MeshError>;

/// Who wants to know what became of an envelope.
#[derive(Debug)]
enum Interest {
    Caller(oneshot::Sender<Answer>),
    /// The envelope renews the credential of this worker.
    Worker(MemberAddress),
    /// The node itself has sent it. A failure is reported.
    Node,
}

/// The content of an envelope, kept until it is answered, because it may have to be signed again.
#[derive(Debug)]
pub(super) struct Letter {
    outgoing: Outgoing,
    interest: Interest,
    attempts: u8,
    /// The run of the receiving node that the last attempt was made out to. No run accepts an
    /// envelope that names none.
    to_session: Option<u64>,
    /// The run that the receiving node has named in its answer. It counts for this letter only: if
    /// the policy hides the node, nobody says when that run has ended.
    named_session: Option<u64>,
    written_at: Instant,
}

impl Letter {
    fn new(outgoing: Outgoing, interest: Interest) -> Box<Self> {
        Box::new(Self {
            outgoing,
            interest,
            attempts: 0,
            to_session: None,
            named_session: None,
            written_at: Instant::now(),
        })
    }

    /// Whether it can be sent again after the node has answered that it is in another run. The
    /// earlier run may have done the work already.
    fn can_go_to_next_run(&self) -> bool {
        let may_have_begun = self.outgoing.body.is_work() && self.to_session.is_some();
        self.attempts < MAX_ATTEMPTS && !may_have_begun
    }

    fn is_over(&self) -> bool {
        let is_unwanted = match &self.interest {
            Interest::Caller(caller) => caller.is_closed(),
            Interest::Worker(_) | Interest::Node => false,
        };
        is_unwanted || self.written_at.elapsed() >= self.outgoing.body.deadline()
    }
}

/// A request that has no answer yet.
#[derive(Debug)]
pub(super) enum Pending {
    Letter(Box<Letter>),
    Request(oneshot::Sender<Result<Frame, MeshError>>),
    /// The router got a new credential.
    Renewal,
    /// The router learned about a service.
    Offer,
}

/// Lets the bus send. It does not keep the node alive.
pub(super) struct NodeUplink(Weak<Inner>);

impl NodeUplink {
    pub(super) fn new(node: &Arc<Inner>) -> Self {
        Self(Arc::downgrade(node))
    }
}

#[async_trait]
impl Uplink for NodeUplink {
    fn relay(&self, outgoing: Outgoing) -> Result<RelayTicket, MeshError> {
        let node = self.0.upgrade().ok_or(MeshError::NotConnected)?;
        let deadline = outgoing.body.deadline();
        let (caller, answer) = oneshot::channel();
        let letter = Letter::new(outgoing, Interest::Caller(caller));
        node.post(&mut lock(&node.state), letter)
            .map_err(|(_, error)| error)?;
        Ok(RelayTicket { answer, deadline })
    }

    async fn await_credential(&self) -> Result<(), MeshError> {
        let node = self.0.upgrade().ok_or(MeshError::NotConnected)?;
        node.await_credential().await
    }

    fn delegate(
        &self,
        worker: &MemberAddress,
        rights: WorkerRights,
    ) -> Result<MeshToken, MeshError> {
        let node = self.0.upgrade().ok_or(MeshError::NotConnected)?;
        let running: BTreeSet<_> = node
            .bus
            .members()
            .into_iter()
            .filter(|record| !record.state.has_ended())
            .map(|record| record.address())
            .collect();
        let mut state = lock(&node.state);
        if state.workers.len() >= MAX_WORKERS {
            state.workers.retain(|worker, _| running.contains(worker));
        }
        if !state.workers.contains_key(worker) && state.workers.len() >= MAX_WORKERS {
            return Err(MeshError::LimitReached {
                what: "workers on other nodes",
                limit: MAX_WORKERS,
            });
        }
        let (token, _) = node.narrow(&state, worker, &rights)?;
        // If somebody has this name already, the other node refuses the new worker, and the old one
        // keeps its rights.
        if !running.contains(worker) {
            state.workers.insert(worker.clone(), rights);
        }
        Ok(token)
    }
}

impl State {
    /// Fails if no more requests can wait for an answer.
    fn make_room(&mut self) -> Result<(), MeshError> {
        if self.link.is_none() {
            return Err(MeshError::NotConnected);
        }
        if self.pending.len() >= MAX_PENDING {
            self.pending.retain(|_, pending| match pending {
                Pending::Letter(letter) => !letter.is_over(),
                Pending::Request(caller) => !caller.is_closed(),
                Pending::Renewal | Pending::Offer => true,
            });
        }
        if self.pending.len() >= MAX_PENDING {
            return Err(MeshError::Busy("the connection to the mesh".into()));
        }
        Ok(())
    }

    /// Sends a request to the router. Its answer ends `pending`.
    pub(super) fn send_request(
        &mut self,
        pending: Pending,
        frame: impl FnOnce(u64) -> Frame,
    ) -> Result<(), MeshError> {
        self.make_room()?;
        let seq = self.next_seq()?;
        let link = self.link.as_ref().ok_or(MeshError::NotConnected)?;
        link.outbox.send(&frame(seq))?;
        self.pending.insert(seq, pending);
        Ok(())
    }

    /// Shows the router the present credential of this node.
    pub(super) fn send_renewal(&mut self) -> Result<(), MeshError> {
        let token = Box::new(self.token.clone());
        self.send_request(Pending::Renewal, |request| Frame::Renew { request, token })
    }
}

impl Inner {
    /// Signs an envelope and puts it in line. Gives the letter back if that is not possible.
    fn post(
        &self,
        state: &mut State,
        mut letter: Box<Letter>,
    ) -> Result<(), (Box<Letter>, MeshError)> {
        let receiver = letter.outgoing.to.node();
        letter.to_session = letter
            .named_session
            .or_else(|| receiver.and_then(|node| state.sessions.get(&node).copied()));
        let sent = self.send_envelope(state, &letter.outgoing, letter.to_session);
        match sent {
            Ok(seq) => {
                letter.attempts = letter.attempts.saturating_add(1);
                state.pending.insert(seq, Pending::Letter(letter));
                Ok(())
            }
            Err(error) => Err((letter, error)),
        }
    }

    fn send_envelope(
        &self,
        state: &mut State,
        outgoing: &Outgoing,
        to_session: Option<u64>,
    ) -> Result<u64, MeshError> {
        state.make_room()?;
        self.send_changes(state)?;
        let (base_token, signer, node_signed) = match &outgoing.credential {
            Some(own) => match &own.identity {
                Some(identity) => (own.token.clone(), identity, false),
                None => (own.token.clone(), &self.identity, true),
            },
            None => (state.token.clone(), &self.identity, true),
        };
        let token = if node_signed && !outgoing.local_ancestors.is_empty() {
            base_token.attenuate_as(
                &self.identity,
                outgoing.local_ancestors.clone(),
                Attenuation {
                    delegate: self.node(),
                    agent: None,
                    caps: base_token.caps(),
                    scope: base_token.scope().to_vec(),
                    not_after_ms: base_token.not_after_ms(),
                },
            )?
        } else {
            base_token
        };
        let seq = state.next_seq()?;
        let header = EnvelopeHeader {
            from: self.bus.address(&outgoing.from),
            to: outgoing.to.clone(),
            session: self.bus.session(),
            seq,
            to_session,
            sent_at_ms: self.bus.now_ms(),
        };
        let envelope = RelayEnvelope::seal(header, token, &outgoing.body, signer)?;
        let link = state.link.as_ref().ok_or(MeshError::NotConnected)?;
        link.outbox
            .send(&Frame::RelayEnvelope(Box::new(envelope)))?;
        Ok(seq)
    }

    /// Sends an envelope of the node itself.
    pub(super) fn announce(&self, state: &mut State, outgoing: Outgoing) {
        if let Err((letter, error)) = self.post(state, Letter::new(outgoing, Interest::Node)) {
            self.settle(state, *letter, Err(error));
        }
    }

    /// Sends a request to the router and waits for its answer.
    pub(super) async fn request(
        &self,
        frame: impl FnOnce(u64) -> Frame,
    ) -> Result<Frame, MeshError> {
        let (caller, answer) = oneshot::channel();
        lock(&self.state).send_request(Pending::Request(caller), frame)?;
        timeout(REPLY_DEADLINE, answer)
            .await
            .map_err(|_| MeshError::Timeout("the answer of the router"))?
            .map_err(|_| MeshError::Closed)?
    }

    // --- Answers ---

    /// Handles the answer of the router to a request.
    pub(super) fn complete(&self, request: u64, answer: Frame) {
        let mut state = lock(&self.state);
        let error = match &answer {
            Frame::Error { code, message, .. } => Some(MeshError::Remote {
                code: *code,
                message: crate::text::Label::shortened(message).to_string(),
            }),
            _ => None,
        };
        match (state.pending.remove(&request), error) {
            // Nobody has signed this, so the other node can have begun the work.
            (Some(Pending::Letter(letter)), Some(error)) if letter.outgoing.body.is_work() => {
                self.settle(&mut state, *letter, Err(error));
            }
            (Some(Pending::Letter(letter)), Some(error)) => self.fail(&mut state, *letter, error),
            (Some(Pending::Letter(letter)), None) => self.settle(&mut state, *letter, Ok(None)),
            (Some(Pending::Request(caller)), error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "whoever asked may have given up"
                )]
                let _ = caller.send(error.map_or(Ok(answer), Err));
            }
            (Some(Pending::Renewal), Some(error)) => {
                self.report
                    .problem("the router refuses the new credential", &error);
            }
            (Some(Pending::Offer), Some(error)) => {
                self.report.problem("the router refuses a service", &error);
            }
            (Some(Pending::Renewal | Pending::Offer), None) | (None, _) => {}
        }
    }

    /// Handles the answer of another node. Fails if the router has changed it or made it up.
    pub(super) fn receive_reply(&self, reply: &RelayReply) -> Result<(), MeshError> {
        let request = reply.request;
        if request.node != self.node() || request.session != self.bus.session() {
            return Err(MeshError::malformed("reply", "it is for another node"));
        }
        let target = match lock(&self.state).pending.get(&request.seq) {
            Some(Pending::Letter(letter)) => Some(letter.outgoing.to.clone()),
            _ => None,
        };
        // Nobody waits for the answer any more, or it answers something that nobody was asked.
        let Some((asked, target)) = target.and_then(|target| Some((target.node()?, target))) else {
            return Ok(());
        };
        let OpenedReply { token, body } = reply.open(&self.trust_root, asked)?;
        // The router can name any node for a service, so the policy has to confirm the choice.
        let service =
            matches!(target, EnvelopeTarget::Service { .. }).then(|| target.policy_target());
        let checked = lock(&self.policy).check_answer(&token, service.as_ref());
        let mut state = lock(&self.state);
        let Some(Pending::Letter(mut letter)) = state.pending.remove(&request.seq) else {
            return Ok(());
        };
        if let Err(error) = checked {
            self.settle(&mut state, *letter, Err(error));
            return Ok(());
        }
        match body {
            ReplyBody::WrongSession { session } => {
                if letter.can_go_to_next_run() {
                    letter.named_session = Some(session);
                    self.repeat(&mut state, letter);
                } else {
                    let error = MeshError::Remote {
                        code: ErrorCode::Unavailable,
                        message: "the node has started again, and nobody knows what became of this"
                            .into(),
                    };
                    self.settle(&mut state, *letter, Err(error));
                }
            }
            ReplyBody::Refused {
                code: ErrorCode::StaleCredential,
                message,
            } => {
                let error = MeshError::Remote {
                    code: ErrorCode::StaleCredential,
                    message,
                };
                self.fail(&mut state, *letter, error);
            }
            body => self.settle(&mut state, *letter, Ok(Some(body))),
        }
        Ok(())
    }

    /// Ends a letter with an error, or keeps it if a new credential can help.
    fn fail(&self, state: &mut State, letter: Letter, error: MeshError) {
        let can_help = error.code() == ErrorCode::StaleCredential;
        if can_help && letter.attempts < MAX_ATTEMPTS && state.stalled.len() < MAX_PENDING {
            state.stalled.push(letter);
            self.refresh_wanted.notify_one();
        } else {
            self.settle(state, letter, Err(error));
        }
    }

    fn repeat(&self, state: &mut State, letter: Box<Letter>) {
        if letter.is_over() {
            return;
        }
        if let Err((letter, error)) = self.post(state, letter) {
            self.settle(state, *letter, Err(error));
        }
    }

    /// Tells whoever is interested what became of a letter.
    fn settle(&self, state: &mut State, letter: Letter, answer: Answer) {
        let is_refused = matches!(answer, Ok(Some(ReplyBody::Refused { .. })));
        let answer = match answer {
            Ok(Some(ReplyBody::Refused { code, message })) => {
                Err(MeshError::Remote { code, message })
            }
            other => other,
        };
        match (letter.interest, answer) {
            (Interest::Caller(caller), answer) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "whoever sent the message may have given up"
                )]
                let _ = caller.send(answer);
            }
            // The worker has ended, or its node does not want this one to look after it. If the
            // node is only out of reach, the worker gets the next credential.
            (Interest::Worker(worker), _) if is_refused => {
                state.workers.remove(&worker);
            }
            (Interest::Node, Err(error)) => {
                self.report
                    .problem("a channel of this node is not shared with the mesh", &error);
            }
            (Interest::Worker(_), _) | (Interest::Node, Ok(_)) => {}
        }
    }

    /// Sends envelopes again whose credentials have been renewed.
    pub(super) fn resend_stalled(&self, state: &mut State) {
        for mut letter in std::mem::take(&mut state.stalled) {
            if letter.is_over() {
                continue;
            }
            if let Some(used) = letter.outgoing.credential.take() {
                let current = self.bus.credential(&letter.outgoing.from);
                let is_renewed = current
                    .as_ref()
                    .is_some_and(|current| current.token != used.token);
                letter.outgoing.credential = Some(used);
                if !is_renewed {
                    // The node that started the worker will send a new one.
                    state.stalled.push(letter);
                    continue;
                }
                letter.outgoing.credential = current;
            }
            self.repeat(state, Box::new(letter));
        }
    }

    // --- Workers on other nodes ---

    /// The part of a credential that a worker on another node gets. It is good for the channels of
    /// the worker, and as far as the credential itself is, for `#main` and the members of both
    /// nodes. Also returns the giver's own credential (if any) captured atomically.
    fn narrow(
        &self,
        state: &State,
        worker: &MemberAddress,
        rights: &WorkerRights,
    ) -> Result<(MeshToken, Option<Arc<OwnCredential>>), MeshError> {
        let own = match &rights.giver {
            Some(giver) => Some(
                self.bus
                    .credential(giver)
                    .ok_or_else(|| MeshError::NotRunning(giver.to_string()))?,
            ),
            None => None,
        };
        let (token, holder, node_signed) = match &own {
            Some(own) => match &own.identity {
                Some(identity) => (&own.token, identity, false),
                None => (&own.token, &self.identity, true),
            },
            None => (&state.token, &self.identity, true),
        };
        let main = ChannelName::main();
        let mut scope: Vec<_> = rights
            .channels
            .iter()
            .filter(|channel| **channel != main)
            .map(|channel| TargetPattern::Exact(Target::Channel(channel.clone())))
            .collect();
        let explicit_scope: Vec<_> = rights
            .channels
            .iter()
            .map(|channel| TargetPattern::Exact(Target::Channel(channel.clone())))
            .collect();
        if !explicit_scope.is_empty() {
            lock(&self.policy).check_delegation_denied(
                self.node(),
                &rights.delegators,
                &explicit_scope,
                rights.caps,
            )?;
        }
        // Nobody has asked for these, so a credential that does not have them is no error.
        let usual = [
            TargetPattern::Exact(Target::Channel(main)),
            TargetPattern::members_of(self.node()),
            TargetPattern::members_of(worker.node),
        ];
        for pattern in &usual {
            for common in token.scope().iter().filter_map(|own| own.common(pattern)) {
                if !scope.contains(&common) {
                    scope.push(common);
                }
            }
        }
        let attenuation = Attenuation {
            delegate: worker.node,
            agent: None,
            caps: rights.caps,
            scope,
            not_after_ms: token.not_after_ms(),
        };
        let delegated = if node_signed {
            token.attenuate_as(holder, rights.delegators.clone(), attenuation)?
        } else {
            token.attenuate(holder, attenuation)?
        };
        Ok((delegated, own))
    }

    /// Gives workers on other nodes new credentials. `is_affected` gets the worker, and the member
    /// whose own credential it has a part of, or `None` if that is the credential of this node.
    pub(super) fn renew_workers(
        &self,
        state: &mut State,
        is_affected: impl Fn(&MemberAddress, Option<&MemberId>) -> bool,
    ) {
        for (worker, rights) in state.workers.clone() {
            if !is_affected(&worker, rights.giver.as_ref()) {
                continue;
            }
            let (token, credential) = match self.narrow(state, &worker, &rights) {
                Ok(narrowed) => narrowed,
                // Nobody can renew the rights of a member that has ended.
                Err(MeshError::NotRunning(_)) => {
                    state.workers.remove(&worker);
                    continue;
                }
                Err(error) => {
                    self.report
                        .problem("the credential of a worker was not renewed", &error);
                    continue;
                }
            };
            let outgoing = Outgoing {
                from: rights.giver.unwrap_or_else(MemberId::main),
                credential,
                local_ancestors: Vec::new(),
                to: EnvelopeTarget::Member(worker.clone()),
                body: EnvelopeBody::RenewCredential(Box::new(token)),
            };
            let letter = Letter::new(outgoing, Interest::Worker(worker));
            if let Err((_, error)) = self.post(state, letter) {
                self.report
                    .problem("the credential of a worker was not renewed", &error);
            }
        }
    }
}
