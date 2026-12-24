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
    channels::{
        Outgoing, OwnCredential, RelayTicket, RemoteSpawn, Uplink, WorkerRights, same_name,
    },
    error::{ErrorCode, MeshError},
    policy::{Target, TargetPattern},
    protocol::{
        EnvelopeBody, EnvelopeHeader, EnvelopeTarget, Frame, OpenedReply, REPLY_DEADLINE,
        RelayEnvelope, RelayReply, ReplyBody, SpawnWorker,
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

/// Metadata for an unconfirmed `SpawnWorker` envelope so it is promoted into `State::workers`
/// only once `ReplyBody::Spawned` arrives, and its inner credential can be re-narrowed on retry.
#[derive(Debug, Clone)]
struct PendingSpawn {
    worker: MemberAddress,
    rights: WorkerRights,
    /// The parent token used to mint the embedded `SpawnWorker.credential`, so we can tell on
    /// confirmation whether a credential rotation happened while the spawn was in flight.
    parent_token: MeshToken,
}

/// The content of an envelope, kept until it is answered, because it may have to be signed again.
#[derive(Debug)]
pub(super) struct Letter {
    outgoing: Outgoing,
    interest: Interest,
    spawn: Option<PendingSpawn>,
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
            spawn: None,
            attempts: 0,
            to_session: None,
            named_session: None,
            written_at: Instant::now(),
        })
    }

    pub(super) fn has_node_credential(&self) -> bool {
        self.outgoing.credential.is_none()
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

    fn spawn_worker(&self, spawn: RemoteSpawn) -> Result<RelayTicket, MeshError> {
        let node = self.0.upgrade().ok_or(MeshError::NotConnected)?;
        let running: BTreeSet<_> = node
            .bus
            .members()
            .into_iter()
            .filter(|record| !record.state.has_ended())
            .map(|record| record.address())
            .collect();
        let mut state = lock(&node.state);
        let in_flight = state.pending_spawn_count();
        if state.workers.len().saturating_add(in_flight) >= MAX_WORKERS {
            state.workers.retain(|worker, _| running.contains(worker));
            state.prune_over();
        }
        let in_flight = state.pending_spawn_count();
        let replaces_existing = state.workers.keys().any(|existing| {
            existing.node == spawn.worker.node && same_name(&existing.member, &spawn.worker.member)
        });
        if !replaces_existing && state.workers.len().saturating_add(in_flight) >= MAX_WORKERS {
            return Err(MeshError::LimitReached {
                what: "workers on other nodes",
                limit: MAX_WORKERS,
            });
        }
        let (credential, parent_token, _) = node.narrow(
            &state,
            &spawn.worker,
            &spawn.rights,
            spawn.credential.as_ref(),
        )?;
        let body = EnvelopeBody::SpawnWorker(Box::new(SpawnWorker {
            role: spawn.role,
            model: spawn.model,
            task: spawn.task,
            channels: spawn.rights.channels.iter().cloned().collect(),
            capabilities: spawn.rights.caps,
            credential,
        }));
        let deadline = body.deadline();
        let outgoing = Outgoing {
            from: spawn.from,
            credential: spawn.credential,
            local_ancestors: spawn.local_ancestors,
            to: EnvelopeTarget::Member(spawn.worker.clone()),
            body,
        };
        let (caller, answer) = oneshot::channel();
        let mut letter = Letter::new(outgoing, Interest::Caller(caller));
        letter.spawn = Some(PendingSpawn {
            worker: spawn.worker,
            rights: spawn.rights,
            parent_token,
        });
        node.post(&mut state, letter).map_err(|(_, error)| error)?;
        Ok(RelayTicket { answer, deadline })
    }
}

impl State {
    fn pending_spawn_count(&self) -> usize {
        let in_pending = self
            .pending
            .values()
            .filter(|pending| matches!(pending, Pending::Letter(letter) if letter.spawn.is_some()))
            .count();
        let in_stalled = self
            .stalled
            .iter()
            .filter(|letter| letter.spawn.is_some())
            .count();
        in_pending.saturating_add(in_stalled)
    }

    /// Drops pending and stalled entries whose caller has gone or whose deadline has elapsed.
    fn prune_over(&mut self) {
        self.pending.retain(|_, pending| match pending {
            Pending::Letter(letter) => !letter.is_over(),
            Pending::Request(caller) => !caller.is_closed(),
            Pending::Renewal | Pending::Offer => true,
        });
        self.stalled.retain(|letter| !letter.is_over());
    }

    /// Fails if no more requests can wait for an answer.
    fn make_room(&mut self) -> Result<(), MeshError> {
        if self.link.is_none() {
            return Err(MeshError::NotConnected);
        }
        if self.pending.len() >= MAX_PENDING {
            self.prune_over();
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
        if can_help && letter.attempts < MAX_ATTEMPTS {
            if state.stalled.len() >= MAX_PENDING {
                state.stalled.retain(|stalled| !stalled.is_over());
            }
            if state.stalled.len() < MAX_PENDING {
                state.stalled.push(letter);
                self.refresh_wanted.notify_one();
                return;
            }
        }
        self.settle(state, letter, Err(error));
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
    fn settle(&self, state: &mut State, letter: Letter, mut answer: Answer) {
        let is_refused = matches!(answer, Ok(Some(ReplyBody::Refused { .. })));
        if let (Some(pending_spawn), Ok(Some(ReplyBody::Spawned(member)))) = (letter.spawn, &answer)
        {
            if same_name(member, &pending_spawn.worker.member) {
                let confirmed = MemberAddress::new(pending_spawn.worker.node, member.clone());
                let prior = (!state.workers.contains_key(&confirmed))
                    .then(|| {
                        state
                            .workers
                            .keys()
                            .find(|existing| {
                                existing.node == confirmed.node
                                    && same_name(&existing.member, &confirmed.member)
                            })
                            .cloned()
                    })
                    .flatten();
                let fits = state.workers.contains_key(&confirmed)
                    || prior.is_some()
                    || state.workers.len() < MAX_WORKERS;
                if fits {
                    if let Some(prior) = prior {
                        state.workers.remove(&prior);
                    }
                    let rotated = self.parent_token_changed(state, &pending_spawn);
                    state
                        .workers
                        .insert(confirmed.clone(), pending_spawn.rights);
                    if rotated {
                        self.renew_workers(state, |worker, _| *worker == confirmed);
                    }
                } else {
                    answer = Err(MeshError::LimitReached {
                        what: "workers on other nodes",
                        limit: MAX_WORKERS,
                    });
                }
            } else {
                answer = Err(MeshError::malformed(
                    "reply",
                    &format!(
                        "expected spawned worker `{}`, got `{member}`",
                        pending_spawn.worker.member
                    ),
                ));
            }
        }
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

    fn parent_token_changed(&self, state: &State, pending: &PendingSpawn) -> bool {
        match &pending.rights.giver {
            None => state.token != pending.parent_token,
            Some(giver) => self
                .bus
                .credential(giver)
                .is_some_and(|own| own.token != pending.parent_token),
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
            if let (Some(pending_spawn), EnvelopeBody::SpawnWorker(request)) =
                (&mut letter.spawn, &mut letter.outgoing.body)
            {
                match self.narrow(
                    state,
                    &pending_spawn.worker,
                    &pending_spawn.rights,
                    letter.outgoing.credential.as_ref(),
                ) {
                    Ok((delegated, parent_token, _)) => {
                        request.credential = delegated;
                        pending_spawn.parent_token = parent_token;
                    }
                    Err(error) => {
                        self.settle(state, letter, Err(error));
                        continue;
                    }
                }
            }
            if let (Interest::Worker(worker), EnvelopeBody::RenewCredential(token)) =
                (&letter.interest, &mut letter.outgoing.body)
            {
                let Some(rights) = state.workers.get(worker).cloned() else {
                    continue;
                };
                match self.narrow(state, worker, &rights, letter.outgoing.credential.as_ref()) {
                    Ok((delegated, _, _)) => **token = delegated,
                    Err(MeshError::NotRunning(_)) => {
                        state.workers.remove(worker);
                        continue;
                    }
                    Err(error) => {
                        self.report
                            .problem("the credential of a worker was not renewed", &error);
                        continue;
                    }
                }
            }
            self.repeat(state, Box::new(letter));
        }
    }

    // --- Workers on other nodes ---

    /// The part of a credential that a worker on another node gets. It is good for the channels of
    /// the worker, and as far as the credential itself is, for `#main` and the members of both
    /// nodes. Also returns the parent token narrowed from and the giver's own credential (if any).
    fn narrow(
        &self,
        state: &State,
        worker: &MemberAddress,
        rights: &WorkerRights,
        captured: Option<&Arc<OwnCredential>>,
    ) -> Result<(MeshToken, MeshToken, Option<Arc<OwnCredential>>), MeshError> {
        let own = match (captured, &rights.giver) {
            (Some(own), _) => Some(Arc::clone(own)),
            (None, Some(giver)) => Some(
                self.bus
                    .credential(giver)
                    .ok_or_else(|| MeshError::NotRunning(giver.to_string()))?,
            ),
            (None, None) => None,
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
        Ok((delegated, token.clone(), own))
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
            let (token, _, credential) = match self.narrow(state, &worker, &rights, None) {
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
                from: rights.spawner,
                credential,
                local_ancestors: rights.local_ancestors,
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use oms_sdk::SystemClock;
    use tokio::time::Duration;

    use super::*;
    use crate::{
        caps::MeshCap,
        channels::{MemberSpec, SpawnRequest},
        identity::MeshIdentity,
        node::{
            RouterChoice,
            test_mesh::{TestMesh, identity},
        },
        policy::{PolicyRule, SubjectPattern},
        protocol::{
            Attached, Connection, IDLE_DEADLINE, RelayEnvelope, RelayReply, RouterAddress, accept,
        },
        text::Label,
        transport::{Endpoint, MeshListener},
    };

    const SOON: Duration = Duration::from_secs(10);

    /// A router controlled by the test so in-flight `SpawnWorker` races are deterministic.
    struct SpawnRouter {
        mesh: TestMesh,
        router: MeshIdentity,
        lab: MeshIdentity,
        desktop: MeshIdentity,
        listener: MeshListener,
        endpoint: Endpoint,
    }

    impl SpawnRouter {
        async fn start() -> Self {
            let [router, lab, desktop] = [2, 3, 4].map(identity);
            let everything =
                PolicyRule::allow(SubjectPattern::Any, TargetPattern::Any, MeshCap::ALL);
            let mesh = TestMesh::start(
                Arc::new(SystemClock),
                &[(&router, "router"), (&lab, "lab"), (&desktop, "desktop")],
                vec![everything],
            )
            .await;
            let listener = MeshListener::bind(&Endpoint::Tcp("127.0.0.1:0".into()))
                .await
                .unwrap();
            Self {
                mesh,
                router,
                lab,
                desktop,
                endpoint: listener.endpoint().unwrap(),
                listener,
            }
        }

        async fn connect_lab(&mut self) -> (crate::node::MeshNode, Connection) {
            let choice = RouterChoice::Fixed(RouterAddress {
                node: self.router.node_id(),
                endpoint: self.endpoint.clone(),
            });
            let node = self.mesh.node(&self.lab, choice).await;
            let mut connection = timeout(SOON, async {
                loop {
                    let stream = self.listener.accept().await.unwrap();
                    let Ok(mut conn) = accept(stream, &self.router).await else {
                        continue;
                    };
                    let Ok(Some(Frame::Attach { request, .. })) =
                        conn.reader.receive(IDLE_DEADLINE).await
                    else {
                        continue;
                    };
                    let attached = Attached {
                        credential: Some(self.mesh.token_of(&self.router)),
                        channels: Vec::new(),
                    };
                    conn.writer
                        .send(&Frame::Attached {
                            request,
                            attached: Box::new(attached),
                        })
                        .await
                        .unwrap();
                    return conn;
                }
            })
            .await
            .unwrap();
            node.connected(SOON).await.unwrap();
            // Drain initial RosterSync.
            timeout(SOON, connection.reader.receive(IDLE_DEADLINE))
                .await
                .unwrap()
                .unwrap();
            (node, connection)
        }

        fn reply_from_desktop(&self, envelope: &RelayEnvelope, body: &ReplyBody) -> Frame {
            let token = self.mesh.token_of(&self.desktop);
            let reply = RelayReply::seal(envelope.header.id(), token, body, &self.desktop).unwrap();
            Frame::RelayReply(Box::new(reply))
        }

        fn spawn_request(&self) -> SpawnRequest {
            let worker =
                MemberAddress::new(self.desktop.node_id(), "Visitor".parse().unwrap()).into();
            SpawnRequest {
                member: worker,
                role: "guest".parse().unwrap(),
                model: None,
                task: "hello".parse().unwrap(),
                channels: BTreeSet::new(),
                capabilities: MeshCap::worker(),
            }
        }
    }

    async fn next_envelope(conn: &mut Connection) -> Box<RelayEnvelope> {
        timeout(SOON, async {
            loop {
                match conn.reader.receive(IDLE_DEADLINE).await.unwrap().unwrap() {
                    Frame::RelayEnvelope(envelope)
                        if matches!(envelope.header.to, EnvelopeTarget::Channel(_)) =>
                    {
                        conn.writer
                            .send(&Frame::Ack {
                                request: envelope.header.seq,
                            })
                            .await
                            .unwrap();
                    }
                    Frame::RelayEnvelope(envelope) => return envelope,
                    Frame::Renew { request, .. } => {
                        conn.writer.send(&Frame::Ack { request }).await.unwrap();
                    }
                    _ => {}
                }
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_stalled_spawn_worker_re_narrows_its_inner_credential_after_epoch_bump() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let req = harness.spawn_request();
        let bus = lab.bus().clone();
        let lead_id = lead.id().clone();
        let mut spawning = tokio::spawn(async move { bus.spawn(&lead_id, req).await });

        let first = next_envelope(&mut conn).await;
        let opened = first
            .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
            .unwrap();
        let EnvelopeBody::SpawnWorker(first_spawn) = opened.body else {
            panic!("expected SpawnWorker, got {:?}", opened.body);
        };
        assert_eq!(first_spawn.credential.grant().policy_epoch, 1);

        // Bump policy epoch before desktop admits attempt #1, refuse attempt #1 as StaleCredential,
        // and deliver RevokeEpoch so lab refreshes and retries the stalled SpawnWorker.
        let new_epoch = harness
            .mesh
            .control_plane
            .bump_policy_epoch()
            .await
            .unwrap();
        let refused = harness.reply_from_desktop(
            &first,
            &ReplyBody::Refused {
                code: ErrorCode::StaleCredential,
                message: "it was issued before the policy changed".into(),
            },
        );
        conn.writer.send(&refused).await.unwrap();
        let signed_policy = harness.mesh.control_plane.watch_policy().borrow().clone();
        conn.writer
            .send(&Frame::RevokeEpoch(Box::new((*signed_policy).clone())))
            .await
            .unwrap();

        // Attempt #2 must carry the renewed epoch on BOTH the outer envelope AND inner credential.
        let second = next_envelope(&mut conn).await;
        let opened = second
            .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
            .unwrap();
        let EnvelopeBody::SpawnWorker(second_spawn) = opened.body else {
            panic!("expected retried SpawnWorker, got {:?}", opened.body);
        };
        assert_eq!(second.token.grant().policy_epoch, new_epoch);
        assert_eq!(
            second_spawn.credential.grant().policy_epoch,
            new_epoch,
            "stalled SpawnWorker kept stale epoch in inner credential"
        );

        let ok =
            harness.reply_from_desktop(&second, &ReplyBody::Spawned("Visitor".parse().unwrap()));
        conn.writer.send(&ok).await.unwrap();
        let spawned = timeout(SOON, &mut spawning)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(spawned.member.as_str(), "Visitor");
    }

    #[tokio::test]
    async fn a_refresh_while_spawn_is_in_flight_does_not_evict_the_worker_from_renewals() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let req = harness.spawn_request();
        let bus = lab.bus().clone();
        let lead_id = lead.id().clone();
        let mut spawning = tokio::spawn(async move { bus.spawn(&lead_id, req).await });

        // Capture SpawnWorker in flight (before desktop has created Visitor).
        let spawn_env = next_envelope(&mut conn).await;
        let worker_addr = MemberAddress::new(harness.desktop.node_id(), "Visitor".parse().unwrap());

        // Trigger a policy bump and send RevokeEpoch to lab while SpawnWorker is still in flight.
        let epoch2 = harness
            .mesh
            .control_plane
            .bump_policy_epoch()
            .await
            .unwrap();
        let signed_policy = harness.mesh.control_plane.watch_policy().borrow().clone();
        conn.writer
            .send(&Frame::RevokeEpoch(Box::new((*signed_policy).clone())))
            .await
            .unwrap();

        // Wait until lab refreshes its credential to epoch 2, then give any premature
        // RenewCredential a moment to arrive while SpawnWorker is still unconfirmed.
        let mut saw_renew = false;
        let premature_window = Duration::from_millis(100);
        loop {
            let wait = if saw_renew { premature_window } else { SOON };
            match timeout(wait, conn.reader.receive(IDLE_DEADLINE)).await {
                Err(_) if saw_renew => break,
                Err(elapsed) => {
                    panic!("timed out waiting for lab to renew to epoch {epoch2}: {elapsed}")
                }
                Ok(frame) => match frame.unwrap().unwrap() {
                    Frame::Renew { request, token } => {
                        conn.writer.send(&Frame::Ack { request }).await.unwrap();
                        if token.grant().policy_epoch == epoch2 {
                            saw_renew = true;
                        }
                    }
                    Frame::RelayEnvelope(env) => {
                        let opened = env
                            .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
                            .unwrap();
                        if matches!(opened.body, EnvelopeBody::RenewCredential(_)) {
                            let not_found = harness.reply_from_desktop(
                                &env,
                                &ReplyBody::Refused {
                                    code: ErrorCode::NotFound,
                                    message: "there is no member `Visitor`".into(),
                                },
                            );
                            conn.writer.send(&not_found).await.unwrap();
                            panic!(
                                "lab sent premature RenewCredential before SpawnWorker was confirmed"
                            );
                        }
                    }
                    _ => {}
                },
            }
        }

        // Now desktop finishes SpawnWorker and replies Spawned.
        let spawned_reply =
            harness.reply_from_desktop(&spawn_env, &ReplyBody::Spawned("Visitor".parse().unwrap()));
        conn.writer.send(&spawned_reply).await.unwrap();
        timeout(SOON, &mut spawning)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // Because lab rotated to epoch 2 while SpawnWorker was in flight, lab must immediately
        // promote Visitor into state.workers and send an epoch-2 RenewCredential.
        assert!(lock(&lab.inner.state).workers.contains_key(&worker_addr));
        let renew_env = next_envelope(&mut conn).await;
        let opened = renew_env
            .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
            .unwrap();
        let EnvelopeBody::RenewCredential(renewed) = opened.body else {
            panic!("expected immediate RenewCredential, got {:?}", opened.body);
        };
        assert_eq!(renewed.grant().policy_epoch, epoch2);
        conn.writer
            .send(&harness.reply_from_desktop(&renew_env, &ReplyBody::Done))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_mismatched_spawn_reply_is_rejected_without_growing_or_overwriting_workers() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();

        let spawn_named = |name: &str, caps: MeshCap| SpawnRequest {
            member: MemberAddress::new(harness.desktop.node_id(), name.parse().unwrap()).into(),
            role: "guest".parse().unwrap(),
            model: None,
            task: "hello".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: caps,
        };

        // Legitimately confirm `Visitor` and `Existing` with distinct rights.
        for (name, caps) in [
            ("Visitor", MeshCap::worker()),
            ("Existing", MeshCap::SEND_A2A),
        ] {
            let bus = lab.bus().clone();
            let lead_id = lead.id().clone();
            let req = spawn_named(name, caps);
            let mut spawning = tokio::spawn(async move { bus.spawn(&lead_id, req).await });
            let env = next_envelope(&mut conn).await;
            conn.writer
                .send(&harness.reply_from_desktop(&env, &ReplyBody::Spawned(name.parse().unwrap())))
                .await
                .unwrap();
            timeout(SOON, &mut spawning)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        let existing_addr =
            MemberAddress::new(harness.desktop.node_id(), "Existing".parse().unwrap());
        let visitor_addr =
            MemberAddress::new(harness.desktop.node_id(), "Visitor".parse().unwrap());
        assert_eq!(
            lock(&lab.inner.state)
                .workers
                .get(&existing_addr)
                .unwrap()
                .caps,
            MeshCap::SEND_A2A
        );

        // Malicious peer replies with arbitrary mismatched names on repeated spawns of `Visitor`:
        // neither inserts new entries nor overwrites `Existing`.
        for forged in ["Bogus1", "Bogus2", "Existing"] {
            let bus = lab.bus().clone();
            let lead_id = lead.id().clone();
            let req = spawn_named("Visitor", MeshCap::ALL);
            let mut spawning = tokio::spawn(async move { bus.spawn(&lead_id, req).await });
            let env = next_envelope(&mut conn).await;
            conn.writer
                .send(
                    &harness.reply_from_desktop(&env, &ReplyBody::Spawned(forged.parse().unwrap())),
                )
                .await
                .unwrap();
            let outcome = timeout(SOON, &mut spawning).await.unwrap().unwrap();
            assert!(
                matches!(outcome, Err(MeshError::Malformed { .. })),
                "mismatched Spawned({forged}) should fail Malformed, got {outcome:?}"
            );
        }
        {
            let state = lock(&lab.inner.state);
            assert_eq!(state.workers.len(), 2);
            assert_eq!(
                state.workers.get(&existing_addr).unwrap().caps,
                MeshCap::SEND_A2A,
                "mismatched reply overwrote unrelated worker's rights"
            );
        }

        // Fill `state.workers` (and `lab`'s view of desktop's live roster) to MAX_WORKERS so
        // `spawn_worker` cannot GC them, then verify:
        // 1. A case-variant reply (`visitor` for `Visitor`) replaces `Visitor` without exceeding MAX_WORKERS.
        // 2. `settle` refuses inserting a new key when `state.workers` is already full.
        let mut live_records = Vec::with_capacity(MAX_WORKERS);
        {
            let mut state = lock(&lab.inner.state);
            let template = state.workers.get(&visitor_addr).unwrap().clone();
            for index in 0..MAX_WORKERS {
                if state.workers.len() >= MAX_WORKERS {
                    break;
                }
                let addr = MemberAddress::new(
                    harness.desktop.node_id(),
                    format!("Filler{index}").parse().unwrap(),
                );
                state
                    .workers
                    .entry(addr)
                    .or_insert_with(|| template.clone());
            }
            assert_eq!(state.workers.len(), MAX_WORKERS);
            for addr in state.workers.keys() {
                live_records.push(crate::roster::MemberRecord {
                    member_id: addr.member.clone(),
                    node_id: addr.node,
                    role: Label::default(),
                    model: None,
                    state: crate::roster::MemberState::Idle,
                    channels: BTreeSet::new(),
                    capabilities: MeshCap::worker(),
                    waiting_for: None,
                    spawned_by: None,
                    updated_at_ms: 1,
                });
            }
        }
        let desktop_cert = harness
            .mesh
            .control_plane
            .issue(harness.desktop.node_id())
            .unwrap()
            .certificate;
        lab.bus()
            .apply_roster(crate::protocol::RosterSync {
                node: desktop_cert,
                session: 1,
                complete: true,
                members: live_records,
                removed: Vec::new(),
                left: false,
            })
            .unwrap();
        let bus = lab.bus().clone();
        let lead_id = lead.id().clone();
        let req = spawn_named("Visitor", MeshCap::worker());
        let mut spawning = tokio::spawn(async move { bus.spawn(&lead_id, req).await });
        let env = next_envelope(&mut conn).await;
        conn.writer
            .send(
                &harness.reply_from_desktop(&env, &ReplyBody::Spawned("visitor".parse().unwrap())),
            )
            .await
            .unwrap();
        let confirmed = timeout(SOON, &mut spawning)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(confirmed.member.as_str(), "visitor");
        {
            let state = lock(&lab.inner.state);
            assert_eq!(state.workers.len(), MAX_WORKERS);
            assert!(!state.workers.contains_key(&visitor_addr));
            assert!(state.workers.contains_key(&confirmed));
        }

        // Directly verify settle enforces MAX_WORKERS when a new key arrives at capacity.
        let overflow_addr =
            MemberAddress::new(harness.desktop.node_id(), "Overflow".parse().unwrap());
        let (tx, rx) = oneshot::channel();
        let template_rights = lock(&lab.inner.state)
            .workers
            .get(&existing_addr)
            .unwrap()
            .clone();
        let parent_token = lock(&lab.inner.state).token.clone();
        let mut letter = Letter::new(
            Outgoing {
                from: lead.id().clone(),
                credential: None,
                local_ancestors: Vec::new(),
                to: EnvelopeTarget::Member(overflow_addr.clone()),
                body: EnvelopeBody::RenewCredential(Box::new(parent_token.clone())),
            },
            Interest::Caller(tx),
        );
        letter.spawn = Some(PendingSpawn {
            worker: overflow_addr.clone(),
            rights: template_rights,
            parent_token,
        });
        {
            let mut state = lock(&lab.inner.state);
            lab.inner.settle(
                &mut state,
                *letter,
                Ok(Some(ReplyBody::Spawned("Overflow".parse().unwrap()))),
            );
            assert_eq!(state.workers.len(), MAX_WORKERS);
            assert!(!state.workers.contains_key(&overflow_addr));
        }
        let settled = rx.await.unwrap();
        assert!(
            matches!(
                settled,
                Err(MeshError::LimitReached {
                    limit: MAX_WORKERS,
                    ..
                })
            ),
            "settle at capacity should fail LimitReached, got {settled:?}"
        );
    }

    #[tokio::test]
    async fn dead_or_stalled_pending_spawns_do_not_exhaust_the_worker_limit() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();

        let spawn_named = |name: String| SpawnRequest {
            member: MemberAddress::new(harness.desktop.node_id(), name.parse().unwrap()).into(),
            role: "guest".parse().unwrap(),
            model: None,
            task: "hello".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
        };

        // Leave 200 cancelled PendingSpawn letters in `state.pending` (unresponsive peer never
        // replies) and 56 cancelled PendingSpawn letters in `state.stalled` (simulating stalled
        // spawns awaiting guest renewal) so total in-flight count equals MAX_WORKERS.
        let pending_count = MAX_WORKERS - 56;
        for index in 0..pending_count {
            let bus = lab.bus().clone();
            let lead_id = lead.id().clone();
            let req = spawn_named(format!("Ghost{index}"));
            let handle = tokio::spawn(async move { bus.spawn(&lead_id, req).await });
            let _ = next_envelope(&mut conn).await;
            handle.abort();
            assert!(handle.await.is_err());
        }
        {
            let mut state = lock(&lab.inner.state);
            let parent_token = state.token.clone();
            for index in pending_count..MAX_WORKERS {
                let worker = MemberAddress::new(
                    harness.desktop.node_id(),
                    format!("Stalled{index}").parse().unwrap(),
                );
                let (caller, rx) = oneshot::channel();
                drop(rx);
                let mut letter = Letter::new(
                    Outgoing {
                        from: lead.id().clone(),
                        credential: None,
                        local_ancestors: Vec::new(),
                        to: EnvelopeTarget::Member(worker.clone()),
                        body: EnvelopeBody::RenewCredential(Box::new(parent_token.clone())),
                    },
                    Interest::Caller(caller),
                );
                letter.spawn = Some(PendingSpawn {
                    worker,
                    rights: WorkerRights {
                        spawner: lead.id().clone(),
                        giver: None,
                        local_ancestors: Vec::new(),
                        delegators: vec![lead.id().clone()],
                        caps: MeshCap::worker(),
                        channels: BTreeSet::new(),
                    },
                    parent_token: parent_token.clone(),
                });
                state.stalled.push(*letter);
            }
            assert_eq!(state.pending_spawn_count(), MAX_WORKERS);
        }

        // Now all MAX_WORKERS pending/stalled spawns have closed callers (`is_over()`). A brand-new
        // spawn must prune them and succeed rather than failing with LimitReached { limit: 256 }.
        let bus = lab.bus().clone();
        let lead_id = lead.id().clone();
        let fresh_req = spawn_named("Fresh".into());
        let mut fresh = tokio::spawn(async move { bus.spawn(&lead_id, fresh_req).await });
        let env = next_envelope(&mut conn).await;
        conn.writer
            .send(&harness.reply_from_desktop(&env, &ReplyBody::Spawned("Fresh".parse().unwrap())))
            .await
            .unwrap();
        let confirmed = timeout(SOON, &mut fresh).await.unwrap().unwrap().unwrap();
        assert_eq!(confirmed.member.as_str(), "Fresh");

        // Control: live in-flight spawns (still awaited) still enforce MAX_WORKERS.
        lock(&lab.inner.state).workers.clear();
        let mut live_handles = Vec::with_capacity(MAX_WORKERS);
        for index in 0..MAX_WORKERS {
            let bus = lab.bus().clone();
            let lead_id = lead.id().clone();
            let req = spawn_named(format!("Live{index}"));
            live_handles.push(tokio::spawn(async move { bus.spawn(&lead_id, req).await }));
            let _ = next_envelope(&mut conn).await;
        }
        let overflow = lab
            .bus()
            .spawn(lead.id(), spawn_named("TooMany".into()))
            .await
            .unwrap_err();
        assert!(
            matches!(
                overflow,
                MeshError::LimitReached {
                    limit: MAX_WORKERS,
                    ..
                }
            ),
            "expected LimitReached with MAX_WORKERS live spawns, got {overflow:?}"
        );
        for handle in live_handles {
            handle.abort();
        }
    }

    #[tokio::test]
    async fn renew_workers_preserves_spawner_identity_and_local_ancestors() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let muted = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Muted".parse().unwrap(), Label::default())
            })
            .unwrap();
        let child = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(muted.address().clone()),
                ..MemberSpec::worker("Child".parse().unwrap(), Label::default())
            })
            .unwrap();

        let bus = lab.bus().clone();
        let child_id = child.id().clone();
        let req = harness.spawn_request();
        let mut spawning = tokio::spawn(async move { bus.spawn(&child_id, req).await });
        let spawn_env = next_envelope(&mut conn).await;
        conn.writer
            .send(
                &harness.reply_from_desktop(
                    &spawn_env,
                    &ReplyBody::Spawned("Visitor".parse().unwrap()),
                ),
            )
            .await
            .unwrap();
        timeout(SOON, &mut spawning)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // Bump policy epoch so lab refreshes and sends RenewCredential for desktop/Visitor.
        harness
            .mesh
            .control_plane
            .bump_policy_epoch()
            .await
            .unwrap();
        let signed_policy = harness.mesh.control_plane.watch_policy().borrow().clone();
        conn.writer
            .send(&Frame::RevokeEpoch(Box::new((*signed_policy).clone())))
            .await
            .unwrap();

        let renew_env = next_envelope(&mut conn).await;
        let opened = renew_env
            .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
            .unwrap();
        assert!(
            matches!(opened.body, EnvelopeBody::RenewCredential(_)),
            "expected RenewCredential, got {:?}",
            opened.body
        );
        assert_eq!(opened.header.from.member.as_str(), "Child");
        let recorded_delegators: Vec<_> = renew_env
            .token
            .blocks()
            .iter()
            .flat_map(|block| block.delegators().iter().map(MemberId::as_str))
            .collect();
        assert_eq!(recorded_delegators, vec!["Muted"]);
    }
}
