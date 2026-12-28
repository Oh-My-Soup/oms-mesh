//! What the node sends: signed envelopes, requests to the router, and their answers.

mod workers;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
};

use async_trait::async_trait;
use oms_mesh_kernel::next_sequence;
use tokio::{
    sync::oneshot,
    time::{Instant, timeout},
};

use super::{Inner, State};
use crate::{
    address::MemberAddress,
    channels::{Outgoing, RelayTicket, RemoteSpawn, Uplink, WorkerRights, same_name},
    error::{ErrorCode, MeshError},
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

/// Identifies one tracked remote-worker registration in [`State::workers`], distinguishing it
/// from any earlier or later worker registered under the same [`MemberAddress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WorkerEntryId(u64);

/// Whether a tracked remote worker was confirmed by a signed `ReplyBody::Spawned` or retained
/// speculatively because no signed answer arrived before a router error or link drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpawnConfirmation {
    Confirmed(u64),
    Uncertain(u64),
}

impl SpawnConfirmation {
    fn seq(self) -> u64 {
        match self {
            Self::Confirmed(seq) | Self::Uncertain(seq) => seq,
        }
    }

    fn confirmed_seq(self) -> Option<u64> {
        match self {
            Self::Confirmed(seq) => Some(seq),
            Self::Uncertain(_) => None,
        }
    }
}

/// A worker on another node tracked for credential renewals.
#[derive(Debug, Clone)]
pub(super) struct TrackedWorker {
    id: WorkerEntryId,
    /// Confirmation state and `EnvelopeHeader::seq` of the tracked `SpawnWorker` envelope.
    confirmation: SpawnConfirmation,
    /// Ephemeral hint from the current router; never weakens the signed confirmation sequence.
    router_removed: bool,
    rights: WorkerRights,
}

/// Who wants to know what became of an envelope.
#[derive(Debug)]
enum Interest {
    Caller(oneshot::Sender<Answer>),
    /// The envelope renews the credential of this tracked worker entry.
    Worker {
        worker: MemberAddress,
        entry: WorkerEntryId,
    },
    /// The node itself has sent it. A failure is reported.
    Node,
}

/// Metadata for an in-flight `SpawnWorker` envelope so it can be recorded in `State::workers` on
/// `ReplyBody::Spawned` (or retained as [`SpawnConfirmation::Uncertain`] if interrupted by a
/// router error or link drop), and its inner credential can be re-narrowed on retry.
#[derive(Debug, Clone)]
struct PendingSpawn {
    worker: MemberAddress,
    rights: WorkerRights,
    /// The parent token used to mint the embedded `SpawnWorker.credential`, so we can tell on
    /// confirmation whether a credential rotation happened while the spawn was in flight.
    parent_token: MeshToken,
    /// Sequence number of the most recent attempt sent for this spawn.
    seq: u64,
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
            Interest::Worker { .. } | Interest::Node => false,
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
        // The roster has to be read under this lock, or a worker confirmed in between would be
        // missing from it and lose its renewals.
        let mut state = lock(&node.state);
        let members = node.bus.members();
        let ended: BTreeSet<_> = members
            .iter()
            .filter(|record| record.state.has_ended())
            .map(crate::roster::MemberRecord::address)
            .collect();
        state.prune_ended_matching_workers(&spawn.worker, &ended);
        let in_flight = state.pending_spawn_count();
        if state.workers.len().saturating_add(in_flight) >= MAX_WORKERS {
            let running = members
                .iter()
                .filter(|record| !record.state.has_ended())
                .map(crate::roster::MemberRecord::address)
                .collect();
            state.prune_ended_workers(&ended, &running);
            node.retain_abandoned_spawns(&mut state);
            if state
                .workers
                .len()
                .saturating_add(state.pending_spawn_count())
                >= MAX_WORKERS
            {
                state.prune_ended_workers(&ended, &running);
            }
        }
        let in_flight = state.pending_spawn_count();
        let replaces_existing = state
            .workers
            .keys()
            .any(|existing| State::same_remote_worker(existing, &spawn.worker));
        if !replaces_existing && state.workers.len().saturating_add(in_flight) >= MAX_WORKERS {
            return Err(MeshError::LimitReached {
                what: "workers on other nodes",
                limit: MAX_WORKERS,
            });
        }
        node.check_spawn_channels(&spawn.rights)?;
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
            from_key: spawn.rights.giver.clone(),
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
            seq: 0,
        });
        node.post(&mut state, letter).map_err(|(_, error)| error)?;
        Ok(RelayTicket { answer, deadline })
    }
}

impl State {
    fn same_remote_worker(left: &MemberAddress, right: &MemberAddress) -> bool {
        left.node == right.node && same_name(&left.member, &right.member)
    }

    fn next_worker_id(&mut self) -> Result<WorkerEntryId, MeshError> {
        self.last_worker_id = next_sequence(self.last_worker_id).map_err(MeshError::Credential)?;
        Ok(WorkerEntryId(self.last_worker_id))
    }

    fn record_worker(
        &mut self,
        worker: MemberAddress,
        confirmation: SpawnConfirmation,
        rights: WorkerRights,
    ) -> Result<WorkerEntryId, MeshError> {
        let id = self.next_worker_id()?;
        self.workers.insert(
            worker,
            TrackedWorker {
                id,
                confirmation,
                router_removed: false,
                rights,
            },
        );
        Ok(id)
    }

    /// Replaces any case-variant entry for `worker`, checks `MAX_WORKERS`, and records the worker.
    fn replace_or_record_worker(
        &mut self,
        worker: MemberAddress,
        confirmation: SpawnConfirmation,
        rights: WorkerRights,
    ) -> Result<WorkerEntryId, MeshError> {
        self.workers
            .retain(|existing, _| !Self::same_remote_worker(existing, &worker));
        if self.workers.len() >= MAX_WORKERS {
            return Err(MeshError::LimitReached {
                what: "workers on other nodes",
                limit: MAX_WORKERS,
            });
        }
        self.record_worker(worker, confirmation, rights)
    }

    /// Removes tracked entries matching `worker` whose exact recorded address is already marked
    /// ended in the roster, preserving any confirmed spawn floor for older in-flight spawns.
    fn prune_ended_matching_workers(
        &mut self,
        worker: &MemberAddress,
        ended: &BTreeSet<MemberAddress>,
    ) {
        let to_remove: Vec<_> = self
            .workers
            .iter()
            .filter(|(existing, _)| {
                Self::same_remote_worker(existing, worker) && ended.contains(*existing)
            })
            .map(|(existing, tracked)| (existing.clone(), tracked.confirmation.confirmed_seq()))
            .collect();
        for (existing, confirmed_seq) in to_remove {
            self.workers.remove(&existing);
            if let Some(spawn_seq) = confirmed_seq {
                self.note_ended_confirmed_spawn(existing, spawn_seq);
            }
        }
    }

    fn has_newer_confirmed_spawn(&self, worker: &MemberAddress, spawn_seq: u64) -> bool {
        let in_workers = self.workers.iter().any(|(existing, tracked)| {
            Self::same_remote_worker(existing, worker)
                && tracked
                    .confirmation
                    .confirmed_seq()
                    .is_some_and(|seq| seq >= spawn_seq)
        });
        in_workers
            || self.ended_confirmed_spawns.iter().any(|(existing, seq)| {
                Self::same_remote_worker(existing, worker) && *seq >= spawn_seq
            })
    }

    fn has_older_pending_spawn(
        pending: &BTreeMap<u64, Pending>,
        worker: &MemberAddress,
        spawn_seq: u64,
    ) -> bool {
        pending.iter().any(|(seq, entry)| {
            *seq < spawn_seq
                && matches!(
                    entry,
                    Pending::Letter(letter)
                        if letter
                            .spawn
                            .as_ref()
                            .is_some_and(|spawn| Self::same_remote_worker(&spawn.worker, worker))
                )
        })
    }

    fn note_ended_confirmed_spawn(&mut self, worker: MemberAddress, spawn_seq: u64) {
        let floor = self
            .ended_confirmed_spawns
            .iter()
            .filter(|(existing, _)| Self::same_remote_worker(existing, &worker))
            .map(|(_, seq)| *seq)
            .fold(spawn_seq, u64::max);
        self.clear_ended_confirmed_spawn(&worker);
        if Self::has_older_pending_spawn(&self.pending, &worker, floor) {
            self.ended_confirmed_spawns.insert(worker, floor);
        }
    }

    fn clear_ended_confirmed_spawn(&mut self, worker: &MemberAddress) {
        self.ended_confirmed_spawns
            .retain(|existing, _| !Self::same_remote_worker(existing, worker));
    }

    fn prune_ended_confirmed_spawns(&mut self) {
        let pending = &self.pending;
        self.ended_confirmed_spawns
            .retain(|worker, seq| Self::has_older_pending_spawn(pending, worker, *seq));
    }

    /// A disconnect or a policy can hide a confirmed worker. Only an explicit end releases
    /// its place. A speculative start, on the other hand, may never have reached the node.
    fn prune_ended_workers(
        &mut self,
        ended: &BTreeSet<MemberAddress>,
        running: &BTreeSet<MemberAddress>,
    ) {
        let to_remove: Vec<_> = self
            .workers
            .iter()
            .filter(|(worker, tracked)| match tracked.confirmation {
                SpawnConfirmation::Confirmed(_) => {
                    ended.contains(*worker)
                        || (tracked.router_removed && !running.contains(*worker))
                }
                SpawnConfirmation::Uncertain(_) => !running.contains(*worker),
            })
            .map(|(worker, tracked)| (worker.clone(), tracked.confirmation.confirmed_seq()))
            .collect();
        for (worker, confirmed_seq) in to_remove {
            self.workers.remove(&worker);
            if let Some(spawn_seq) = confirmed_seq {
                self.note_ended_confirmed_spawn(worker, spawn_seq);
            }
        }
    }

    pub(super) fn mark_router_removed_workers(&mut self, removed: &BTreeSet<MemberAddress>) {
        for worker in removed {
            if let Some(tracked) = self.workers.get_mut(worker) {
                tracked.router_removed = true;
            }
        }
    }

    pub(super) fn clear_router_removed_workers(&mut self, running: &BTreeSet<MemberAddress>) {
        for worker in running {
            if let Some(tracked) = self.workers.get_mut(worker) {
                tracked.router_removed = false;
            }
        }
    }

    pub(super) fn clear_router_removed_hints(&mut self) {
        for tracked in self.workers.values_mut() {
            tracked.router_removed = false;
        }
    }

    fn clear_router_removed_if_entry(&mut self, worker: &MemberAddress, entry: WorkerEntryId) {
        if let Some(tracked) = self.workers.get_mut(worker) {
            if tracked.id == entry {
                tracked.router_removed = false;
            }
        }
    }

    fn has_worker_entry(&self, worker: &MemberAddress, entry: WorkerEntryId) -> bool {
        self.workers
            .get(worker)
            .is_some_and(|tracked| tracked.id == entry)
    }

    fn remove_worker_if_entry(&mut self, worker: &MemberAddress, entry: WorkerEntryId) {
        if self.has_worker_entry(worker, entry) {
            if let Some(removed) = self.workers.remove(worker) {
                if let Some(spawn_seq) = removed.confirmation.confirmed_seq() {
                    self.note_ended_confirmed_spawn(worker.clone(), spawn_seq);
                }
            }
        }
    }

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

    /// Keep every sent spawn that can still be confirmed, even if its caller has gone.
    fn prune_unawaited(&mut self) {
        self.pending.retain(|_, pending| match pending {
            Pending::Letter(letter) => letter.spawn.is_some() || !letter.is_over(),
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
            self.prune_unawaited();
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
    /// At the worker limit, settle abandoned starts as we would on a disconnect. Do this
    /// after pruning the roster so that a new start has a chance to appear in it.
    fn retain_abandoned_spawns(&self, state: &mut State) {
        state.prune_unawaited();
        let mut abandoned = state
            .pending
            .extract_if(.., |_, pending| {
                matches!(pending, Pending::Letter(letter) if letter.spawn.is_some() && letter.is_over())
            })
            .collect();
        self.retain_uncertain_spawns(state, &mut abandoned);
        state.prune_ended_confirmed_spawns();
    }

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
                if let Some(spawn) = &mut letter.spawn {
                    spawn.seq = seq;
                }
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
            (Some(Pending::Letter(mut letter)), error) => {
                // Nobody has signed this, so the other node can have begun the work.
                if let Some(pending_spawn) = letter.spawn.take() {
                    self.record_uncertain_spawn(&mut state, pending_spawn);
                    state.prune_ended_confirmed_spawns();
                }
                match error {
                    Some(error) if letter.outgoing.body.is_work() => {
                        self.settle(&mut state, *letter, Err(error));
                    }
                    Some(error) => self.fail(&mut state, *letter, error),
                    None => self.settle(&mut state, *letter, Ok(None)),
                }
            }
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
        let target = {
            let mut state = lock(&self.state);
            match state.pending.get(&request.seq) {
                Some(Pending::Letter(letter)) if letter.is_over() && letter.spawn.is_none() => {
                    state.pending.remove(&request.seq);
                    None
                }
                Some(Pending::Letter(letter)) => Some(letter.outgoing.to.clone()),
                _ => None,
            }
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
        state.note_enrolled(token.subject());
        let Some(Pending::Letter(mut letter)) = state.pending.remove(&request.seq) else {
            return Ok(());
        };
        let had_spawn = letter.spawn.is_some();
        let is_over = letter.is_over();
        match checked {
            Err(error) => {
                if !is_over {
                    self.settle(&mut state, *letter, Err(error));
                }
            }
            Ok(()) => match body {
                ReplyBody::WrongSession { session } if !is_over && letter.can_go_to_next_run() => {
                    letter.named_session = Some(session);
                    self.repeat(&mut state, letter);
                }
                ReplyBody::WrongSession { .. } => {
                    if !is_over {
                        let error = MeshError::Remote {
                            code: ErrorCode::Unavailable,
                            message:
                                "the node has started again, and nobody knows what became of this"
                                    .into(),
                        };
                        self.settle(&mut state, *letter, Err(error));
                    }
                }
                ReplyBody::Refused {
                    code: ErrorCode::StaleCredential,
                    message,
                } if !is_over => {
                    let error = MeshError::Remote {
                        code: ErrorCode::StaleCredential,
                        message,
                    };
                    self.fail(&mut state, *letter, error);
                }
                body => {
                    if !is_over || matches!(body, ReplyBody::Spawned(_)) {
                        self.settle(&mut state, *letter, Ok(Some(body)));
                    }
                }
            },
        }
        if had_spawn {
            state.prune_ended_confirmed_spawns();
        }
        Ok(())
    }

    /// Ends a letter with an error, or keeps it if a new credential can help.
    fn fail(&self, state: &mut State, letter: Letter, error: MeshError) {
        let can_help = error.code() == ErrorCode::StaleCredential;
        if can_help && letter.attempts < MAX_ATTEMPTS {
            if let Interest::Worker { worker, entry } = &letter.interest {
                if !state.has_worker_entry(worker, *entry) {
                    return;
                }
            }
            if letter.outgoing.credential.is_some() {
                let is_current = letter
                    .outgoing
                    .from_key
                    .as_ref()
                    .is_some_and(|key| self.bus.credential_of_key(key).is_some());
                if !is_current {
                    self.abandon_ended_guest(state, letter);
                    return;
                }
            }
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

    /// Settles or drops a guest letter whose original member generation has ended, so it never
    /// stays stalled or borrows a later generation's credential.
    fn abandon_ended_guest(&self, state: &mut State, letter: Letter) {
        match &letter.interest {
            Interest::Worker { worker, entry } => {
                state.remove_worker_if_entry(worker, *entry);
            }
            Interest::Caller(_) | Interest::Node => {
                let name = letter.outgoing.from.to_string();
                self.settle(state, letter, Err(MeshError::NotRunning(name)));
            }
        }
    }

    fn repeat(&self, state: &mut State, letter: Box<Letter>) {
        if letter.is_over() {
            return;
        }
        if let Interest::Worker { worker, entry } = &letter.interest {
            if !state.has_worker_entry(worker, *entry) {
                return;
            }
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
            if let Err(error) = self.confirm_spawn(state, pending_spawn, member) {
                answer = Err(error);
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
            (Interest::Worker { worker, entry }, _) if is_refused => {
                state.remove_worker_if_entry(&worker, entry);
            }
            // Only a remote-node-signed positive renewal reply disproves the current router's
            // removal hint. Unsigned router acknowledgements settle with `Ok(None)` and must not.
            (Interest::Worker { worker, entry }, Ok(Some(ReplyBody::Done))) => {
                state.clear_router_removed_if_entry(&worker, entry);
            }
            (Interest::Node, Err(error)) => {
                self.report
                    .problem("a channel of this node is not shared with the mesh", &error);
            }
            (Interest::Worker { .. }, _) | (Interest::Node, Ok(_)) => {}
        }
    }

    /// Sends envelopes again whose credentials have been renewed.
    pub(super) fn resend_stalled(&self, state: &mut State) {
        for mut letter in std::mem::take(&mut state.stalled) {
            if letter.is_over() {
                continue;
            }
            if let Some(used) = letter.outgoing.credential.take() {
                let current = letter
                    .outgoing
                    .from_key
                    .as_ref()
                    .and_then(|key| self.bus.credential_of_key(key));
                let Some(current) = current else {
                    self.abandon_ended_guest(state, letter);
                    continue;
                };
                if current.token == used.token {
                    // The node that started the worker will send a new one.
                    letter.outgoing.credential = Some(used);
                    state.stalled.push(letter);
                    continue;
                }
                letter.outgoing.credential = Some(current);
            }
            if let (Some(pending_spawn), EnvelopeBody::SpawnWorker(request)) =
                (&mut letter.spawn, &mut letter.outgoing.body)
            {
                let narrowed = self
                    .check_spawn_channels(&pending_spawn.rights)
                    .and_then(|()| {
                        self.narrow(
                            state,
                            &pending_spawn.worker,
                            &pending_spawn.rights,
                            letter.outgoing.credential.as_ref(),
                        )
                    });
                match narrowed {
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
            if let (Interest::Worker { worker, entry }, EnvelopeBody::RenewCredential(token)) =
                (&letter.interest, &mut letter.outgoing.body)
            {
                let Some(tracked) = state
                    .workers
                    .get(worker)
                    .filter(|tracked| tracked.id == *entry)
                    .cloned()
                else {
                    continue;
                };
                if tracked.rights.giver != letter.outgoing.from_key
                    || tracked.rights.spawner != letter.outgoing.from
                    || tracked.rights.local_ancestors != letter.outgoing.local_ancestors
                {
                    continue;
                }
                match self.narrow(
                    state,
                    worker,
                    &tracked.rights,
                    letter.outgoing.credential.as_ref(),
                ) {
                    Ok((delegated, _, _)) => **token = delegated,
                    Err(MeshError::NotRunning(_)) => {
                        state.remove_worker_if_entry(worker, *entry);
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
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use oms_sdk::SystemClock;
    use tokio::time::Duration;

    use super::*;
    use crate::{
        address::{ChannelName, MemberId, NodeRef, Recipient},
        caps::MeshCap,
        channels::{DeliveryOutcome, MemberCredential, MemberSpec, OutgoingMessage, SpawnRequest},
        identity::MeshIdentity,
        node::{
            RouterChoice,
            test_mesh::{TestMesh, identity},
        },
        policy::{PolicyRule, SubjectPattern, Target, TargetPattern},
        protocol::{
            Attached, Connection, IDLE_DEADLINE, RelayEnvelope, RelayReply, RouterAddress, accept,
        },
        roster::MAX_MEMBERS_PER_NODE,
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
        server: MeshIdentity,
        listener: MeshListener,
        endpoint: Endpoint,
    }

    impl SpawnRouter {
        async fn start() -> Self {
            let [router, lab, desktop, server] = [2, 3, 4, 5].map(identity);
            let everything =
                PolicyRule::allow(SubjectPattern::Any, TargetPattern::Any, MeshCap::ALL);
            let mesh = TestMesh::start(
                Arc::new(SystemClock),
                &[
                    (&router, "router"),
                    (&lab, "lab"),
                    (&desktop, "desktop"),
                    (&server, "server"),
                ],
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
                server,
                endpoint: listener.endpoint().unwrap(),
                listener,
            }
        }

        async fn connect_node(
            &mut self,
            node_identity: &MeshIdentity,
        ) -> (crate::node::MeshNode, Connection) {
            let choice = RouterChoice::Fixed(RouterAddress {
                node: self.router.node_id(),
                endpoint: self.endpoint.clone(),
            });
            let node = self.mesh.node(node_identity, choice).await;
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

        async fn connect_lab(&mut self) -> (crate::node::MeshNode, Connection) {
            let lab = self.lab.clone();
            self.connect_node(&lab).await
        }

        async fn connect_desktop(&mut self) -> (crate::node::MeshNode, Connection) {
            let desktop = self.desktop.clone();
            self.connect_node(&desktop).await
        }

        fn reply_from(
            &self,
            sender: &MeshIdentity,
            envelope: &RelayEnvelope,
            body: &ReplyBody,
        ) -> Frame {
            let token = self.mesh.token_of(sender);
            let reply = RelayReply::seal(envelope.header.id(), token, body, sender).unwrap();
            Frame::RelayReply(Box::new(reply))
        }

        fn reply_from_desktop(&self, envelope: &RelayEnvelope, body: &ReplyBody) -> Frame {
            self.reply_from(&self.desktop, envelope, body)
        }

        fn delegate_guest(
            &self,
            from: &MeshIdentity,
            to: &MeshIdentity,
            delegators: &[&str],
        ) -> MeshToken {
            let root = self.mesh.token_of(from);
            let attenuation = Attenuation {
                delegate: to.node_id(),
                agent: None,
                caps: MeshCap::ALL,
                scope: vec![TargetPattern::Any],
                not_after_ms: root.not_after_ms(),
            };
            if delegators.is_empty() {
                root.attenuate(from, attenuation).unwrap()
            } else {
                let delegators = delegators
                    .iter()
                    .map(|name| name.parse().unwrap())
                    .collect();
                root.attenuate_as(from, delegators, attenuation).unwrap()
            }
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
                .rights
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
                state.workers.get(&existing_addr).unwrap().rights.caps,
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
            let template = state.workers.get(&visitor_addr).unwrap().rights.clone();
            for index in 0..MAX_WORKERS {
                if state.workers.len() >= MAX_WORKERS {
                    break;
                }
                let addr = MemberAddress::new(
                    harness.desktop.node_id(),
                    format!("Filler{index}").parse().unwrap(),
                );
                if !state.workers.contains_key(&addr) {
                    state
                        .record_worker(addr, SpawnConfirmation::Confirmed(0), template.clone())
                        .unwrap();
                }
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
            .rights
            .clone();
        let parent_token = lock(&lab.inner.state).token.clone();
        let mut letter = Letter::new(
            Outgoing {
                from: lead.id().clone(),
                from_key: None,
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
            seq: 1,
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
    async fn worker_limit_keeps_sent_spawns_but_discards_abandoned_stalled_retries() {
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
                        from_key: None,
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
                    seq: 0,
                });
                state.stalled.push(*letter);
            }
            assert_eq!(state.pending_spawn_count(), MAX_WORKERS);
        }

        // Stalled retries can be discarded. The sent starts may already have succeeded.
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
        {
            let state = lock(&lab.inner.state);
            assert_eq!(state.pending_spawn_count(), 0);
            assert_eq!(state.workers.len(), pending_count + 1);
            let ghost = MemberAddress::new(harness.desktop.node_id(), "Ghost0".parse().unwrap());
            let tracked = state.workers.get(&ghost).unwrap();
            assert!(matches!(
                tracked.confirmation,
                SpawnConfirmation::Uncertain(_)
            ));
            assert_eq!(&tracked.rights.spawner, lead.id());
        }

        // Only Fresh is confirmed. Reclaim the absent uncertain workers at the next limit.
        let mut live_handles = Vec::with_capacity(MAX_WORKERS - 1);
        for index in 1..MAX_WORKERS {
            let bus = lab.bus().clone();
            let lead_id = lead.id().clone();
            let req = spawn_named(format!("Live{index}"));
            live_handles.push(tokio::spawn(async move { bus.spawn(&lead_id, req).await }));
            let _ = next_envelope(&mut conn).await;
        }
        {
            let state = lock(&lab.inner.state);
            assert_eq!(state.workers.len(), 1);
            assert!(state.workers.contains_key(&confirmed));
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
    async fn worker_limit_rechecks_all_abandoned_sent_spawns_before_refusal() {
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

        for index in 0..MAX_WORKERS {
            let bus = lab.bus().clone();
            let lead_id = lead.id().clone();
            let request = spawn_named(format!("Ghost{index}"));
            let handle = tokio::spawn(async move { bus.spawn(&lead_id, request).await });
            let _ = next_envelope(&mut conn).await;
            handle.abort();
            assert!(handle.await.is_err());
        }
        assert_eq!(lock(&lab.inner.state).pending_spawn_count(), MAX_WORKERS);

        let bus = lab.bus().clone();
        let lead_id = lead.id().clone();
        let request = spawn_named("Fresh".to_owned());
        let spawning = tokio::spawn(async move { bus.spawn(&lead_id, request).await });
        let envelope = next_envelope(&mut conn).await;
        conn.writer
            .send(
                &harness
                    .reply_from_desktop(&envelope, &ReplyBody::Spawned("Fresh".parse().unwrap())),
            )
            .await
            .unwrap();
        let confirmed = timeout(SOON, spawning).await.unwrap().unwrap().unwrap();
        assert_eq!(confirmed.member.as_str(), "Fresh");
        let state = lock(&lab.inner.state);
        assert_eq!(state.pending_spawn_count(), 0);
        assert_eq!(state.workers.len(), 1);
        assert!(state.workers.contains_key(&confirmed));
    }

    #[tokio::test]
    async fn worker_limit_preserves_renewal_when_a_confirmed_workers_node_reconnects() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let desktop = harness.desktop.node_id();
        let certificate = harness
            .mesh
            .control_plane
            .issue(desktop)
            .unwrap()
            .certificate;
        let roster = |left| {
            Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: true,
                members: Vec::new(),
                removed: Vec::new(),
                left,
            }))
        };
        lab.inner.receive(roster(false)).await.unwrap();

        let bus = lab.bus().clone();
        let from = lead.id().clone();
        let request = harness.spawn_request();
        let spawning = tokio::spawn(async move { bus.spawn(&from, request).await });
        let env = next_envelope(&mut conn).await;
        let spawned = ReplyBody::Spawned("Visitor".parse().unwrap());
        lab.inner
            .receive(harness.reply_from_desktop(&env, &spawned))
            .await
            .unwrap();
        let visitor = timeout(SOON, spawning).await.unwrap().unwrap().unwrap();
        let server = harness.server.node_id();
        {
            let mut state = lock(&lab.inner.state);
            let rights = state.workers.get(&visitor).unwrap().rights.clone();
            for index in 1..MAX_WORKERS {
                let addr = MemberAddress::new(server, format!("Filler{index}").parse().unwrap());
                state
                    .record_worker(addr, SpawnConfirmation::Confirmed(0), rights.clone())
                    .unwrap();
            }
        }

        lab.inner.receive(roster(true)).await.unwrap();
        let mut overflow = harness.spawn_request();
        overflow.member = MemberAddress::new(server, "Extra".parse().unwrap()).into();
        let result = timeout(SOON, lab.bus().spawn(lead.id(), overflow))
            .await
            .unwrap();
        assert!(matches!(
            result,
            Err(MeshError::LimitReached {
                limit: MAX_WORKERS,
                ..
            })
        ));
        assert_eq!(lock(&lab.inner.state).workers.len(), MAX_WORKERS);

        lab.inner.receive(roster(false)).await.unwrap();
        let renewal = next_envelope(&mut conn).await;
        assert_eq!(renewal.header.to, EnvelopeTarget::Member(visitor));
        let opened = renewal
            .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
            .unwrap();
        assert!(matches!(opened.body, EnvelopeBody::RenewCredential(_)));
    }

    #[tokio::test]
    async fn explicit_roster_removal_defers_then_reclaims_a_confirmed_worker_slot() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let desktop = harness.desktop.node_id();
        let certificate = harness
            .mesh
            .control_plane
            .issue(desktop)
            .unwrap()
            .certificate;

        let oversized = lab
            .inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: false,
                members: Vec::new(),
                removed: vec![MemberId::main(); MAX_MEMBERS_PER_NODE + 1],
                left: false,
            })))
            .await
            .unwrap_err();
        assert!(matches!(
            oversized,
            MeshError::LimitReached {
                limit: MAX_MEMBERS_PER_NODE,
                ..
            }
        ));

        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: true,
                members: Vec::new(),
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();

        let bus = lab.bus().clone();
        let from = lead.id().clone();
        let request = harness.spawn_request();
        let spawning = tokio::spawn(async move { bus.spawn(&from, request).await });
        let env = next_envelope(&mut conn).await;
        let spawned = ReplyBody::Spawned("Visitor".parse().unwrap());
        lab.inner
            .receive(harness.reply_from_desktop(&env, &spawned))
            .await
            .unwrap();
        let visitor = timeout(SOON, spawning).await.unwrap().unwrap().unwrap();
        let rights = lock(&lab.inner.state)
            .workers
            .get(&visitor)
            .unwrap()
            .rights
            .clone();
        {
            let mut state = lock(&lab.inner.state);
            for index in 1..MAX_WORKERS {
                let addr = MemberAddress::new(
                    harness.server.node_id(),
                    format!("Filler{index}").parse().unwrap(),
                );
                state
                    .record_worker(addr, SpawnConfirmation::Confirmed(0), rights.clone())
                    .unwrap();
            }
            assert_eq!(state.workers.len(), MAX_WORKERS);
        }

        let visitor_record = crate::roster::MemberRecord {
            member_id: visitor.member.clone(),
            node_id: desktop,
            role: Label::default(),
            model: None,
            state: crate::roster::MemberState::Idle,
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
            waiting_for: None,
            spawned_by: None,
            updated_at_ms: 1,
        };
        // A contradictory removal hint cannot evict a member re-listed in the same frame.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: false,
                members: vec![visitor_record.clone()],
                removed: vec![visitor.member.clone()],
                left: false,
            })))
            .await
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&visitor).unwrap();
            assert!(matches!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(_)
            ));
            assert!(!tracked.router_removed);
        }

        // A policy-filtered complete roster can omit a live worker; omission alone is not an end.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: true,
                members: Vec::new(),
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&visitor).unwrap();
            assert!(matches!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(_)
            ));
            assert!(!tracked.router_removed);
        }

        let extra_request = || {
            let mut request = harness.spawn_request();
            request.member = MemberAddress::new(desktop, "Extra".parse().unwrap()).into();
            request
        };
        assert!(matches!(
            lab.bus().spawn(lead.id(), extra_request()).await,
            Err(MeshError::LimitReached {
                limit: MAX_WORKERS,
                ..
            })
        ));

        // An explicit router hint keeps the signed confirmation and sequence floor intact.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: false,
                members: Vec::new(),
                removed: vec![visitor.member.clone()],
                left: false,
            })))
            .await
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&visitor).unwrap();
            assert_eq!(state.workers.len(), MAX_WORKERS);
            assert!(matches!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(_)
            ));
            assert!(tracked.router_removed);
            assert!(state.has_newer_confirmed_spawn(&visitor, tracked.confirmation.seq()));
        }

        // An unsigned router acknowledgement settles the letter but cannot clear the hint.
        {
            let mut state = lock(&lab.inner.state);
            lab.inner
                .renew_workers(&mut state, |worker, _| *worker == visitor);
        }
        let acked_renewal = next_envelope(&mut conn).await;
        lab.inner
            .receive(Frame::Ack {
                request: acked_renewal.header.seq,
            })
            .await
            .unwrap();
        assert!(
            lock(&lab.inner.state)
                .workers
                .get(&visitor)
                .unwrap()
                .router_removed
        );

        // A remote-node-signed positive renewal reply does clear it.
        {
            let mut state = lock(&lab.inner.state);
            lab.inner
                .renew_workers(&mut state, |worker, _| *worker == visitor);
        }
        let signed_renewal = next_envelope(&mut conn).await;
        lab.inner
            .receive(harness.reply_from_desktop(&signed_renewal, &ReplyBody::Done))
            .await
            .unwrap();
        assert!(
            !lock(&lab.inner.state)
                .workers
                .get(&visitor)
                .unwrap()
                .router_removed
        );

        // A policy-filtered complete roster after signed recovery cannot reclaim it at capacity.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: true,
                members: Vec::new(),
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();
        assert!(matches!(
            lab.bus().spawn(lead.id(), extra_request()).await,
            Err(MeshError::LimitReached {
                limit: MAX_WORKERS,
                ..
            })
        ));

        // Set the hint again so a later live listing exercises the second clearing path.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: false,
                members: Vec::new(),
                removed: vec![visitor.member.clone()],
                left: false,
            })))
            .await
            .unwrap();

        // A later live listing clears the current router's hint.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: false,
                members: vec![visitor_record.clone()],
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&visitor).unwrap();
            assert!(!tracked.router_removed);
            assert!(matches!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(_)
            ));
        }

        // A subsequent `left` reconnect after re-listing also preserves the recovered worker.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 1,
                complete: true,
                members: Vec::new(),
                removed: Vec::new(),
                left: true,
            })))
            .await
            .unwrap();
        assert!(matches!(
            lab.bus().spawn(lead.id(), extra_request()).await,
            Err(MeshError::LimitReached {
                limit: MAX_WORKERS,
                ..
            })
        ));

        // Re-list it before exercising the final explicit-removal eviction.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate.clone(),
                session: 2,
                complete: false,
                members: vec![visitor_record],
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();

        // Mark it once more; capacity pressure may now reclaim the absent hinted worker.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: certificate,
                session: 2,
                complete: false,
                members: Vec::new(),
                removed: vec![visitor.member.clone()],
                left: false,
            })))
            .await
            .unwrap();
        assert!(
            lock(&lab.inner.state)
                .workers
                .get(&visitor)
                .unwrap()
                .router_removed
        );

        {
            let mut state = lock(&lab.inner.state);
            state.prune_ended_workers(&BTreeSet::new(), &BTreeSet::new());
            assert!(!state.workers.contains_key(&visitor));
            assert_eq!(state.workers.len(), MAX_WORKERS - 1);
        }
    }

    #[tokio::test]
    async fn making_room_keeps_an_abandoned_spawn_that_its_node_can_still_confirm() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();

        // The caller gives up while the other node still starts the worker.
        let request = harness.spawn_request();
        let bus = lab.bus().clone();
        let from = lead.id().clone();
        let spawning = tokio::spawn(async move { bus.spawn(&from, request).await });
        let envelope = next_envelope(&mut conn).await;
        spawning.abort();
        assert!(spawning.await.is_err());

        {
            let mut state = lock(&lab.inner.state);
            for seq in (0..=u64::MAX).rev().take(MAX_PENDING) {
                let (caller, _) = oneshot::channel();
                state.pending.insert(seq, Pending::Request(caller));
            }
            state.make_room().unwrap();
            assert!(state.pending.len() < MAX_PENDING);
        }

        let spawned = ReplyBody::Spawned("Visitor".parse().unwrap());
        let Frame::RelayReply(reply) = harness.reply_from_desktop(&envelope, &spawned) else {
            panic!("expected RelayReply");
        };
        lab.inner.receive_reply(&reply).unwrap();

        let worker = MemberAddress::new(harness.desktop.node_id(), "Visitor".parse().unwrap());
        assert_eq!(
            lock(&lab.inner.state)
                .workers
                .get(&worker)
                .map(|tracked| tracked.confirmation),
            Some(SpawnConfirmation::Confirmed(envelope.header.seq)),
            "making room dropped a spawn, so its worker gets no renewals"
        );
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

    #[tokio::test]
    async fn a_stalled_guest_letter_never_borrows_a_replacement_generations_credential() {
        let mut harness = SpawnRouter::start().await;
        let (desktop, mut conn) = harness.connect_desktop().await;
        let desktop = Arc::new(desktop);
        let lab_id = harness.lab.node_id();
        let server_id = harness.server.node_id();

        let lead = desktop
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let gen_one_token = harness.delegate_guest(&harness.lab, &harness.desktop, &["Muted"]);
        let visitor_one = desktop
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(MemberAddress::new(lab_id, "Muted".parse().unwrap())),
                credential: Some(MemberCredential {
                    token: gen_one_token,
                    identity: None,
                }),
                ..MemberSpec::worker("Visitor".parse().unwrap(), Label::default())
            })
            .unwrap();
        let visitor_one_key = visitor_one.key().clone();
        let visitor_one_cred = desktop.bus().credential_of_key(&visitor_one_key).unwrap();

        let old_guest_worker = MemberAddress::new(lab_id, "OldWorker".parse().unwrap());
        let node_worker = MemberAddress::new(lab_id, "NodeWorker".parse().unwrap());
        let old_guest_entry = {
            let mut state = lock(&desktop.inner.state);
            let old_guest_entry = state
                .record_worker(
                    old_guest_worker.clone(),
                    SpawnConfirmation::Confirmed(1),
                    WorkerRights {
                        spawner: visitor_one.id().clone(),
                        giver: Some(visitor_one_key.clone()),
                        local_ancestors: Vec::new(),
                        delegators: vec![visitor_one.id().clone()],
                        caps: MeshCap::worker(),
                        channels: BTreeSet::new(),
                    },
                )
                .unwrap();
            state
                .record_worker(
                    node_worker.clone(),
                    SpawnConfirmation::Confirmed(2),
                    WorkerRights {
                        spawner: lead.id().clone(),
                        giver: None,
                        local_ancestors: Vec::new(),
                        delegators: vec![lead.id().clone()],
                        caps: MeshCap::worker(),
                        channels: BTreeSet::new(),
                    },
                )
                .unwrap();
            old_guest_entry
        };

        // Start a DirectMessage, InvokeService, and SpawnWorker from Visitor (gen1).
        let dm_task = {
            let bus = desktop.bus().clone();
            let from = visitor_one.id().clone();
            let to = MemberAddress::new(lab_id, "Lead".parse().unwrap());
            tokio::spawn(async move {
                bus.send(
                    &from,
                    OutgoingMessage::new(Recipient::Member(to.into()), "gen1 dm".parse().unwrap()),
                )
                .await
            })
        };
        let call_task = {
            let node = Arc::clone(&desktop);
            let from = visitor_one.id().clone();
            let service = "svc://files".parse().unwrap();
            tokio::spawn(async move {
                node.call(
                    &from,
                    Some(&NodeRef::Id(lab_id)),
                    &service,
                    "read".parse().unwrap(),
                    serde_json::Value::Null,
                )
                .await
            })
        };
        let spawn_task = {
            let bus = desktop.bus().clone();
            let from = visitor_one.id().clone();
            let req = SpawnRequest {
                member: MemberAddress::new(lab_id, "Helper".parse().unwrap()).into(),
                role: "guest".parse().unwrap(),
                model: None,
                task: "hello".parse().unwrap(),
                channels: BTreeSet::new(),
                capabilities: MeshCap::worker(),
            };
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };

        // Refuse all 3 envelopes from lab as StaleCredential so they stall in state.stalled.
        let mut envelopes = Vec::with_capacity(3);
        for _ in 0..3 {
            let env = next_envelope(&mut conn).await;
            assert_eq!(env.token.grant().subject, lab_id);
            envelopes.push(env);
        }
        for env in &envelopes {
            let stale = harness.reply_from(
                &harness.lab,
                env,
                &ReplyBody::Refused {
                    code: ErrorCode::StaleCredential,
                    message: "stale".into(),
                },
            );
            conn.writer.send(&stale).await.unwrap();
        }
        // Also stall an Interest::Worker renewal for OldWorker belonging to Visitor (gen1).
        {
            let mut state = lock(&desktop.inner.state);
            let stale_worker_letter = Letter::new(
                Outgoing {
                    from: visitor_one.id().clone(),
                    from_key: Some(visitor_one_key.clone()),
                    credential: Some(Arc::clone(&visitor_one_cred)),
                    local_ancestors: Vec::new(),
                    to: EnvelopeTarget::Member(old_guest_worker.clone()),
                    body: EnvelopeBody::RenewCredential(Box::new(visitor_one_cred.token.clone())),
                },
                Interest::Worker {
                    worker: old_guest_worker.clone(),
                    entry: old_guest_entry,
                },
            );
            state.stalled.push(*stale_worker_letter);
        }
        timeout(SOON, async {
            while lock(&desktop.inner.state).stalled.len() < 4 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // Bump epoch to 2, end Visitor (gen1), and register Visitor (gen2) under a DIFFERENT
        // enrolled root subject (`server`) with an epoch-2 credential.
        let epoch_two = harness
            .mesh
            .control_plane
            .bump_policy_epoch()
            .await
            .unwrap();
        drop(visitor_one);
        let gen_two_token = harness.delegate_guest(&harness.server, &harness.desktop, &["Boss"]);
        assert_eq!(gen_two_token.grant().policy_epoch, epoch_two);
        let visitor_two = desktop
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(MemberAddress::new(server_id, "Boss".parse().unwrap())),
                credential: Some(MemberCredential {
                    token: gen_two_token,
                    identity: None,
                }),
                ..MemberSpec::worker("Visitor".parse().unwrap(), Label::default())
            })
            .unwrap();

        // Trigger refresh + resend_stalled via RevokeEpoch.
        let signed_policy = harness.mesh.control_plane.watch_policy().borrow().clone();
        conn.writer
            .send(&Frame::RevokeEpoch(Box::new((*signed_policy).clone())))
            .await
            .unwrap();

        // All 3 gen1 callers must settle immediately with NotRunning rather than borrowing gen2's
        // server credential.
        let dm_receipt = timeout(SOON, dm_task).await.unwrap().unwrap().unwrap();
        assert!(
            matches!(
                dm_receipt.deliveries.as_slice(),
                [delivery]
                    if matches!(
                        &delivery.outcome,
                        DeliveryOutcome::Failed { reason } if reason.contains("not running")
                    )
            ),
            "expected NotRunning delivery failure for gen1 DirectMessage, got {dm_receipt:?}"
        );
        let call_err = timeout(SOON, call_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(call_err, MeshError::NotRunning(_)),
            "expected NotRunning for gen1 InvokeService, got {call_err:?}"
        );
        let spawn_err = timeout(SOON, spawn_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(spawn_err, MeshError::NotRunning(_)),
            "expected NotRunning for gen1 SpawnWorker, got {spawn_err:?}"
        );

        // No stalled entries may remain; OldWorker must be evicted while NodeWorker remains.
        {
            let state = lock(&desktop.inner.state);
            assert!(
                state.stalled.is_empty(),
                "ended guest letters remained stalled: {:?}",
                state.stalled
            );
            assert!(!state.workers.contains_key(&old_guest_worker));
            assert!(state.workers.contains_key(&node_worker));
        }

        // Drain wire frames during a quiet window: only NodeWorker's renewal (under desktop's own
        // subject) and Frame::Renew may appear, NEVER any gen1 retry or server-signed envelope.
        let quiet = Duration::from_millis(120);
        while let Ok(Ok(Some(frame))) = timeout(quiet, conn.reader.receive(IDLE_DEADLINE)).await {
            match frame {
                Frame::Renew { request, .. } => {
                    conn.writer.send(&Frame::Ack { request }).await.unwrap();
                }
                Frame::RelayEnvelope(env) => {
                    assert_ne!(
                        env.token.grant().subject,
                        server_id,
                        "stalled gen1 letter hijacked gen2's server credential: {:?}",
                        env.header
                    );
                    let opened = env
                        .open(
                            &harness.mesh.control_plane.trust_root(),
                            desktop.bus().now_ms(),
                        )
                        .unwrap();
                    assert!(
                        matches!(opened.body, EnvelopeBody::RenewCredential(_))
                            && opened.header.to == EnvelopeTarget::Member(node_worker.clone()),
                        "unexpected envelope after ended guest stalled letters: {:?}",
                        opened.header
                    );
                    conn.writer
                        .send(&harness.reply_from(&harness.lab, &env, &ReplyBody::Done))
                        .await
                        .unwrap();
                }
                _ => {}
            }
        }

        // Also cover the in-flight end path (e.g., send_replies_later): Visitor (gen2) sends a DM,
        // ends before StaleCredential returns, and gen3 takes its name before fail() runs.
        let dm_in_flight = {
            let bus = desktop.bus().clone();
            let from = visitor_two.id().clone();
            let to = MemberAddress::new(server_id, "Boss".parse().unwrap());
            tokio::spawn(async move {
                bus.send(
                    &from,
                    OutgoingMessage::new(Recipient::Member(to.into()), "gen2 dm".parse().unwrap()),
                )
                .await
            })
        };
        let gen_two_env = next_envelope(&mut conn).await;
        assert_eq!(gen_two_env.token.grant().subject, server_id);
        drop(visitor_two);
        let gen_three_token = harness.delegate_guest(&harness.lab, &harness.desktop, &["Lead"]);
        let visitor_three = desktop
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(MemberAddress::new(lab_id, "Lead".parse().unwrap())),
                credential: Some(MemberCredential {
                    token: gen_three_token,
                    identity: None,
                }),
                ..MemberSpec::worker("Visitor".parse().unwrap(), Label::default())
            })
            .unwrap();
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &gen_two_env,
                &ReplyBody::Refused {
                    code: ErrorCode::StaleCredential,
                    message: "stale".into(),
                },
            ))
            .await
            .unwrap();
        let dm_two_receipt = timeout(SOON, dm_in_flight).await.unwrap().unwrap().unwrap();
        assert!(
            matches!(
                dm_two_receipt.deliveries.as_slice(),
                [delivery]
                    if matches!(
                        &delivery.outcome,
                        DeliveryOutcome::Failed { reason } if reason.contains("not running")
                    )
            ),
            "expected NotRunning when gen2 ended before StaleCredential, got {dm_two_receipt:?}"
        );
        assert!(lock(&desktop.inner.state).stalled.is_empty());

        // Control: a LIVE guest generation (`visitor_three`) that stalls SpawnWorker and receives
        // a genuine renewal for its own generation still re-narrows and succeeds.
        let live_spawn = {
            let bus = desktop.bus().clone();
            let from = visitor_three.id().clone();
            let req = SpawnRequest {
                member: MemberAddress::new(lab_id, "LiveHelper".parse().unwrap()).into(),
                role: "guest".parse().unwrap(),
                model: None,
                task: "hello".parse().unwrap(),
                channels: BTreeSet::new(),
                capabilities: MeshCap::worker(),
            };
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let first_live = next_envelope(&mut conn).await;
        let epoch_three = harness
            .mesh
            .control_plane
            .bump_policy_epoch()
            .await
            .unwrap();
        conn.writer
            .send(&harness.reply_from(
                &harness.lab,
                &first_live,
                &ReplyBody::Refused {
                    code: ErrorCode::StaleCredential,
                    message: "stale".into(),
                },
            ))
            .await
            .unwrap();
        timeout(SOON, async {
            while lock(&desktop.inner.state).stalled.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let renewed_gen_three = harness.delegate_guest(&harness.lab, &harness.desktop, &["Lead"]);
        assert_eq!(renewed_gen_three.grant().policy_epoch, epoch_three);
        let renew_header = EnvelopeHeader {
            from: MemberAddress::new(lab_id, "Lead".parse().unwrap()),
            to: EnvelopeTarget::Member(visitor_three.address().clone()),
            session: 1,
            seq: 1,
            to_session: Some(desktop.bus().session()),
            sent_at_ms: desktop.bus().now_ms(),
        };
        let renew_env = RelayEnvelope::seal(
            renew_header,
            harness.mesh.token_of(&harness.lab),
            &EnvelopeBody::RenewCredential(Box::new(renewed_gen_three)),
            &harness.lab,
        )
        .unwrap();
        conn.writer
            .send(&Frame::RelayEnvelope(Box::new(renew_env)))
            .await
            .unwrap();

        let retried = next_envelope(&mut conn).await;
        let opened = retried
            .open(
                &harness.mesh.control_plane.trust_root(),
                desktop.bus().now_ms(),
            )
            .unwrap();
        let EnvelopeBody::SpawnWorker(retried_spawn) = opened.body else {
            panic!("expected retried SpawnWorker, got {:?}", opened.body);
        };
        assert_eq!(retried.token.grant().policy_epoch, epoch_three);
        assert_eq!(retried_spawn.credential.grant().policy_epoch, epoch_three);
        conn.writer
            .send(&harness.reply_from(
                &harness.lab,
                &retried,
                &ReplyBody::Spawned("LiveHelper".parse().unwrap()),
            ))
            .await
            .unwrap();
        let spawned = timeout(SOON, live_spawn).await.unwrap().unwrap().unwrap();
        assert_eq!(spawned.member.as_str(), "LiveHelper");
    }

    #[tokio::test]
    async fn an_in_flight_guest_spawn_never_renews_under_a_replacement_generations_credential() {
        let mut harness = SpawnRouter::start().await;
        let (desktop, mut conn) = harness.connect_desktop().await;
        let lab_id = harness.lab.node_id();
        let helper_addr = MemberAddress::new(lab_id, "Helper".parse().unwrap());

        let muted_token = harness.delegate_guest(&harness.lab, &harness.desktop, &["Muted"]);
        let lead_token = harness.delegate_guest(&harness.lab, &harness.desktop, &["Lead"]);
        assert_ne!(muted_token, lead_token);

        let visitor_one = desktop
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(MemberAddress::new(lab_id, "Muted".parse().unwrap())),
                credential: Some(MemberCredential {
                    token: muted_token,
                    identity: None,
                }),
                ..MemberSpec::worker("Visitor".parse().unwrap(), Label::default())
            })
            .unwrap();

        let bus = desktop.bus().clone();
        let from = visitor_one.id().clone();
        let req = SpawnRequest {
            member: helper_addr.clone().into(),
            role: "guest".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
        };
        let mut spawning = tokio::spawn(async move { bus.spawn(&from, req).await });

        // Capture SpawnWorker while still in flight (no policy epoch bump!).
        let spawn_env = next_envelope(&mut conn).await;
        let opened = spawn_env
            .open(
                &harness.mesh.control_plane.trust_root(),
                desktop.bus().now_ms(),
            )
            .unwrap();
        let EnvelopeBody::SpawnWorker(spawn_req) = opened.body else {
            panic!("expected SpawnWorker, got {:?}", opened.body);
        };
        let initial_delegators: Vec<_> = spawn_req
            .credential
            .blocks()
            .iter()
            .flat_map(|block| block.delegators().iter().map(MemberId::as_str))
            .collect();
        assert!(
            initial_delegators.contains(&"Muted"),
            "expected Muted in initial delegators: {initial_delegators:?}"
        );

        // End Visitor (gen1) and replace it with Visitor (gen2) backed by lab/Lead's token
        // while SpawnWorker(lab/Helper) is still in flight.
        drop(visitor_one);
        let _visitor_two = desktop
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(MemberAddress::new(lab_id, "Lead".parse().unwrap())),
                credential: Some(MemberCredential {
                    token: lead_token,
                    identity: None,
                }),
                ..MemberSpec::worker("Visitor".parse().unwrap(), Label::default())
            })
            .unwrap();

        // Confirm Spawned("Helper"): settle must NOT treat Visitor (gen2)'s token as a rotation
        // of Visitor (gen1), must NOT record dead rights, and must NOT send RenewCredential.
        conn.writer
            .send(&harness.reply_from(
                &harness.lab,
                &spawn_env,
                &ReplyBody::Spawned("Helper".parse().unwrap()),
            ))
            .await
            .unwrap();
        let confirmed = timeout(SOON, &mut spawning)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(confirmed, helper_addr);
        assert!(
            !lock(&desktop.inner.state)
                .workers
                .contains_key(&helper_addr),
            "ended giver's worker was registered for renewals"
        );

        let quiet = Duration::from_millis(120);
        while let Ok(Ok(Some(frame))) = timeout(quiet, conn.reader.receive(IDLE_DEADLINE)).await {
            if let Frame::RelayEnvelope(env) = frame {
                let opened = env
                    .open(
                        &harness.mesh.control_plane.trust_root(),
                        desktop.bus().now_ms(),
                    )
                    .unwrap();
                panic!(
                    "desktop sent unexpected envelope after ended guest's SpawnWorker confirmed: {:?}",
                    opened.body
                );
            }
        }
    }

    #[tokio::test]
    async fn a_stalled_worker_renewal_never_uses_a_replaced_spawners_ancestors() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let remote_addr = MemberAddress::new(server_id, "Remote".parse().unwrap());

        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let muted = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Muted".parse().unwrap(), Label::default())
            })
            .unwrap();

        let spawn_remote = || SpawnRequest {
            member: remote_addr.clone().into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
        };

        // First generation: lab/Lead -> lab/Sub -> server/Remote.
        let sub_one = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(lead.address().clone()),
                ..MemberSpec::worker("Sub".parse().unwrap(), Label::default())
            })
            .unwrap();
        {
            let bus = lab.bus().clone();
            let from = sub_one.id().clone();
            let req = spawn_remote();
            let mut spawning = tokio::spawn(async move { bus.spawn(&from, req).await });
            let env = next_envelope(&mut conn).await;
            conn.writer
                .send(&harness.reply_from(
                    &harness.server,
                    &env,
                    &ReplyBody::Spawned("Remote".parse().unwrap()),
                ))
                .await
                .unwrap();
            timeout(SOON, &mut spawning)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        let first_entry = lock(&lab.inner.state).workers.get(&remote_addr).unwrap().id;

        // Announce server session 1 so lab sends a RenewCredential for the first generation.
        let server_cert = harness
            .mesh
            .control_plane
            .issue(server_id)
            .unwrap()
            .certificate;
        conn.writer
            .send(&Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: server_cert,
                session: 1,
                complete: true,
                members: Vec::new(),
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();
        let first_renew = next_envelope(&mut conn).await;
        let first_delegators: Vec<_> = first_renew
            .token
            .blocks()
            .iter()
            .flat_map(|block| block.delegators().iter().map(MemberId::as_str))
            .collect();
        assert_eq!(first_delegators, vec!["Lead"]);

        // End lab/Sub (first) and replace with lab/Muted -> lab/Sub -> server/Remote.
        drop(sub_one);
        let sub_two = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(muted.address().clone()),
                ..MemberSpec::worker("Sub".parse().unwrap(), Label::default())
            })
            .unwrap();
        {
            let bus = lab.bus().clone();
            let from = sub_two.id().clone();
            let req = spawn_remote();
            let mut spawning = tokio::spawn(async move { bus.spawn(&from, req).await });
            let env = next_envelope(&mut conn).await;
            conn.writer
                .send(&harness.reply_from(
                    &harness.server,
                    &env,
                    &ReplyBody::Spawned("Remote".parse().unwrap()),
                ))
                .await
                .unwrap();
            timeout(SOON, &mut spawning)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        let second_entry = lock(&lab.inner.state).workers.get(&remote_addr).unwrap().id;
        assert_ne!(first_entry, second_entry);

        // Also stage a stalled first-generation renewal in state.stalled (as if StaleCredential
        // arrived before the replacement confirmed).
        {
            let mut state = lock(&lab.inner.state);
            let stalled_first = Letter::new(
                Outgoing {
                    from: sub_two.id().clone(),
                    from_key: None,
                    credential: None,
                    local_ancestors: vec![lead.id().clone()],
                    to: EnvelopeTarget::Member(remote_addr.clone()),
                    body: EnvelopeBody::RenewCredential(Box::new(state.token.clone())),
                },
                Interest::Worker {
                    worker: remote_addr.clone(),
                    entry: first_entry,
                },
            );
            state.stalled.push(*stalled_first);
        }

        // Deny lab/Muted SPAWN_WORKER on server/*, bump policy epoch, and fail the in-flight
        // first-generation renewal with a router Frame::Error(StaleCredential).
        harness
            .mesh
            .control_plane
            .add_rule(PolicyRule::deny(
                SubjectPattern::Member(muted.address().clone()),
                TargetPattern::members_of(server_id),
                MeshCap::SPAWN_WORKER,
            ))
            .await
            .unwrap();
        let epoch_two = harness
            .mesh
            .control_plane
            .bump_policy_epoch()
            .await
            .unwrap();
        conn.writer
            .send(&Frame::Error {
                request: Some(first_renew.header.seq),
                code: ErrorCode::StaleCredential,
                message: "stale".into(),
            })
            .await
            .unwrap();
        let signed_policy = harness.mesh.control_plane.watch_policy().borrow().clone();
        conn.writer
            .send(&Frame::RevokeEpoch(Box::new((*signed_policy).clone())))
            .await
            .unwrap();

        // Collect all renewal envelopes sent after refresh: ONLY the replacement's renewal
        // (carrying Muted, which policy denies on server/Remote) may be sent, NEVER a retry
        // stamped with Lead's local_ancestors.
        let mut saw_muted_renewal = false;
        let quiet = Duration::from_millis(150);
        while let Ok(Ok(Some(frame))) = timeout(quiet, conn.reader.receive(IDLE_DEADLINE)).await {
            match frame {
                Frame::Renew { request, .. } => {
                    conn.writer.send(&Frame::Ack { request }).await.unwrap();
                }
                Frame::RelayEnvelope(env) => {
                    let opened = env
                        .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
                        .unwrap();
                    if matches!(opened.body, EnvelopeBody::RenewCredential(_)) {
                        let delegators: Vec<_> = env
                            .token
                            .blocks()
                            .iter()
                            .flat_map(|block| block.delegators().iter().map(MemberId::as_str))
                            .collect();
                        assert_eq!(
                            delegators,
                            vec!["Muted"],
                            "stale first-generation renewal leaked Lead's local_ancestors"
                        );
                        assert_eq!(env.token.grant().policy_epoch, epoch_two);
                        let access = crate::policy::Access {
                            member: Some(&opened.header.from.member),
                            target: &Target::Member(remote_addr.clone()),
                            caps: MeshCap::SPAWN_WORKER,
                            task: None,
                        };
                        let auth = lock(&lab.inner.policy).authorize(
                            &opened.token,
                            &access,
                            lab.bus().now_ms(),
                        );
                        assert!(
                            auth.is_err(),
                            "replacement renewal should be denied by policy, got {auth:?}"
                        );
                        saw_muted_renewal = true;
                    }
                }
                _ => {}
            }
        }
        assert!(
            saw_muted_renewal,
            "expected replacement worker renewal carrying Muted"
        );
        assert!(
            lock(&lab.inner.state).stalled.is_empty(),
            "stale first-generation renewal remained stalled"
        );
    }

    #[tokio::test]
    async fn a_stale_worker_renewal_refusal_never_evicts_a_replacement_worker() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let remote_addr = MemberAddress::new(server_id, "Remote".parse().unwrap());

        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let muted = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Muted".parse().unwrap(), Label::default())
            })
            .unwrap();

        let spawn_remote = || SpawnRequest {
            member: remote_addr.clone().into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
        };

        // First generation: lab/Lead -> lab/Sub -> server/Remote.
        let sub_one = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(lead.address().clone()),
                ..MemberSpec::worker("Sub".parse().unwrap(), Label::default())
            })
            .unwrap();
        {
            let bus = lab.bus().clone();
            let from = sub_one.id().clone();
            let req = spawn_remote();
            let mut spawning = tokio::spawn(async move { bus.spawn(&from, req).await });
            let env = next_envelope(&mut conn).await;
            conn.writer
                .send(&harness.reply_from(
                    &harness.server,
                    &env,
                    &ReplyBody::Spawned("Remote".parse().unwrap()),
                ))
                .await
                .unwrap();
            timeout(SOON, &mut spawning)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        let first_entry = lock(&lab.inner.state).workers.get(&remote_addr).unwrap().id;

        // Trigger two in-flight RenewCredential envelopes for the first entry (via two session
        // announcements) so we can test both Refused (settle) and WrongSession (repeat).
        let server_cert = harness
            .mesh
            .control_plane
            .issue(server_id)
            .unwrap()
            .certificate;
        conn.writer
            .send(&Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: server_cert.clone(),
                session: 1,
                complete: true,
                members: Vec::new(),
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();
        let stale_refused_env = next_envelope(&mut conn).await;
        conn.writer
            .send(&Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: server_cert,
                session: 2,
                complete: true,
                members: Vec::new(),
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();
        let stale_wrong_session_env = next_envelope(&mut conn).await;

        // Replace lab/Sub and server/Remote with a second generation.
        drop(sub_one);
        let sub_two = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(muted.address().clone()),
                ..MemberSpec::worker("Sub".parse().unwrap(), Label::default())
            })
            .unwrap();
        {
            let bus = lab.bus().clone();
            let from = sub_two.id().clone();
            let req = spawn_remote();
            let mut spawning = tokio::spawn(async move { bus.spawn(&from, req).await });
            let env = next_envelope(&mut conn).await;
            conn.writer
                .send(&harness.reply_from(
                    &harness.server,
                    &env,
                    &ReplyBody::Spawned("Remote".parse().unwrap()),
                ))
                .await
                .unwrap();
            timeout(SOON, &mut spawning)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        let second_entry = lock(&lab.inner.state).workers.get(&remote_addr).unwrap().id;
        assert_ne!(first_entry, second_entry);

        // 1. A Refused reply to the first entry must NOT evict the replacement entry.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &stale_refused_env,
                &ReplyBody::Refused {
                    code: ErrorCode::NotFound,
                    message: "previous worker ended".into(),
                },
            ))
            .await
            .unwrap();
        // 2. A WrongSession reply to the first entry must NOT resend the obsolete renewal.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &stale_wrong_session_env,
                &ReplyBody::WrongSession { session: 99 },
            ))
            .await
            .unwrap();
        timeout(SOON, async {
            while {
                let state = lock(&lab.inner.state);
                state.pending.contains_key(&stale_refused_env.header.seq)
                    || state
                        .pending
                        .contains_key(&stale_wrong_session_env.header.seq)
            } {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // Confirm no obsolete retry was sent on the wire and replacement entry is intact.
        let quiet = Duration::from_millis(100);
        while let Ok(Ok(Some(frame))) = timeout(quiet, conn.reader.receive(IDLE_DEADLINE)).await {
            if let Frame::RelayEnvelope(env) = frame {
                panic!(
                    "obsolete first-generation renewal was resent: {:?}",
                    env.header
                );
            }
        }
        assert_eq!(
            lock(&lab.inner.state)
                .workers
                .get(&remote_addr)
                .map(|tracked| tracked.id),
            Some(second_entry),
            "stale first-generation refusal evicted the replacement worker"
        );

        // 3. abandon_ended_guest for an obsolete entry must NOT evict the replacement entry.
        {
            let mut state = lock(&lab.inner.state);
            let obsolete_guest_letter = Letter::new(
                Outgoing {
                    from: lead.id().clone(),
                    from_key: Some(lead.key().clone()),
                    credential: None,
                    local_ancestors: Vec::new(),
                    to: EnvelopeTarget::Member(remote_addr.clone()),
                    body: EnvelopeBody::RenewCredential(Box::new(state.token.clone())),
                },
                Interest::Worker {
                    worker: remote_addr.clone(),
                    entry: first_entry,
                },
            );
            lab.inner
                .abandon_ended_guest(&mut state, *obsolete_guest_letter);
            assert_eq!(
                state.workers.get(&remote_addr).map(|tracked| tracked.id),
                Some(second_entry),
                "abandon_ended_guest evicted replacement worker entry"
            );
        }

        // 4. Replacement worker still receives subsequent policy epoch renewals.
        let epoch_two = harness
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
        let replacement_renew = next_envelope(&mut conn).await;
        assert_eq!(replacement_renew.token.grant().policy_epoch, epoch_two);
        let replacement_delegators: Vec<_> = replacement_renew
            .token
            .blocks()
            .iter()
            .flat_map(|block| block.delegators().iter().map(MemberId::as_str))
            .collect();
        assert_eq!(replacement_delegators, vec!["Muted"]);

        // 5. Control: a Refused reply to the replacement's OWN renewal DOES evict it.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &replacement_renew,
                &ReplyBody::Refused {
                    code: ErrorCode::NotFound,
                    message: "replacement ended".into(),
                },
            ))
            .await
            .unwrap();
        timeout(SOON, async {
            while lock(&lab.inner.state)
                .pending
                .contains_key(&replacement_renew.header.seq)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            !lock(&lab.inner.state).workers.contains_key(&remote_addr),
            "refusal of current worker entry failed to evict it"
        );
    }

    #[tokio::test]
    async fn reordered_or_expired_spawn_replies_never_overwrite_a_newer_worker_or_renew_over_it() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();

        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let muted = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Muted".parse().unwrap(), Label::default())
            })
            .unwrap();
        let ops: ChannelName = "#ops".parse().unwrap();
        {
            let bus = lab.bus().clone();
            let lead_id = lead.id().clone();
            let ops_channel = ops.clone();
            let mut creating = tokio::spawn(async move {
                bus.create_channel(&lead_id, ops_channel, Label::default())
                    .await
            });
            timeout(SOON, async {
                loop {
                    if let Frame::RelayEnvelope(env) =
                        conn.reader.receive(IDLE_DEADLINE).await.unwrap().unwrap()
                    {
                        conn.writer
                            .send(&Frame::Ack {
                                request: env.header.seq,
                            })
                            .await
                            .unwrap();
                        if env.header.to == EnvelopeTarget::Channel(ops.clone()) {
                            break;
                        }
                    }
                }
            })
            .await
            .unwrap();
            timeout(SOON, &mut creating)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }

        let spawn_req = |name: &str, channels: BTreeSet<ChannelName>, caps: MeshCap| SpawnRequest {
            member: MemberAddress::new(server_id, name.parse().unwrap()).into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels,
            capabilities: caps,
        };

        // 1. Reordered Spawned after a newer case-variant spawn confirmed + token rotated.
        let mut lead_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("Remote", BTreeSet::from([ops.clone()]), MeshCap::ALL);
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let lead_env = next_envelope(&mut conn).await;

        let mut muted_spawn = {
            let bus = lab.bus().clone();
            let from = muted.id().clone();
            let req = spawn_req("remote", BTreeSet::new(), MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let muted_env = next_envelope(&mut conn).await;

        // Confirm the newer spawn (Muted, case-variant `remote`) first.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &muted_env,
                &ReplyBody::Spawned("remote".parse().unwrap()),
            ))
            .await
            .unwrap();
        let confirmed_muted = timeout(SOON, &mut muted_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let remote_lower = MemberAddress::new(server_id, "remote".parse().unwrap());
        let remote_upper = MemberAddress::new(server_id, "Remote".parse().unwrap());
        assert_eq!(confirmed_muted, remote_lower);
        let muted_entry_id = lock(&lab.inner.state)
            .workers
            .get(&remote_lower)
            .unwrap()
            .id;

        // Rotate lab's token (epoch 2) so lead_env's parent_token_changed returns Some(true),
        // and drain the legitimate renewal for `remote`.
        let epoch_two = harness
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
        let legit_renew = next_envelope(&mut conn).await;
        assert_eq!(legit_renew.token.grant().policy_epoch, epoch_two);
        assert_eq!(legit_renew.header.from.member.as_str(), "Muted");
        conn.writer
            .send(&harness.reply_from(&harness.server, &legit_renew, &ReplyBody::Done))
            .await
            .unwrap();

        // Now deliver the withheld older reply (Lead, `Remote`): must NOT overwrite `remote`
        // or send a renewal from Lead.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &lead_env,
                &ReplyBody::Spawned("Remote".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut lead_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            assert!(!state.workers.contains_key(&remote_upper));
            let tracked = state.workers.get(&remote_lower).unwrap();
            assert_eq!(tracked.id, muted_entry_id);
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(muted_env.header.seq)
            );
            assert_eq!(tracked.rights.spawner.as_str(), "Muted");
            assert_eq!(tracked.rights.delegators, vec![muted.id().clone()]);
            assert!(tracked.rights.channels.is_empty());
        }
        let quiet = Duration::from_millis(120);
        while let Ok(Ok(Some(frame))) = timeout(quiet, conn.reader.receive(IDLE_DEADLINE)).await {
            if let Frame::RelayEnvelope(env) = frame {
                panic!(
                    "stale Spawned reply triggered unexpected envelope: {:?}",
                    env.header
                );
            }
        }

        // 2. Older Spawned reply arrives while a newer SpawnWorker is still in flight: record the
        // first confirmed worker immediately and replace it only once the later spawn confirms.
        let in_flight_addr = MemberAddress::new(server_id, "InFlight".parse().unwrap());
        let mut old_in_flight = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("InFlight", BTreeSet::from([ops.clone()]), MeshCap::ALL);
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let old_in_flight_env = next_envelope(&mut conn).await;

        let epoch_three = harness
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
        let remote_renew = next_envelope(&mut conn).await;
        assert_eq!(remote_renew.token.grant().policy_epoch, epoch_three);
        conn.writer
            .send(&harness.reply_from(&harness.server, &remote_renew, &ReplyBody::Done))
            .await
            .unwrap();

        let mut new_in_flight = {
            let bus = lab.bus().clone();
            let from = muted.id().clone();
            let req = spawn_req("InFlight", BTreeSet::new(), MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let new_in_flight_env = next_envelope(&mut conn).await;

        // Deliver the older reply while `new_in_flight_env` is still pending: Lead's worker is
        // recorded right away and immediately renewed to epoch_three.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_in_flight_env,
                &ReplyBody::Spawned("InFlight".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut old_in_flight)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let old_entry_id = {
            let state = lock(&lab.inner.state);
            let tracked = state
                .workers
                .get(&in_flight_addr)
                .expect("first confirmed worker should be recorded while newer spawn is pending");
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(old_in_flight_env.header.seq)
            );
            assert_eq!(tracked.rights.spawner.as_str(), "Lead");
            tracked.id
        };
        let old_in_flight_renew = next_envelope(&mut conn).await;
        assert_eq!(old_in_flight_renew.token.grant().policy_epoch, epoch_three);
        assert_eq!(old_in_flight_renew.header.from.member.as_str(), "Lead");
        conn.writer
            .send(&harness.reply_from(&harness.server, &old_in_flight_renew, &ReplyBody::Done))
            .await
            .unwrap();

        // Confirm the newer spawn: Muted replaces Lead with a new WorkerEntryId.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &new_in_flight_env,
                &ReplyBody::Spawned("InFlight".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut new_in_flight)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&in_flight_addr).unwrap();
            assert_ne!(tracked.id, old_entry_id);
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(new_in_flight_env.header.seq)
            );
            assert_eq!(tracked.rights.spawner.as_str(), "Muted");
        }

        // 3. Newer guest spawn whose giver ended before confirmation supersedes older Lead spawn.
        let takeover_addr = MemberAddress::new(server_id, "GuestTakeover".parse().unwrap());
        let guest_token = harness.delegate_guest(&harness.desktop, &harness.lab, &["Boss"]);
        let guest = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(MemberAddress::new(
                    harness.desktop.node_id(),
                    "Boss".parse().unwrap(),
                )),
                credential: Some(MemberCredential {
                    token: guest_token.clone(),
                    identity: None,
                }),
                ..MemberSpec::worker("Guest".parse().unwrap(), Label::default())
            })
            .unwrap();
        let mut lead_takeover = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("GuestTakeover", BTreeSet::new(), MeshCap::ALL);
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let lead_takeover_env = next_envelope(&mut conn).await;
        let mut guest_takeover = {
            let bus = lab.bus().clone();
            let from = guest.id().clone();
            let req = spawn_req("GuestTakeover", BTreeSet::new(), MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let guest_takeover_env = next_envelope(&mut conn).await;
        drop(guest);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &guest_takeover_env,
                &ReplyBody::Spawned("GuestTakeover".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut guest_takeover)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &lead_takeover_env,
                &ReplyBody::Spawned("GuestTakeover".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut lead_takeover)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            !lock(&lab.inner.state).workers.contains_key(&takeover_addr),
            "older Lead spawn resurrected entry after newer ended-guest spawn confirmed"
        );

        // 4. Ended guest gen1 late Spawned reply must never evict newer gen2 from state.workers.
        let protected_addr = MemberAddress::new(server_id, "Protected".parse().unwrap());
        let old_guest = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(MemberAddress::new(
                    harness.desktop.node_id(),
                    "Boss".parse().unwrap(),
                )),
                credential: Some(MemberCredential {
                    token: guest_token,
                    identity: None,
                }),
                ..MemberSpec::worker("OldGuest".parse().unwrap(), Label::default())
            })
            .unwrap();
        let mut old_guest_spawn = {
            let bus = lab.bus().clone();
            let from = old_guest.id().clone();
            let req = spawn_req("Protected", BTreeSet::new(), MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let old_guest_env = next_envelope(&mut conn).await;
        drop(old_guest);

        let mut protected_spawn = {
            let bus = lab.bus().clone();
            let from = muted.id().clone();
            let req = spawn_req("Protected", BTreeSet::new(), MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let protected_env = next_envelope(&mut conn).await;
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &protected_env,
                &ReplyBody::Spawned("Protected".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut protected_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_guest_env,
                &ReplyBody::Spawned("Protected".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut old_guest_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            lock(&lab.inner.state)
                .workers
                .get(&protected_addr)
                .map(|tracked| tracked.confirmation),
            Some(SpawnConfirmation::Confirmed(protected_env.header.seq)),
            "ended guest gen1 late Spawned reply evicted newer gen2"
        );

        // 5. A Spawned reply arriving after the caller gave up (`is_over()`) still records the
        //    worker so its credential is renewed on subsequent policy epochs.
        let abandoned_addr = MemberAddress::new(server_id, "Abandoned".parse().unwrap());
        let abandoned_handle = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("Abandoned", BTreeSet::new(), MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let abandoned_env = next_envelope(&mut conn).await;
        abandoned_handle.abort();
        assert!(abandoned_handle.await.is_err());
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &abandoned_env,
                &ReplyBody::Spawned("Abandoned".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, async {
            while lock(&lab.inner.state)
                .pending
                .contains_key(&abandoned_env.header.seq)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            lock(&lab.inner.state)
                .workers
                .get(&abandoned_addr)
                .map(|tracked| tracked.confirmation),
            Some(SpawnConfirmation::Confirmed(abandoned_env.header.seq)),
            "abandoned Spawned reply did not record running worker"
        );
        let epoch_four = harness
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
        let mut saw_abandoned_renew = false;
        timeout(SOON, async {
            while !saw_abandoned_renew {
                let env = next_envelope(&mut conn).await;
                if env.header.to == EnvelopeTarget::Member(abandoned_addr.clone()) {
                    let opened = env
                        .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
                        .unwrap();
                    let EnvelopeBody::RenewCredential(renewed) = opened.body else {
                        panic!("expected RenewCredential, got {:?}", opened.body);
                    };
                    assert_eq!(renewed.grant().policy_epoch, epoch_four);
                    saw_abandoned_renew = true;
                }
                conn.writer
                    .send(&harness.reply_from(&harness.server, &env, &ReplyBody::Done))
                    .await
                    .unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn router_error_and_disconnect_during_spawn_keep_renewing_until_refused() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();

        let spawn_req = |name: &str| SpawnRequest {
            member: MemberAddress::new(server_id, name.parse().unwrap()).into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
        };

        // 1. Router returns Frame::Error while SpawnWorker is in flight: lab retains the worker's
        //    rights, renews it on the next policy epoch, and drops it only once the remote node
        //    explicitly refuses a renewal.
        let router_err_addr = MemberAddress::new(server_id, "RouterLost".parse().unwrap());
        let mut err_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("RouterLost");
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let err_env = next_envelope(&mut conn).await;
        conn.writer
            .send(&Frame::Error {
                request: Some(err_env.header.seq),
                code: ErrorCode::Unavailable,
                message: "peer unreachable".into(),
            })
            .await
            .unwrap();
        let outcome = timeout(SOON, &mut err_spawn).await.unwrap().unwrap();
        assert!(matches!(
            outcome,
            Err(MeshError::Remote {
                code: ErrorCode::Unavailable,
                ..
            })
        ));
        assert_eq!(
            lock(&lab.inner.state)
                .workers
                .get(&router_err_addr)
                .map(|tracked| tracked.confirmation),
            Some(SpawnConfirmation::Uncertain(err_env.header.seq)),
            "router error dropped uncertain worker before remote node refused renewal"
        );

        let epoch_two = harness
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
        assert_eq!(
            opened.header.to,
            EnvelopeTarget::Member(router_err_addr.clone())
        );
        let EnvelopeBody::RenewCredential(renewed) = opened.body else {
            panic!("expected RenewCredential, got {:?}", opened.body);
        };
        assert_eq!(renewed.grant().policy_epoch, epoch_two);
        // Remote node refuses the renewal -> now evicted.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &renew_env,
                &ReplyBody::Refused {
                    code: ErrorCode::NotFound,
                    message: "no such member".into(),
                },
            ))
            .await
            .unwrap();
        timeout(SOON, async {
            while lock(&lab.inner.state)
                .workers
                .contains_key(&router_err_addr)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // 2. Link disconnects while SpawnWorker is in flight: lab retains the worker's rights so
        //    reconnecting immediately attempts renewal.
        let drop_addr = MemberAddress::new(server_id, "LinkLost".parse().unwrap());
        let mut drop_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("LinkLost");
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let drop_env = next_envelope(&mut conn).await;
        lab.inner.disconnect();
        let drop_outcome = timeout(SOON, &mut drop_spawn).await.unwrap().unwrap();
        assert!(matches!(drop_outcome, Err(MeshError::Closed)));
        assert_eq!(
            lock(&lab.inner.state)
                .workers
                .get(&drop_addr)
                .map(|tracked| tracked.confirmation),
            Some(SpawnConfirmation::Uncertain(drop_env.header.seq)),
            "disconnect dropped uncertain worker before remote node refused renewal"
        );
    }

    #[tokio::test]
    async fn interrupted_duplicate_spawn_does_not_overwrite_confirmed_running_worker() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let server_cert = harness
            .mesh
            .control_plane
            .issue(server_id)
            .unwrap()
            .certificate;
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let muted = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Muted".parse().unwrap(), Label::default())
            })
            .unwrap();

        let worker_addr = MemberAddress::new(server_id, "Worker".parse().unwrap());
        let spawn_req = |caps: MeshCap| SpawnRequest {
            member: worker_addr.clone().into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: caps,
        };

        // 1. Lead starts `server/Worker` with full worker caps and receives Spawned confirmation.
        let mut lead_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req(MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let lead_env = next_envelope(&mut conn).await;
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &lead_env,
                &ReplyBody::Spawned("Worker".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut lead_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let confirmed_entry = lock(&lab.inner.state).workers.get(&worker_addr).unwrap().id;

        // 2. An explicit router removal below capacity leaves the signed confirmation and rights
        //    intact. Muted then attempts a duplicate spawn and gets a router error.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: server_cert,
                session: 1,
                complete: false,
                members: Vec::new(),
                removed: vec![worker_addr.member.clone()],
                left: false,
            })))
            .await
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&worker_addr).unwrap();
            assert!(tracked.router_removed);
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(lead_env.header.seq)
            );
            assert_eq!(tracked.rights.caps, MeshCap::worker());
        }
        let removal_renewal = next_envelope(&mut conn).await;
        lab.inner
            .receive(Frame::Ack {
                request: removal_renewal.header.seq,
            })
            .await
            .unwrap();
        assert!(
            lock(&lab.inner.state)
                .workers
                .get(&worker_addr)
                .unwrap()
                .router_removed
        );
        let mut muted_spawn = {
            let bus = lab.bus().clone();
            let from = muted.id().clone();
            let req = spawn_req(MeshCap::DISCOVER);
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let muted_env = next_envelope(&mut conn).await;
        conn.writer
            .send(&Frame::Error {
                request: Some(muted_env.header.seq),
                code: ErrorCode::Unavailable,
                message: "router dropped duplicate".into(),
            })
            .await
            .unwrap();
        assert!(
            timeout(SOON, &mut muted_spawn)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&worker_addr).unwrap();
            assert_eq!(tracked.id, confirmed_entry);
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(lead_env.header.seq)
            );
            assert_eq!(tracked.rights.spawner.as_str(), "Lead");
            assert_eq!(tracked.rights.caps, MeshCap::worker());
            assert!(tracked.router_removed);
        }

        // 3. At capacity, disconnecting from this router clears its unsigned hint. A subsequent
        //    policy-filtered empty roster therefore cannot reclaim the confirmed worker.
        {
            let mut state = lock(&lab.inner.state);
            let rights = state.workers.get(&worker_addr).unwrap().rights.clone();
            for index in 1..MAX_WORKERS {
                let addr = MemberAddress::new(server_id, format!("Filler{index}").parse().unwrap());
                state
                    .record_worker(addr, SpawnConfirmation::Confirmed(0), rights.clone())
                    .unwrap();
            }
            assert_eq!(state.workers.len(), MAX_WORKERS);
        }
        lab.inner.disconnect();
        {
            let mut state = lock(&lab.inner.state);
            let tracked = state.workers.get(&worker_addr).unwrap();
            assert_eq!(tracked.id, confirmed_entry);
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(lead_env.header.seq)
            );
            assert_eq!(tracked.rights.spawner.as_str(), "Lead");
            assert_eq!(tracked.rights.caps, MeshCap::worker());
            assert!(
                !tracked.router_removed,
                "disconnect did not clear the unsigned router removal hint"
            );
            state.prune_ended_workers(&BTreeSet::new(), &BTreeSet::new());
            assert_eq!(state.workers.len(), MAX_WORKERS);
            assert!(state.workers.contains_key(&worker_addr));
        }
    }

    #[tokio::test]
    async fn lost_respawn_after_ended_worker_records_new_rights_even_when_roster_shows_running_and_checks_exact_name()
     {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let server_cert = harness
            .mesh
            .control_plane
            .issue(server_id)
            .unwrap()
            .certificate;

        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let scout = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Scout".parse().unwrap(), Label::default())
            })
            .unwrap();

        let make_record =
            |name: &str, state: crate::roster::MemberState| crate::roster::MemberRecord {
                member_id: name.parse().unwrap(),
                node_id: server_id,
                role: Label::default(),
                model: None,
                state,
                channels: BTreeSet::new(),
                capabilities: MeshCap::worker(),
                waiting_for: None,
                spawned_by: None,
                updated_at_ms: 1,
            };
        let sync_roster = |members: Vec<crate::roster::MemberRecord>| {
            lab.bus()
                .apply_roster(crate::protocol::RosterSync {
                    node: server_cert.clone(),
                    session: 1,
                    complete: true,
                    members,
                    removed: Vec::new(),
                    left: false,
                })
                .unwrap();
        };
        let spawn_req = |name: &str, caps: MeshCap| SpawnRequest {
            member: MemberAddress::new(server_id, name.parse().unwrap()).into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: caps,
        };

        // 1. Lead starts `server/Worker` with DISCOVER only and receives Spawned confirmation.
        let worker_upper = MemberAddress::new(server_id, "Worker".parse().unwrap());
        let mut first_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("Worker", MeshCap::DISCOVER);
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let first_env = next_envelope(&mut conn).await;
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &first_env,
                &ReplyBody::Spawned("Worker".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut first_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // 2. First `server/Worker` ends in the roster. Scout then starts a new `server/Worker`.
        //    Before the reply arrives, the remote node publishes the new running `server/Worker`
        //    in the roster and the router connection drops. Because `spawn_worker` already pruned
        //    the ended worker when Scout sent the request, Scout's uncertain rights are recorded.
        sync_roster(vec![make_record(
            "Worker",
            crate::roster::MemberState::Stopped,
        )]);
        let mut second_spawn = {
            let bus = lab.bus().clone();
            let from = scout.id().clone();
            let req = spawn_req("Worker", MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let second_env = next_envelope(&mut conn).await;
        sync_roster(vec![make_record(
            "Worker",
            crate::roster::MemberState::Idle,
        )]);
        lab.inner.disconnect();
        assert!(
            timeout(SOON, &mut second_spawn)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        {
            let state = lock(&lab.inner.state);
            let tracked = state
                .workers
                .get(&worker_upper)
                .expect("Scout's lost respawn after ended worker must be retained");
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Uncertain(second_env.header.seq)
            );
            assert_eq!(tracked.rights.spawner.as_str(), "Scout");
            assert_eq!(tracked.rights.caps, MeshCap::worker());
        }

        // 3. In a fresh session, confirm `server/worker` (lowercase) while the roster lists an
        //    ended `Worker` next to the running `worker`. A lost duplicate spawn of `worker` must
        //    check the exact recorded name (`worker`) and keep Lead's running worker intact.
        let mut harness2 = SpawnRouter::start().await;
        let (lab2, mut conn2) = harness2.connect_lab().await;
        let server_id2 = harness2.server.node_id();
        let server_cert2 = harness2
            .mesh
            .control_plane
            .issue(server_id2)
            .unwrap()
            .certificate;
        let lead2 = lab2
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let scout2 = lab2
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Scout".parse().unwrap(), Label::default())
            })
            .unwrap();
        let make_record2 =
            |name: &str, state: crate::roster::MemberState| crate::roster::MemberRecord {
                member_id: name.parse().unwrap(),
                node_id: server_id2,
                role: Label::default(),
                model: None,
                state,
                channels: BTreeSet::new(),
                capabilities: MeshCap::worker(),
                waiting_for: None,
                spawned_by: None,
                updated_at_ms: 1,
            };
        let sync_roster2 = |members: Vec<crate::roster::MemberRecord>| {
            lab2.bus()
                .apply_roster(crate::protocol::RosterSync {
                    node: server_cert2.clone(),
                    session: 1,
                    complete: true,
                    members,
                    removed: Vec::new(),
                    left: false,
                })
                .unwrap();
        };
        let spawn_req2 = |name: &str, caps: MeshCap| SpawnRequest {
            member: MemberAddress::new(server_id2, name.parse().unwrap()).into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: caps,
        };

        let worker_lower = MemberAddress::new(server_id2, "worker".parse().unwrap());
        sync_roster2(vec![make_record2(
            "Worker",
            crate::roster::MemberState::Stopped,
        )]);
        let mut lower_spawn = {
            let bus = lab2.bus().clone();
            let from = lead2.id().clone();
            let req = spawn_req2("worker", MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let lower_env = next_envelope(&mut conn2).await;
        conn2
            .writer
            .send(&harness2.reply_from(
                &harness2.server,
                &lower_env,
                &ReplyBody::Spawned("worker".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut lower_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let lower_entry = lock(&lab2.inner.state)
            .workers
            .get(&worker_lower)
            .unwrap()
            .id;

        sync_roster2(vec![
            make_record2("Worker", crate::roster::MemberState::Stopped),
            make_record2("worker", crate::roster::MemberState::Idle),
        ]);
        let mut dup_lower = {
            let bus = lab2.bus().clone();
            let from = scout2.id().clone();
            let req = spawn_req2("worker", MeshCap::DISCOVER);
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let _dup_env = next_envelope(&mut conn2).await;
        lab2.inner.disconnect();
        assert!(
            timeout(SOON, &mut dup_lower)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        {
            let state = lock(&lab2.inner.state);
            let tracked = state.workers.get(&worker_lower).unwrap();
            assert_eq!(tracked.id, lower_entry);
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(lower_env.header.seq)
            );
            assert_eq!(tracked.rights.spawner.as_str(), "Lead");
            assert_eq!(tracked.rights.caps, MeshCap::worker());
        }
    }

    #[tokio::test]
    async fn a_router_error_or_ack_on_a_parallel_spawn_does_not_prevent_recording_the_confirmed_worker()
     {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();

        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let ops: ChannelName = "#ops".parse().unwrap();
        {
            let bus = lab.bus().clone();
            let lead_id = lead.id().clone();
            let ops_channel = ops.clone();
            let mut creating = tokio::spawn(async move {
                bus.create_channel(&lead_id, ops_channel, Label::default())
                    .await
            });
            timeout(SOON, async {
                loop {
                    if let Frame::RelayEnvelope(env) =
                        conn.reader.receive(IDLE_DEADLINE).await.unwrap().unwrap()
                    {
                        conn.writer
                            .send(&Frame::Ack {
                                request: env.header.seq,
                            })
                            .await
                            .unwrap();
                        if env.header.to == EnvelopeTarget::Channel(ops.clone()) {
                            break;
                        }
                    }
                }
            })
            .await
            .unwrap();
            timeout(SOON, &mut creating)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }

        let spawn_req = |name: &str, channels: BTreeSet<ChannelName>, caps: MeshCap| SpawnRequest {
            member: MemberAddress::new(server_id, name.parse().unwrap()).into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels,
            capabilities: caps,
        };

        for (gen1_name, gen2_name, send_error) in [
            ("RouterErr", "routererr", true),
            ("RouterAck", "routerack", false),
        ] {
            // 1. First spawn is in flight.
            let mut gen1_spawn = {
                let bus = lab.bus().clone();
                let from = lead.id().clone();
                let req = spawn_req(gen1_name, BTreeSet::new(), MeshCap::worker());
                tokio::spawn(async move { bus.spawn(&from, req).await })
            };
            let gen1_env = next_envelope(&mut conn).await;

            // 2. Rotate lab's credential while gen1 is in flight so confirming gen1 immediately
            //    renews it to the current policy epoch.
            let next_epoch = harness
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
            timeout(SOON, async {
                loop {
                    match conn.reader.receive(IDLE_DEADLINE).await.unwrap().unwrap() {
                        Frame::Renew { request, token } => {
                            conn.writer.send(&Frame::Ack { request }).await.unwrap();
                            if token.grant().policy_epoch == next_epoch {
                                break;
                            }
                        }
                        Frame::RelayEnvelope(env) => {
                            // Renewals for previously confirmed workers from earlier loop iterations.
                            conn.writer
                                .send(&harness.reply_from(&harness.server, &env, &ReplyBody::Done))
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
            })
            .await
            .unwrap();

            // 3. A parallel spawn for the same worker fails with a router Frame::Error or Ack.
            let mut gen2_spawn = {
                let bus = lab.bus().clone();
                let from = lead.id().clone();
                let req = spawn_req(gen2_name, BTreeSet::from([ops.clone()]), MeshCap::ALL);
                tokio::spawn(async move { bus.spawn(&from, req).await })
            };
            let gen2_env = next_envelope(&mut conn).await;
            assert!(gen2_env.header.seq > gen1_env.header.seq);

            let router_frame = if send_error {
                Frame::Error {
                    request: Some(gen2_env.header.seq),
                    code: ErrorCode::Unavailable,
                    message: "peer unreachable".into(),
                }
            } else {
                Frame::Ack {
                    request: gen2_env.header.seq,
                }
            };
            conn.writer.send(&router_frame).await.unwrap();
            let gen2_outcome = timeout(SOON, &mut gen2_spawn).await.unwrap().unwrap();
            if send_error {
                assert!(
                    matches!(
                        gen2_outcome,
                        Err(MeshError::Remote {
                            code: ErrorCode::Unavailable,
                            ..
                        })
                    ),
                    "expected Unavailable for router Frame::Error, got {gen2_outcome:?}"
                );
            } else {
                assert!(
                    matches!(gen2_outcome, Err(MeshError::Malformed { .. })),
                    "expected Malformed for router Frame::Ack on SpawnWorker, got {gen2_outcome:?}"
                );
            }
            assert!(
                !lock(&lab.inner.state)
                    .pending
                    .contains_key(&gen2_env.header.seq)
            );

            // 4. First spawn confirms: because gen2 was never confirmed, gen1 MUST be recorded
            //    and immediately receive its next_epoch credential renewal.
            conn.writer
                .send(&harness.reply_from(
                    &harness.server,
                    &gen1_env,
                    &ReplyBody::Spawned(gen1_name.parse().unwrap()),
                ))
                .await
                .unwrap();
            timeout(SOON, &mut gen1_spawn)
                .await
                .unwrap()
                .unwrap()
                .unwrap();

            let gen1_addr = MemberAddress::new(server_id, gen1_name.parse().unwrap());
            assert_eq!(
                lock(&lab.inner.state)
                    .workers
                    .get(&gen1_addr)
                    .map(|tracked| tracked.confirmation),
                Some(SpawnConfirmation::Confirmed(gen1_env.header.seq)),
                "confirmed gen1 worker was not recorded after unconfirmed parallel gen2 failed ({gen1_name})"
            );
            let renew_env = next_envelope(&mut conn).await;
            let opened = renew_env
                .open(&harness.mesh.control_plane.trust_root(), lab.bus().now_ms())
                .unwrap();
            assert_eq!(opened.header.to, EnvelopeTarget::Member(gen1_addr));
            let EnvelopeBody::RenewCredential(renewed) = opened.body else {
                panic!("expected RenewCredential, got {:?}", opened.body);
            };
            assert_eq!(renewed.grant().policy_epoch, next_epoch);
            conn.writer
                .send(&harness.reply_from(&harness.server, &renew_env, &ReplyBody::Done))
                .await
                .unwrap();
            lock(&lab.inner.state).workers.clear();
        }
    }

    #[tokio::test]
    async fn parallel_spawns_of_the_same_remote_worker_keep_renewing_the_first_confirmed_worker() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let worker_addr = MemberAddress::new(server_id, "Parallel".parse().unwrap());

        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();

        let spawn_req = || SpawnRequest {
            member: worker_addr.clone().into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
        };

        let mut first_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req();
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let first_env = next_envelope(&mut conn).await;

        let mut second_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req();
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let second_env = next_envelope(&mut conn).await;
        assert!(second_env.header.seq > first_env.header.seq);

        // First spawn confirms while the second spawn is still pending.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &first_env,
                &ReplyBody::Spawned("Parallel".parse().unwrap()),
            ))
            .await
            .unwrap();
        let confirmed = timeout(SOON, &mut first_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(confirmed, worker_addr);
        assert_eq!(
            lock(&lab.inner.state)
                .workers
                .get(&worker_addr)
                .map(|tracked| tracked.confirmation),
            Some(SpawnConfirmation::Confirmed(first_env.header.seq)),
            "first confirmed worker was not recorded while parallel spawn was pending"
        );

        // Second parallel spawn is refused because the worker name already exists.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &second_env,
                &ReplyBody::Refused {
                    code: ErrorCode::Conflict,
                    message: "member `Parallel` exists already".into(),
                },
            ))
            .await
            .unwrap();
        let duplicate = timeout(SOON, &mut second_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(duplicate.code(), ErrorCode::Conflict, "{duplicate}");

        // Worker remains tracked and receives a credential renewal on the next policy epoch.
        let epoch_two = harness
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
        assert_eq!(opened.header.to, EnvelopeTarget::Member(worker_addr));
        let EnvelopeBody::RenewCredential(renewed) = opened.body else {
            panic!("expected RenewCredential, got {:?}", opened.body);
        };
        assert_eq!(renewed.grant().policy_epoch, epoch_two);
        conn.writer
            .send(&harness.reply_from(&harness.server, &renew_env, &ReplyBody::Done))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn ended_confirmed_spawn_floors_are_pruned_when_older_spawns_fail_or_retry() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let guest_token = harness.delegate_guest(&harness.desktop, &harness.lab, &["Boss"]);

        let spawn_req = |name: &str| SpawnRequest {
            member: MemberAddress::new(server_id, name.parse().unwrap()).into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
        };

        // Helper closure: starts an older Lead spawn and a newer Guest spawn for `name`, drops the
        // Guest giver, and confirms the newer spawn so `ended_confirmed_spawns` holds the floor.
        let start_with_ended_floor = |guest_name: &str, worker_name: &str| {
            let guest = lab
                .bus()
                .register(MemberSpec {
                    capabilities: MeshCap::ALL,
                    spawned_by: Some(MemberAddress::new(
                        harness.desktop.node_id(),
                        "Boss".parse().unwrap(),
                    )),
                    credential: Some(MemberCredential {
                        token: guest_token.clone(),
                        identity: None,
                    }),
                    ..MemberSpec::worker(guest_name.parse().unwrap(), Label::default())
                })
                .unwrap();
            let old_spawn = {
                let bus = lab.bus().clone();
                let from = lead.id().clone();
                let req = spawn_req(worker_name);
                tokio::spawn(async move { bus.spawn(&from, req).await })
            };
            (guest, old_spawn)
        };

        // 1. Older spawn finishes via ReplyBody::Refused(Conflict).
        let conflict_addr = MemberAddress::new(server_id, "BoundedConflict".parse().unwrap());
        let (guest, mut old_spawn) = start_with_ended_floor("GuestConflict", "BoundedConflict");
        let old_env = next_envelope(&mut conn).await;
        let mut new_spawn = {
            let bus = lab.bus().clone();
            let from = guest.id().clone();
            let req = spawn_req("BoundedConflict");
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let new_env = next_envelope(&mut conn).await;
        drop(guest);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &new_env,
                &ReplyBody::Spawned("BoundedConflict".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut new_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            lock(&lab.inner.state)
                .ended_confirmed_spawns
                .get(&conflict_addr),
            Some(&new_env.header.seq)
        );
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_env,
                &ReplyBody::Refused {
                    code: ErrorCode::Conflict,
                    message: "member exists already".into(),
                },
            ))
            .await
            .unwrap();
        let err = timeout(SOON, &mut old_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Conflict);
        assert!(
            lock(&lab.inner.state).ended_confirmed_spawns.is_empty(),
            "ended_confirmed_spawns leaked after Refused(Conflict)"
        );

        // 2. Older spawn finishes via ReplyBody::Refused(StaleCredential) (moves to stalled and
        //    later retries with a higher sequence number).
        let stale_addr = MemberAddress::new(server_id, "BoundedStale".parse().unwrap());
        let (guest, mut old_spawn) = start_with_ended_floor("GuestStale", "BoundedStale");
        let old_env = next_envelope(&mut conn).await;
        let mut new_spawn = {
            let bus = lab.bus().clone();
            let from = guest.id().clone();
            let req = spawn_req("BoundedStale");
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let new_env = next_envelope(&mut conn).await;
        drop(guest);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &new_env,
                &ReplyBody::Spawned("BoundedStale".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut new_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            lock(&lab.inner.state)
                .ended_confirmed_spawns
                .get(&stale_addr),
            Some(&new_env.header.seq)
        );
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_env,
                &ReplyBody::Refused {
                    code: ErrorCode::StaleCredential,
                    message: "stale".into(),
                },
            ))
            .await
            .unwrap();
        let retried_stale = next_envelope(&mut conn).await;
        assert!(retried_stale.header.seq > new_env.header.seq);
        assert!(
            lock(&lab.inner.state).ended_confirmed_spawns.is_empty(),
            "ended_confirmed_spawns leaked after Refused(StaleCredential)"
        );
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &retried_stale,
                &ReplyBody::Refused {
                    code: ErrorCode::Conflict,
                    message: "member exists already".into(),
                },
            ))
            .await
            .unwrap();
        let err = timeout(SOON, &mut old_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Conflict);

        // 3. Older spawn finishes via ReplyBody::WrongSession (both retry and terminal paths).
        let session_addr = MemberAddress::new(server_id, "BoundedSession".parse().unwrap());
        let (guest, mut old_spawn) = start_with_ended_floor("GuestSession", "BoundedSession");
        let old_env = next_envelope(&mut conn).await;
        let mut new_spawn = {
            let bus = lab.bus().clone();
            let from = guest.id().clone();
            let req = spawn_req("BoundedSession");
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let new_env = next_envelope(&mut conn).await;
        drop(guest);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &new_env,
                &ReplyBody::Spawned("BoundedSession".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut new_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            lock(&lab.inner.state)
                .ended_confirmed_spawns
                .get(&session_addr),
            Some(&new_env.header.seq)
        );
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_env,
                &ReplyBody::WrongSession { session: 99 },
            ))
            .await
            .unwrap();
        // `to_session` was `None`, so the first WrongSession retries with a strictly newer seq.
        let retry_env = next_envelope(&mut conn).await;
        assert!(retry_env.header.seq > new_env.header.seq);
        assert!(
            lock(&lab.inner.state).ended_confirmed_spawns.is_empty(),
            "ended_confirmed_spawns leaked after retried WrongSession"
        );
        // Now confirm a newer ended-guest spawn while `retry_env` (with `to_session == Some(99)`)
        // is pending, then deliver a second WrongSession (terminal Unavailable).
        let guest_two = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                spawned_by: Some(MemberAddress::new(
                    harness.desktop.node_id(),
                    "Boss".parse().unwrap(),
                )),
                credential: Some(MemberCredential {
                    token: guest_token.clone(),
                    identity: None,
                }),
                ..MemberSpec::worker("GuestSessionTwo".parse().unwrap(), Label::default())
            })
            .unwrap();
        let mut newer_spawn = {
            let bus = lab.bus().clone();
            let from = guest_two.id().clone();
            let req = spawn_req("BoundedSession");
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let newer_env = next_envelope(&mut conn).await;
        drop(guest_two);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &newer_env,
                &ReplyBody::Spawned("BoundedSession".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut newer_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            lock(&lab.inner.state)
                .ended_confirmed_spawns
                .get(&session_addr),
            Some(&newer_env.header.seq)
        );
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &retry_env,
                &ReplyBody::WrongSession { session: 100 },
            ))
            .await
            .unwrap();
        let err = timeout(SOON, &mut old_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unavailable);
        assert!(
            lock(&lab.inner.state).ended_confirmed_spawns.is_empty(),
            "ended_confirmed_spawns leaked after terminal WrongSession"
        );

        // 4. Older spawn finishes via mismatched ReplyBody::Spawned.
        let mismatch_addr = MemberAddress::new(server_id, "BoundedMismatch".parse().unwrap());
        let (guest, mut old_spawn) = start_with_ended_floor("GuestMismatch", "BoundedMismatch");
        let old_env = next_envelope(&mut conn).await;
        let mut new_spawn = {
            let bus = lab.bus().clone();
            let from = guest.id().clone();
            let req = spawn_req("BoundedMismatch");
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let new_env = next_envelope(&mut conn).await;
        drop(guest);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &new_env,
                &ReplyBody::Spawned("BoundedMismatch".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut new_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            lock(&lab.inner.state)
                .ended_confirmed_spawns
                .get(&mismatch_addr),
            Some(&new_env.header.seq)
        );
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_env,
                &ReplyBody::Spawned("WrongWorker".parse().unwrap()),
            ))
            .await
            .unwrap();
        let err = timeout(SOON, &mut old_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, MeshError::Malformed { .. }), "{err}");
        assert!(
            lock(&lab.inner.state).ended_confirmed_spawns.is_empty(),
            "ended_confirmed_spawns leaked after mismatched Spawned reply"
        );

        // 5. Older spawn finishes via `check_answer` policy refusal (revoked peer token).
        let revoked_addr = MemberAddress::new(server_id, "BoundedRevoked".parse().unwrap());
        let pre_revocation_token = harness.mesh.token_of(&harness.server);
        let (guest, mut old_spawn) = start_with_ended_floor("GuestRevoked", "BoundedRevoked");
        let old_env = next_envelope(&mut conn).await;
        let mut new_spawn = {
            let bus = lab.bus().clone();
            let from = guest.id().clone();
            let req = spawn_req("BoundedRevoked");
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let new_env = next_envelope(&mut conn).await;
        drop(guest);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &new_env,
                &ReplyBody::Spawned("BoundedRevoked".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut new_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            lock(&lab.inner.state)
                .ended_confirmed_spawns
                .get(&revoked_addr),
            Some(&new_env.header.seq)
        );
        harness
            .mesh
            .control_plane
            .revoke_credentials(NodeRef::Id(server_id))
            .await
            .unwrap();
        let signed_policy = harness.mesh.control_plane.watch_policy().borrow().clone();
        let expected_rev = signed_policy.snapshot.revocation_epoch;
        conn.writer
            .send(&Frame::RevokeEpoch(Box::new((*signed_policy).clone())))
            .await
            .unwrap();
        timeout(SOON, async {
            while lock(&lab.inner.policy).revocation_epoch() < expected_rev {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let revoked_reply = Frame::RelayReply(Box::new(
            RelayReply::seal(
                old_env.header.id(),
                pre_revocation_token,
                &ReplyBody::Spawned("BoundedRevoked".parse().unwrap()),
                &harness.server,
            )
            .unwrap(),
        ));
        conn.writer.send(&revoked_reply).await.unwrap();
        let err = timeout(SOON, &mut old_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Denied, "{err}");
        assert!(
            lock(&lab.inner.state).ended_confirmed_spawns.is_empty(),
            "ended_confirmed_spawns leaked after check_answer refusal"
        );
    }

    #[tokio::test]
    async fn pruning_router_removed_worker_preserves_spawn_floor_against_reordered_replies() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let server_cert = harness
            .mesh
            .control_plane
            .issue(server_id)
            .unwrap()
            .certificate;
        // Establish the remote session before any workers exist so later roster updates do not
        // enqueue unrelated renewal frames ahead of the capacity-pressure spawn.
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: server_cert.clone(),
                session: 1,
                complete: false,
                members: Vec::new(),
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();

        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let muted = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Muted".parse().unwrap(), Label::default())
            })
            .unwrap();

        let spawn_req = |name: &str, caps: MeshCap| SpawnRequest {
            member: MemberAddress::new(server_id, name.parse().unwrap()).into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: caps,
        };

        let pruned_addr = MemberAddress::new(server_id, "Pruned".parse().unwrap());
        // 1. Start two older Lead spawns for `Pruned`, withhold both, then confirm a newer Muted
        //    spawn. One older reply is exercised before eviction and one after eviction.
        let mut old_before_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("Pruned", MeshCap::ALL);
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let old_before_env = next_envelope(&mut conn).await;
        let mut old_after_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let req = spawn_req("Pruned", MeshCap::ALL);
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let old_after_env = next_envelope(&mut conn).await;

        let mut new_spawn = {
            let bus = lab.bus().clone();
            let from = muted.id().clone();
            let req = spawn_req("Pruned", MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let new_env = next_envelope(&mut conn).await;
        assert!(old_after_env.header.seq > old_before_env.header.seq);
        assert!(new_env.header.seq > old_after_env.header.seq);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &new_env,
                &ReplyBody::Spawned("Pruned".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut new_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // 2. Bump policy epoch so either resurrected older spawn would immediately attempt a
        //    renewal under Lead's rights; drain the legitimate renewal for Muted's `Pruned`.
        let epoch_two = harness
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
        let legit_renew = next_envelope(&mut conn).await;
        assert_eq!(legit_renew.token.grant().policy_epoch, epoch_two);
        assert_eq!(legit_renew.header.from.member.as_str(), "Muted");
        lab.inner
            .receive(harness.reply_from(&harness.server, &legit_renew, &ReplyBody::Done))
            .await
            .unwrap();

        // 3. Fill `state.workers` to MAX_WORKERS - 1. The roster explicitly removes `Pruned`
        //    without re-listing it, setting only the ephemeral router hint.
        let mut live_records = Vec::with_capacity(MAX_WORKERS - 2);
        {
            let mut state = lock(&lab.inner.state);
            let template = state.workers.get(&pruned_addr).unwrap().rights.clone();
            for index in 0..MAX_WORKERS {
                if state.workers.len() >= MAX_WORKERS - 1 {
                    break;
                }
                let addr =
                    MemberAddress::new(server_id, format!("ActiveFiller{index}").parse().unwrap());
                state
                    .record_worker(
                        addr.clone(),
                        SpawnConfirmation::Confirmed(0),
                        template.clone(),
                    )
                    .unwrap();
                live_records.push(crate::roster::MemberRecord {
                    member_id: addr.member,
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
            assert_eq!(state.workers.len(), MAX_WORKERS - 1);
            assert_eq!(state.pending_spawn_count(), 2);
        }
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: server_cert.clone(),
                session: 1,
                complete: true,
                members: live_records,
                removed: Vec::new(),
                left: false,
            })))
            .await
            .unwrap();
        lab.inner
            .receive(Frame::RosterSync(Box::new(crate::protocol::RosterSync {
                node: server_cert,
                session: 1,
                complete: false,
                members: Vec::new(),
                removed: vec![pruned_addr.member.clone()],
                left: false,
            })))
            .await
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&pruned_addr).unwrap();
            assert!(tracked.router_removed);
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(new_env.header.seq)
            );
            assert_eq!(state.pending_spawn_count(), 2);
        }
        // 4. The first withheld older confirmation cannot overwrite the confirmed worker before
        //    eviction, including its narrower Muted rights.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_before_env,
                &ReplyBody::Spawned("Pruned".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut old_before_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            let tracked = state.workers.get(&pruned_addr).unwrap();
            assert_eq!(
                tracked.confirmation,
                SpawnConfirmation::Confirmed(new_env.header.seq)
            );
            assert_eq!(tracked.rights.spawner.as_str(), "Muted");
            assert_eq!(tracked.rights.caps, MeshCap::worker());
            assert!(tracked.router_removed);
            assert_eq!(state.pending_spawn_count(), 1);
        }

        assert!(
            !lab.bus()
                .members()
                .iter()
                .any(|record| record.address() == pruned_addr),
            "explicit removal left the hinted worker in the running roster"
        );

        // 5. Starting another worker hits MAX_WORKERS, evicting hinted `Pruned` while preserving
        //    its confirmed sequence floor because `old_after_env` is still pending.
        let mut next_spawn = {
            let bus = lab.bus().clone();
            let from = muted.id().clone();
            let req = spawn_req("NextWorker", MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, req).await })
        };
        let next_env = tokio::select! {
            outcome = &mut next_spawn => {
                panic!("capacity-pressure spawn ended before dispatch: {outcome:?}")
            }
            envelope = next_envelope(&mut conn) => envelope,
        };
        {
            let state = lock(&lab.inner.state);
            assert!(!state.workers.contains_key(&pruned_addr));
            assert_eq!(
                state.ended_confirmed_spawns.get(&pruned_addr),
                Some(&new_env.header.seq),
                "evicting ended worker at MAX_WORKERS lost its confirmed spawn floor"
            );
        }
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &next_env,
                &ReplyBody::Spawned("NextWorker".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut next_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // 6. Delivering the second withheld older `Spawned("Pruned")` reply must NOT resurrect
        //    `Pruned` or emit a renewal from Lead, and must prune the floor afterward.
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_after_env,
                &ReplyBody::Spawned("Pruned".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut old_after_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let state = lock(&lab.inner.state);
            assert!(
                !state.workers.contains_key(&pruned_addr),
                "reordered older Spawned reply resurrected worker pruned at MAX_WORKERS"
            );
            assert!(
                state.ended_confirmed_spawns.is_empty(),
                "ended_confirmed_spawns retained stale floor after older spawn settled"
            );
        }
        let quiet = Duration::from_millis(120);
        while let Ok(Ok(Some(frame))) = timeout(quiet, conn.reader.receive(IDLE_DEADLINE)).await {
            if let Frame::RelayEnvelope(env) = frame {
                panic!(
                    "reordered older Spawned reply triggered unexpected envelope: {:?}",
                    env.header
                );
            }
        }
    }

    #[tokio::test]
    async fn pruning_stopped_worker_at_capacity_preserves_confirmed_spawn_floor() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let muted = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Muted".parse().unwrap(), Label::default())
            })
            .unwrap();
        let spawn_req = |name: &str, caps: MeshCap| SpawnRequest {
            member: MemberAddress::new(server_id, name.parse().unwrap()).into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: caps,
        };
        let stopped_addr = MemberAddress::new(server_id, "Stopped".parse().unwrap());

        let mut old_spawn = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let request = spawn_req("Stopped", MeshCap::ALL);
            tokio::spawn(async move { bus.spawn(&from, request).await })
        };
        let old_env = next_envelope(&mut conn).await;
        let mut new_spawn = {
            let bus = lab.bus().clone();
            let from = muted.id().clone();
            let request = spawn_req("Stopped", MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, request).await })
        };
        let new_env = next_envelope(&mut conn).await;
        assert!(new_env.header.seq > old_env.header.seq);
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &new_env,
                &ReplyBody::Spawned("Stopped".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut new_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        {
            let mut state = lock(&lab.inner.state);
            let rights = state.workers.get(&stopped_addr).unwrap().rights.clone();
            for index in 0..MAX_WORKERS {
                if state.workers.len() >= MAX_WORKERS - 1 {
                    break;
                }
                let filler =
                    MemberAddress::new(server_id, format!("StoppedFiller{index}").parse().unwrap());
                state
                    .record_worker(filler, SpawnConfirmation::Confirmed(0), rights.clone())
                    .unwrap();
            }
            assert_eq!(state.workers.len(), MAX_WORKERS - 1);
            assert_eq!(state.pending_spawn_count(), 1);
        }

        let certificate = harness
            .mesh
            .control_plane
            .issue(server_id)
            .unwrap()
            .certificate;
        lab.bus()
            .apply_roster(crate::protocol::RosterSync {
                node: certificate,
                session: 1,
                complete: true,
                members: vec![crate::roster::MemberRecord {
                    member_id: stopped_addr.member.clone(),
                    node_id: server_id,
                    role: Label::default(),
                    model: None,
                    state: crate::roster::MemberState::Stopped,
                    channels: BTreeSet::new(),
                    capabilities: MeshCap::worker(),
                    waiting_for: None,
                    spawned_by: None,
                    updated_at_ms: 1,
                }],
                removed: Vec::new(),
                left: false,
            })
            .unwrap();

        let mut next_spawn = {
            let bus = lab.bus().clone();
            let from = muted.id().clone();
            let request = spawn_req("AfterStopped", MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, request).await })
        };
        let next_env = next_envelope(&mut conn).await;
        {
            let state = lock(&lab.inner.state);
            assert!(!state.workers.contains_key(&stopped_addr));
            assert_eq!(
                state.ended_confirmed_spawns.get(&stopped_addr),
                Some(&new_env.header.seq)
            );
        }
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &next_env,
                &ReplyBody::Spawned("AfterStopped".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut next_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &old_env,
                &ReplyBody::Spawned("Stopped".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut old_spawn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let state = lock(&lab.inner.state);
        assert!(!state.workers.contains_key(&stopped_addr));
        assert!(state.ended_confirmed_spawns.is_empty());
    }

    #[tokio::test]
    async fn disconnecting_same_spawner_duplicate_keeps_confirmed_worker_rights() {
        let mut harness = SpawnRouter::start().await;
        let (lab, mut conn) = harness.connect_lab().await;
        let server_id = harness.server.node_id();
        let lead = lab
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                ..MemberSpec::worker("Lead".parse().unwrap(), Label::default())
            })
            .unwrap();
        let worker = MemberAddress::new(server_id, "Worker".parse().unwrap());
        let spawn_req = |caps: MeshCap| SpawnRequest {
            member: worker.clone().into(),
            role: "worker".parse().unwrap(),
            model: None,
            task: "work".parse().unwrap(),
            channels: BTreeSet::new(),
            capabilities: caps,
        };

        let mut initial = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let request = spawn_req(MeshCap::worker());
            tokio::spawn(async move { bus.spawn(&from, request).await })
        };
        let initial_env = next_envelope(&mut conn).await;
        conn.writer
            .send(&harness.reply_from(
                &harness.server,
                &initial_env,
                &ReplyBody::Spawned("Worker".parse().unwrap()),
            ))
            .await
            .unwrap();
        timeout(SOON, &mut initial).await.unwrap().unwrap().unwrap();
        let initial_entry = lock(&lab.inner.state).workers.get(&worker).unwrap().id;

        let mut duplicate = {
            let bus = lab.bus().clone();
            let from = lead.id().clone();
            let request = spawn_req(MeshCap::DISCOVER);
            tokio::spawn(async move { bus.spawn(&from, request).await })
        };
        let _duplicate_env = next_envelope(&mut conn).await;
        lab.inner.disconnect();
        assert!(
            timeout(SOON, &mut duplicate)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        let state = lock(&lab.inner.state);
        let tracked = state.workers.get(&worker).unwrap();
        assert_eq!(tracked.id, initial_entry);
        assert_eq!(
            tracked.confirmation,
            SpawnConfirmation::Confirmed(initial_env.header.seq)
        );
        assert_eq!(tracked.rights.spawner.as_str(), "Lead");
        assert_eq!(tracked.rights.caps, MeshCap::worker());
    }
}
