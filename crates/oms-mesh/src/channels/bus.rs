//! The bus: the state of all members and channels, its transcript, and the way to other nodes.

mod remote;
mod workers;

use std::{
    collections::BTreeSet,
    fmt,
    path::PathBuf,
    pin::pin,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::Duration,
};

use async_trait::async_trait;
use oms_sdk::Clock;
use serde::Serialize;
use tokio::{
    runtime::Handle,
    sync::{Mutex as AsyncMutex, Notify, OwnedMutexGuard, broadcast, mpsc, oneshot, watch},
    time::{sleep, timeout},
};

pub(crate) use self::remote::{Outgoing, RelayTicket, Uplink, WorkerRights};
use super::{
    BusEvent, BusMessage, ChannelPage, DeliveryOutcome, DeliveryReceipt, MemberHandle, MemberSpec,
    OutgoingMessage, PostReceipt, RemoteDelivery, TurnOutcome, Unread, WaitRequest,
    state::{AutomaticReply, BusState, Composed, Origin, OwnCredential, Route, WaitStart},
    transcript::Transcript,
};
use crate::{
    address::{ChannelName, MemberAddress, MemberId, MemberRef, NodeName, Recipient},
    caps::MeshCap,
    data_dir::DataDir,
    error::{ErrorCode, MeshError},
    identity::NodeId,
    policy::Target,
    protocol::{
        ChannelEvent, DirectMessage, EnvelopeBody, EnvelopeTarget, PostMessage, ReplyBody,
        WaitRefusal,
    },
    roster::{ChannelRecord, MemberRecord},
    runtime::{blocking, lock},
    text::{Body, Label},
};

/// Events for one member that its host has not taken yet.
const MEMBER_EVENTS: usize = 64;
/// Events that a slow user interface can fall behind.
const EVENT_BACKLOG: usize = 1024;
/// How long to wait for news from other nodes before a wait counts as hopeless.
const SETTLING_TIME: Duration = Duration::from_secs(1);
/// How long a member with a credential that is out of date waits for a new one.
const RENEWAL_TIME: Duration = Duration::from_secs(10);

/// Settings of a [`ChannelBus`].
#[derive(Clone)]
pub struct BusConfig {
    pub node: NodeId,
    /// Higher than in each earlier run of the node.
    pub session: u64,
    pub clock: Arc<dyn Clock>,
    /// Where the channels are stored. Without a path they are gone after a restart.
    pub transcript: Option<PathBuf>,
    /// Runs the workers that members of this node or of other nodes start.
    pub host: Option<Arc<dyn WorkerHost>>,
}

impl fmt::Debug for BusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusConfig")
            .field("node", &self.node)
            .field("session", &self.session)
            .field("transcript", &self.transcript)
            .field("has_host", &self.host.is_some())
            .finish_non_exhaustive()
    }
}

/// Runs workers, for example as subagents of this process.
#[async_trait]
pub trait WorkerHost: Send + Sync {
    /// Prepares a new worker and returns. The worker then runs in the background: it takes events
    /// from the handle until there are none, and runs a turn for each one. The first event brings
    /// its task.
    async fn start(&self, worker: MemberHandle) -> Result<(), MeshError>;
}

/// A worker to start.
#[derive(Debug, Clone)]
pub struct SpawnRequest {
    /// The name of the worker, and the node that it runs on.
    pub member: MemberRef,
    pub role: Label,
    pub model: Option<Label>,
    pub task: Body,
    pub channels: BTreeSet<ChannelName>,
    /// At most what the member has that starts the worker.
    pub capabilities: MeshCap,
}

/// A change of a channel, and whether other nodes know it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelChange {
    pub channel: ChannelRecord,
    pub remote: RemoteDelivery,
}

/// A message that has reached the members of this node.
struct Published {
    receipt: PostReceipt,
    relayed: Option<(Route, Result<RelayTicket, MeshError>)>,
}

struct Inner {
    node: NodeId,
    clock: Arc<dyn Clock>,
    state: Mutex<BusState>,
    /// Held while a message is stored, delivered and put in line for other nodes, so that all three
    /// happen in the same order.
    publishing: Arc<AsyncMutex<Option<Transcript>>>,
    /// The directory lock lives as long as the transcript and every handle that can reach it.
    data_dir: Mutex<Option<DataDir>>,
    uplink: Mutex<Option<Arc<dyn Uplink>>>,
    host: Option<Arc<dyn WorkerHost>>,
    events: broadcast::Sender<BusEvent>,
    /// Something about the members of this node has changed.
    roster_changed: Notify,
    /// A message or a change on another node has arrived that can decide about a wait.
    news: Notify,
    /// A task will soon look for waits that cannot end.
    is_check_due: AtomicBool,
    /// A member has got a new credential.
    credential_renewed: Notify,
}

/// The channels, mailboxes and members of a node. Copies refer to the same bus.
#[derive(Clone)]
pub struct ChannelBus(Arc<Inner>);

impl fmt::Debug for ChannelBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ChannelBus")
            .field(&*lock(&self.0.state))
            .finish()
    }
}

impl ChannelBus {
    /// Creates the bus, with the channels from the transcript if there is one.
    pub async fn open(config: BusConfig) -> Result<Self, MeshError> {
        let (events, _) = broadcast::channel(EVENT_BACKLOG);
        let now_ms = config.clock.now_unix_ms();
        let mut state = BusState::new(config.node, config.session, now_ms, events.clone());
        let (state, transcript) = match config.transcript {
            None => (state, None),
            Some(path) => {
                blocking(move || {
                    let (mut transcript, channels) = Transcript::open(&path)?;
                    let is_new = channels.is_empty();
                    for channel in channels {
                        state.restore_channel(channel.record, channel.last_seq, channel.messages);
                    }
                    if is_new {
                        for channel in state.channel_records() {
                            transcript.save_channel(&channel, &[])?;
                        }
                    }
                    Ok((state, Some(transcript)))
                })
                .await?
            }
        };
        Ok(Self(Arc::new(Inner {
            node: config.node,
            clock: config.clock,
            state: Mutex::new(state),
            publishing: Arc::new(AsyncMutex::new(transcript)),
            data_dir: Mutex::new(None),
            uplink: Mutex::new(None),
            host: config.host,
            events,
            roster_changed: Notify::new(),
            news: Notify::new(),
            is_check_due: AtomicBool::new(false),
            credential_renewed: Notify::new(),
        })))
    }

    fn with_state<T>(&self, change: impl FnOnce(&mut BusState, u64) -> T) -> T {
        let now_ms = self.0.clock.now_unix_ms();
        let mut state = lock(&self.0.state);
        let result = change(&mut state, now_ms);
        let has_changes = state.has_changes();
        drop(state);
        if has_changes {
            self.0.roster_changed.notify_one();
        }
        result
    }

    pub(crate) fn hold_data_dir(&self, data_dir: Option<DataDir>) {
        *lock(&self.0.data_dir) = data_dir;
    }

    pub(crate) fn close(&self) {
        *lock(&self.0.uplink) = None;
        self.with_state(BusState::close);
        if let Ok(mut publishing) = self.0.publishing.try_lock() {
            *publishing = None;
            *lock(&self.0.data_dir) = None;
        }
    }

    fn uplink(&self) -> Option<Arc<dyn Uplink>> {
        lock(&self.0.uplink).clone()
    }

    pub fn node(&self) -> NodeId {
        self.0.node
    }

    /// The name of this node in the mesh, once it has one.
    pub fn node_name(&self) -> Option<NodeName> {
        self.with_state(|state, _| state.node_name().cloned())
    }

    /// The full address of a member of this node.
    pub fn address(&self, member: &MemberId) -> MemberAddress {
        MemberAddress::new(self.0.node, member.clone())
    }

    /// Everything that happens from now on, for a user interface.
    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.0.events.subscribe()
    }

    // --- Members ---

    /// Adds a member. It takes part until its handle is dropped.
    ///
    /// A member with a credential of its own can only be added after the node has joined the mesh.
    pub fn register(&self, mut spec: MemberSpec) -> Result<MemberHandle, MeshError> {
        let address = self.address(&spec.id);
        let credential = match spec.credential.take() {
            Some(credential) => {
                let trust_root = self.with_state(|state, _| state.trust_root())?;
                let own = OwnCredential::verify(credential, &address, &trust_root)?;
                Some(Arc::new(own))
            }
            None => None,
        };
        let (events, received) = mpsc::channel(MEMBER_EVENTS);
        let (killed, was_killed) = watch::channel(None);
        let generation = self
            .with_state(|state, now_ms| state.register(spec, credential, events, killed, now_ms))?;
        Ok(MemberHandle::new(
            self.clone(),
            address,
            generation,
            received,
            was_killed,
        ))
    }

    pub(super) fn ensure_current(
        &self,
        member: &MemberId,
        generation: u64,
    ) -> Result<(), MeshError> {
        self.with_state(|state, _| {
            state
                .is_current(member, generation)
                .then_some(())
                .ok_or_else(|| MeshError::NotRunning(member.to_string()))
        })
    }

    pub(super) fn deregister(&self, member: &MemberId, generation: u64) {
        let owed = self.with_state(|state, now_ms| state.deregister(member, generation, now_ms));
        self.send_replies_later(member, owed);
    }

    /// Sends answers in the background, for callers that must not wait for other nodes.
    fn send_replies_later(&self, member: &MemberId, owed: Vec<AutomaticReply>) {
        if let (false, Ok(runtime)) = (owed.is_empty(), Handle::try_current()) {
            let (bus, member) = (self.clone(), member.clone());
            runtime.spawn(async move { bus.send_replies(&member, owed).await });
        }
    }

    /// All members of all nodes that this one knows, its own first.
    pub fn members(&self) -> Vec<MemberRecord> {
        self.with_state(|state, _| state.all_records().cloned().collect())
    }

    /// A member of this node.
    pub fn member(&self, member: &MemberId) -> Result<MemberRecord, MeshError> {
        self.with_state(|state, _| state.record(member).cloned())
    }

    /// The other nodes with their names and the number of their members.
    pub fn nodes(&self) -> Vec<(NodeId, NodeName, usize)> {
        self.with_state(|state, _| state.nodes())
    }

    /// Finds the member that a name or an address means. A name without a node means this node.
    pub fn resolve(&self, member: &MemberRef) -> Result<MemberAddress, MeshError> {
        self.with_state(|state, _| state.resolve(member))
    }

    /// The short form of an address, such as `Scout` or `laptop/Scout`.
    pub fn display(&self, address: &MemberAddress) -> String {
        self.with_state(|state, _| state.display(address))
    }

    /// How many messages wait in the mailbox of a member.
    pub fn unread_count(&self, member: &MemberId) -> usize {
        self.with_state(|state, _| state.unread_count(member))
    }

    /// Takes all messages out of the mailbox of a member.
    pub fn take_unread(&self, member: &MemberId) -> Result<Unread, MeshError> {
        self.with_state(|state, _| state.take_unread(member))
    }

    /// Notes that a person uses this node, so they see what other nodes make it do.
    ///
    /// Members of other nodes can start only a limited number of turns here in a while. This starts
    /// a new count.
    pub fn operator_active(&self) {
        self.with_state(|state, _| state.reset_wake_budgets());
    }

    pub(super) fn begin_turn(&self, member: &MemberId, generation: u64) -> Result<u64, MeshError> {
        self.with_state(|state, now_ms| {
            if !state.is_current(member, generation) {
                return Err(MeshError::NotRunning(member.to_string()));
            }
            state.begin_turn(member, now_ms).map(|(_, turn_id)| turn_id)
        })
    }

    pub(super) fn park(&self, member: &MemberId) -> Result<(), MeshError> {
        self.with_state(|state, now_ms| state.park(member, now_ms))
    }

    pub(super) async fn finish_turn(
        &self,
        member: &MemberId,
        generation: u64,
        turn_id: u64,
        outcome: &TurnOutcome,
    ) {
        let owed =
            self.with_state(|state, _| state.finish_turn(member, generation, turn_id, outcome));
        let tickets = self.publish_replies(member, owed).await;
        // Keep the member working until its automatic replies have reached local waits.
        self.with_state(|state, now_ms| state.complete_turn(member, generation, now_ms));
        self.report(tickets).await;
    }

    async fn send_replies(&self, member: &MemberId, owed: Vec<AutomaticReply>) {
        let tickets = self.publish_replies(member, owed).await;
        self.report(tickets).await;
    }

    async fn publish_replies(
        &self,
        member: &MemberId,
        owed: Vec<AutomaticReply>,
    ) -> Vec<Result<Published, MeshError>> {
        let mut published = Vec::with_capacity(owed.len());
        for reply in owed {
            let target = reply.target();
            let allowed = self
                .when_renewed(|state, now_ms| state.may_answer(member, &target, now_ms))
                .await;
            if let Err(error) = allowed {
                published.push(Err(error));
                continue;
            }
            let compose = |state: &mut BusState, now_ms| state.compose_reply(member, reply, now_ms);
            published.push(self.publish(compose, Origin::Local).await);
        }
        published
    }

    /// Nobody called for an automatic answer, so the user interface has to say if one is lost.
    async fn report(&self, replies: Vec<Result<Published, MeshError>>) {
        for reply in replies {
            let lost = match reply {
                Ok(published) => published.finish().await.undelivered(),
                Err(error) => Some(error.to_string()),
            };
            if let Some(reason) = lost {
                self.notice(format!("an automatic answer was not delivered: {reason}"));
            }
        }
    }

    pub(crate) fn notice(&self, text: String) {
        self.with_state(|state, _| state.emit(BusEvent::Notice(text)));
    }

    // --- Messages ---

    /// Sends a message of a member. The receipt says whom it has reached and how.
    pub async fn send(
        &self,
        from: &MemberId,
        mut message: OutgoingMessage,
    ) -> Result<PostReceipt, MeshError> {
        let target = match &message.to {
            Recipient::Channel(channel) => Target::Channel(channel.clone()),
            Recipient::Everyone => Target::Channel(ChannelName::main()),
            Recipient::Member(member) => {
                // The name must not mean somebody else after the check.
                let address = self.resolve(member)?;
                message.to = Recipient::Member(address.clone().into());
                Target::Member(address)
            }
        };
        self.check(from, &target, MeshCap::SEND_A2A).await?;
        let compose = |state: &mut BusState, now_ms| state.compose(from, message, now_ms);
        let published = self.publish(compose, Origin::Local).await?;
        Ok(published.finish().await)
    }

    /// Stores a message, delivers it on this node and puts it in line for others. This is done
    /// completely or not at all, also if the caller gives up.
    async fn publish(
        &self,
        compose: impl FnOnce(&mut BusState, u64) -> Result<Composed, MeshError>,
        origin: Origin,
    ) -> Result<Published, MeshError> {
        let publishing = Arc::clone(&self.0.publishing).lock_owned().await;
        let composed = self.with_state(compose)?;
        let is_stored = publishing.is_some() && matches!(composed.route, Route::Channel(_));
        let bus = self.clone();
        let deliver = move || bus.deliver(publishing, composed, origin);
        if is_stored {
            blocking(deliver).await
        } else {
            deliver()
        }
    }

    fn deliver(
        &self,
        mut publishing: OwnedMutexGuard<Option<Transcript>>,
        composed: Composed,
        origin: Origin,
    ) -> Result<Published, MeshError> {
        let message = composed.message;
        if let (Some(transcript), Route::Channel(channel), Some(seq)) =
            (publishing.as_mut(), &composed.route, message.channel_seq)
        {
            transcript.append(channel, seq, &message)?;
        }
        let deliveries = self.with_state(|state, now_ms| state.commit(&message, origin, now_ms));
        self.0.news.notify_waiters();
        let relayed = match origin {
            Origin::Local => self.relay_message(&message, composed.route),
            Origin::Remote => None,
        };
        Ok(Published {
            receipt: PostReceipt {
                message: message.id,
                deliveries,
                remote: RemoteDelivery::None,
                unreached: composed.unreached,
            },
            relayed,
        })
    }

    fn relay_message(
        &self,
        message: &BusMessage,
        route: Route,
    ) -> Option<(Route, Result<RelayTicket, MeshError>)> {
        let (to, body) = match &route {
            Route::Local => return None,
            Route::Channel(channel) => (
                EnvelopeTarget::Channel(channel.clone()),
                EnvelopeBody::ChannelEvent(ChannelEvent::Post(PostMessage {
                    id: message.id,
                    body: message.body.clone(),
                    reply_to: message.reply_to,
                    flags: message.flags,
                    mentions: message.mentions.clone(),
                })),
            ),
            Route::Remote(address) => (
                EnvelopeTarget::Member(address.clone()),
                EnvelopeBody::DirectMessage(DirectMessage {
                    id: message.id,
                    body: message.body.clone(),
                    reply_to: message.reply_to,
                    flags: message.flags,
                }),
            ),
        };
        match (self.relay(&message.from.member, to, body), &route) {
            // Without a connection, a channel has members on this node only.
            (Err(MeshError::NotConnected), Route::Channel(_)) => None,
            (relayed, _) => Some((route, relayed)),
        }
    }

    pub(crate) fn relay(
        &self,
        from: &MemberId,
        to: EnvelopeTarget,
        body: EnvelopeBody,
    ) -> Result<RelayTicket, MeshError> {
        let uplink = self.uplink().ok_or(MeshError::NotConnected)?;
        let credential = self.credential(from);
        uplink.relay(Outgoing {
            from: from.clone(),
            credential,
            to,
            body,
        })
    }

    /// The credential of a member that has one of its own.
    pub(crate) fn credential(&self, member: &MemberId) -> Option<Arc<OwnCredential>> {
        self.with_state(|state, _| state.credential(member))
    }

    /// Fails unless a member may use these capabilities on a target at this moment.
    pub(crate) fn allows(
        &self,
        member: &MemberId,
        target: &Target,
        caps: MeshCap,
    ) -> Result<(), MeshError> {
        self.with_state(|state, now_ms| state.check(member, target, caps, now_ms))
    }

    /// Like [`Self::allows`], but waits for the new credential of a member if the old one is out of
    /// date.
    pub(crate) async fn check(
        &self,
        member: &MemberId,
        target: &Target,
        caps: MeshCap,
    ) -> Result<(), MeshError> {
        self.when_renewed(|state, now_ms| state.check(member, target, caps, now_ms))
            .await
    }

    /// Repeats a check that fails because a credential is out of date, until a new one is there.
    async fn when_renewed(
        &self,
        check: impl Fn(&BusState, u64) -> Result<(), MeshError>,
    ) -> Result<(), MeshError> {
        let mut too_late = pin!(sleep(RENEWAL_TIME));
        loop {
            let renewed = self.0.credential_renewed.notified();
            match self.with_state(|state, now_ms| check(state, now_ms)) {
                Err(error) if error.code() == ErrorCode::StaleCredential => {
                    tokio::select! {
                        () = renewed => {}
                        () = too_late.as_mut() => return Err(error),
                    }
                }
                checked => return checked,
            }
        }
    }

    /// Waits until a message arrives that `request` accepts, or returns `None` after its timeout.
    ///
    /// Fails if nobody could end the wait: with [`MeshError::WaitCycle`] if the members would wait
    /// for each other, or because the awaited member does not run. Also fails later as soon as that
    /// becomes true. A message that arrives after the caller has given up stays in the mailbox.
    pub async fn wait(
        &self,
        member: &MemberId,
        request: WaitRequest,
    ) -> Result<Option<Arc<BusMessage>>, MeshError> {
        let limit = request.timeout.min(WaitRequest::MAX_TIMEOUT);
        // An idle member that waits has a turn for as long as it waits.
        let mut waiting = Waiting {
            bus: self,
            member,
            ends_turn: self
                .with_state(|state, now_ms| state.begin_turn(member, now_ms))?
                .0,
            active: None,
        };
        let mut settling = pin!(sleep(SETTLING_TIME));
        let mut is_settled = false;
        loop {
            let news = self.0.news.notified();
            let begin = |state: &mut BusState, now_ms| {
                let begun = state.begin_wait(member, request.clone(), now_ms);
                (begun, state.knows_other_nodes())
            };
            match self.with_state(begin) {
                (Ok(WaitStart::Ready(message)), _) => return Ok(Some(message)),
                (Ok(WaitStart::Waiting { ticket, result }), _) => {
                    waiting.active = Some((ticket, result));
                    return waiting.finish(limit).await;
                }
                // The awaited member may have been woken just now on another node.
                (Err(error), true) if !is_settled && WaitRefusal::of(&error).is_some() => {
                    is_settled = tokio::select! {
                        () = settling.as_mut() => true,
                        () = news => false,
                    };
                }
                (Err(error), _) => return Err(error),
            }
        }
    }

    // --- Channels ---

    pub fn channels(&self) -> Vec<ChannelRecord> {
        self.with_state(|state, _| state.channel_records())
    }

    /// Creates a channel. Its creator joins it. The transcript is written before memory or peers
    /// can observe the channel, so a failed write leaves no partial channel behind.
    pub async fn create_channel(
        &self,
        by: &MemberId,
        name: ChannelName,
        topic: Label,
    ) -> Result<ChannelChange, MeshError> {
        self.check(by, &Target::Channel(name.clone()), MeshCap::SEND_A2A)
            .await?;
        let event = ChannelEvent::Create {
            topic: topic.clone(),
            created_by: self.address(by),
        };
        let publishing = Arc::clone(&self.0.publishing).lock_owned().await;
        let (channel, forgotten) =
            self.with_state(|state, now_ms| state.plan_channel(by, name, topic, now_ms))?;
        self.save_planned_channel(publishing, channel.clone(), forgotten.clone())
            .await?;
        self.with_state(|state, now_ms| {
            state.apply_channel(by, channel.clone(), &forgotten, now_ms);
        });
        let target = EnvelopeTarget::Channel(channel.name.clone());
        let relayed = self.relay(by, target, EnvelopeBody::ChannelEvent(event));
        let remote = match relayed {
            Err(MeshError::NotConnected) => RemoteDelivery::None,
            Err(error) => RemoteDelivery::failed(&error),
            Ok(ticket) => match ticket.outcome().await {
                Ok(_) => RemoteDelivery::Relayed,
                Err(error) => RemoteDelivery::failed(&error),
            },
        };
        Ok(ChannelChange { channel, remote })
    }

    pub async fn set_topic(
        &self,
        by: &MemberId,
        name: &ChannelName,
        topic: Label,
    ) -> Result<ChannelChange, MeshError> {
        let event = ChannelEvent::Topic {
            topic: topic.clone(),
        };
        self.change_channel(by, name, event, |state, _| state.set_topic(name, topic))
            .await
    }

    /// Closes a channel for new messages. Only its creator can do this, or a member that may change
    /// the policy.
    pub async fn archive_channel(
        &self,
        by: &MemberId,
        name: &ChannelName,
    ) -> Result<ChannelChange, MeshError> {
        let address = self.address(by);
        let caps = match self.allows(by, &Target::Policy, MeshCap::ADMIN_POLICY) {
            Ok(()) => MeshCap::ADMIN_POLICY,
            Err(_) => MeshCap::NONE,
        };
        self.change_channel(by, name, ChannelEvent::Archive, |state, now_ms| {
            state.archive(name, &address, caps, now_ms)
        })
        .await
    }

    async fn change_channel(
        &self,
        by: &MemberId,
        name: &ChannelName,
        event: ChannelEvent,
        change: impl FnOnce(&mut BusState, u64) -> Result<ChannelRecord, MeshError>,
    ) -> Result<ChannelChange, MeshError> {
        self.check(by, &Target::Channel(name.clone()), MeshCap::SEND_A2A)
            .await?;
        let publishing = Arc::clone(&self.0.publishing).lock_owned().await;
        let channel = self.with_state(change)?;
        let target = EnvelopeTarget::Channel(channel.name.clone());
        let relayed = self.relay(by, target, EnvelopeBody::ChannelEvent(event));
        self.save_channel(publishing, channel.clone()).await?;
        let remote = match relayed {
            Err(MeshError::NotConnected) => RemoteDelivery::None,
            Err(error) => RemoteDelivery::failed(&error),
            Ok(ticket) => match ticket.outcome().await {
                Ok(_) => RemoteDelivery::Relayed,
                Err(error) => RemoteDelivery::failed(&error),
            },
        };
        Ok(ChannelChange { channel, remote })
    }

    /// Stores a change of a channel. `publishing` has to be held since before the change.
    async fn save_channel(
        &self,
        mut publishing: OwnedMutexGuard<Option<Transcript>>,
        channel: ChannelRecord,
    ) -> Result<(), MeshError> {
        let forgotten = self.with_state(|state, _| state.take_forgotten_channels());
        if publishing.is_none() {
            return Ok(());
        }
        blocking(move || match publishing.as_mut() {
            Some(transcript) => transcript.save_channel(&channel, &forgotten),
            None => Ok(()),
        })
        .await
    }

    async fn save_planned_channel(
        &self,
        mut publishing: OwnedMutexGuard<Option<Transcript>>,
        channel: ChannelRecord,
        forgotten: Vec<ChannelName>,
    ) -> Result<(), MeshError> {
        if publishing.is_none() {
            return Ok(());
        }
        blocking(move || match publishing.as_mut() {
            Some(transcript) => transcript.save_channel(&channel, &forgotten),
            None => Ok(()),
        })
        .await
    }

    /// Lets a member receive the messages of a channel. Returns `false` if it did before.
    pub fn join(&self, member: &MemberId, name: &ChannelName) -> Result<bool, MeshError> {
        let target = Target::Channel(name.clone());
        self.with_state(|state, now_ms| {
            state.check(member, &target, MeshCap::SEND_A2A, now_ms)?;
            state.join(member, name, now_ms)
        })
    }

    /// Ends what [`Self::join`] began. Returns `false` if the member was not in the channel.
    pub fn part(&self, member: &MemberId, name: &ChannelName) -> Result<bool, MeshError> {
        self.with_state(|state, now_ms| state.part(member, name, now_ms))
    }

    /// Reads a channel: the messages after number `since`, or the latest ones. At most `limit`.
    ///
    /// This is for the program itself, for example to show the channel to the person who uses it. A
    /// member reads with the command `read`, which checks whether it may.
    pub async fn read(
        &self,
        name: &ChannelName,
        since: Option<u64>,
        limit: usize,
    ) -> Result<ChannelPage, MeshError> {
        let page = self.with_state(|state, _| state.read_channel(name, since, limit))?;
        let first = page
            .messages
            .first()
            .and_then(|message| message.channel_seq);
        // The next number after `since` is no longer in memory.
        let Some(since) = since.filter(|since| {
            let next = since.saturating_add(1);
            next <= page.last_seq && first != Some(next)
        }) else {
            return Ok(page);
        };
        let publishing = Arc::clone(&self.0.publishing).lock_owned().await;
        if publishing.is_none() {
            return Ok(page);
        }
        let limit = limit.clamp(1, super::MAX_PAGE);
        blocking(move || {
            let messages = match publishing.as_ref() {
                Some(transcript) => transcript.page(&page.channel.name, since, limit)?,
                None => Vec::new(),
            };
            Ok(ChannelPage { messages, ..page })
        })
        .await
    }
}

fn unexpected() -> MeshError {
    MeshError::malformed("reply", "it does not fit the request")
}

impl Published {
    /// Waits for the answers of other nodes and completes the receipt.
    async fn finish(self) -> PostReceipt {
        let mut receipt = self.receipt;
        let Some((route, relayed)) = self.relayed else {
            return receipt;
        };
        let answer = match relayed {
            Ok(ticket) => ticket.outcome().await,
            Err(error) => Err(error),
        };
        match route {
            Route::Local => {}
            Route::Channel(_) => {
                receipt.remote = match answer {
                    Ok(_) => RemoteDelivery::Relayed,
                    Err(error) => RemoteDelivery::failed(&error),
                };
            }
            Route::Remote(to) => {
                let outcome = match answer {
                    Ok(Some(ReplyBody::Delivered(outcome))) => outcome,
                    Ok(_) => DeliveryOutcome::Failed {
                        reason: unexpected().to_string(),
                    },
                    Err(error) => DeliveryOutcome::Failed {
                        reason: error.to_string(),
                    },
                };
                receipt.deliveries.push(DeliveryReceipt { to, outcome });
            }
        }
        receipt
    }
}

/// A wait of a member. If the caller gives up, a message that has just arrived is not lost.
struct Waiting<'a> {
    bus: &'a ChannelBus,
    member: &'a MemberId,
    ends_turn: bool,
    active: Option<(u64, WaitResult)>,
}

type WaitResult = oneshot::Receiver<Result<Arc<BusMessage>, MeshError>>;

impl Waiting<'_> {
    async fn finish(mut self, limit: Duration) -> Result<Option<Arc<BusMessage>>, MeshError> {
        let Some((ticket, result)) = &mut self.active else {
            return Ok(None);
        };
        let ended = match timeout(limit, &mut *result).await {
            Ok(received) => received,
            Err(_) if self.bus.abandon_wait(self.member, *ticket) => {
                self.active = None;
                return Ok(None);
            }
            // The wait ended in the same moment as the time.
            Err(_) => result.await,
        };
        self.active = None;
        // The sender is dropped without a result if the member itself has ended.
        ended
            .map_err(|_| MeshError::NotRunning(self.member.to_string()))?
            .map(Some)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some((ticket, mut result)) = self.active.take() {
            if !self.bus.abandon_wait(self.member, ticket) {
                if let Ok(Ok(message)) = result.try_recv() {
                    self.bus
                        .with_state(|state, _| state.return_message(self.member, &message));
                }
            }
        }
        if self.ends_turn {
            self.bus
                .with_state(|state, now_ms| state.end_turn(self.member, now_ms));
        }
    }
}

impl ChannelBus {
    fn abandon_wait(&self, member: &MemberId, ticket: u64) -> bool {
        self.with_state(|state, now_ms| state.abandon_wait(member, ticket, now_ms))
    }
}
