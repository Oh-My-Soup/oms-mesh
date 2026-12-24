//! The state of a bus. No method waits for anything, so one lock around it is enough.

mod delivery;
mod rights;
mod rooms;
mod waits;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    sync::Arc,
};

use oms_mesh_kernel::{BoundedMailbox, next_sequence};
use tokio::sync::{broadcast, watch};

pub(crate) use self::rights::{MemberAuthority, OwnCredential};
use self::{delivery::Turn, rooms::Channel, waits::ActiveWait};
pub(super) use self::{
    delivery::{AutomaticReply, Composed, Incoming, Route, Runner, Sender},
    rooms::ChannelPlan,
    waits::WaitStart,
};
use super::{
    BusEvent, BusMessage, MAILBOX_CAPACITY, MemberEvent, MessageId, SteerNote, TurnOutcome, Unread,
    message::same_name,
};
use crate::{
    address::{ChannelName, MemberAddress, MemberId, MemberRef, NodeName, NodeRef},
    caps::MeshCap,
    error::MeshError,
    identity::{MeshIdentity, NodeId},
    policy::{MAX_NODES, SharedPolicy, Target},
    protocol::RosterSync,
    roster::{
        MAX_CHANNELS_PER_MEMBER, MAX_MEMBERS_PER_NODE, MemberRecord, MemberState, WaitTarget,
    },
    text::Label,
    token::{MAX_DELEGATORS_PER_HOP, MeshToken},
};

/// How often the members of one other node may start or steer turns here within
/// [`WAKE_WINDOW_MS`].
///
/// Two models that keep answering each other across nodes would otherwise never stop.
const WAKE_BUDGET: usize = 20;
const WAKE_WINDOW_MS: u64 = 10 * 60 * 1000;
/// Events for one member that its host has not taken yet.
const MAX_PENDING_EVENTS: usize = 64;

/// Where a message was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    Local,
    Remote,
}

/// A member of this node, and no other one that gets its name later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MemberKey {
    pub(super) id: MemberId,
    generation: u64,
}

/// A credential with which a member acts instead of using that of its node.
#[derive(Debug, Clone)]
pub struct MemberCredential {
    pub token: MeshToken,
    /// The key of the member, if the credential was passed on to it and not to its node.
    pub identity: Option<MeshIdentity>,
}

/// A new member.
#[derive(Debug, Clone)]
pub struct MemberSpec {
    pub id: MemberId,
    pub role: Label,
    pub model: Option<Label>,
    /// The channels to join in addition to `#main`. A member with a credential of its own needs the
    /// right to use them, and joins `#main` only if it has the right to that.
    pub channels: BTreeSet<ChannelName>,
    pub capabilities: MeshCap,
    pub spawned_by: Option<MemberAddress>,
    /// Whether a message can start a turn. A person has no turns and reads when they want to.
    pub takes_turns: bool,
    /// Whether the output of a turn goes back to whoever asked for it, see
    /// [`MemberHandle::finish_turn`](super::MemberHandle::finish_turn).
    pub answers_automatically: bool,
    /// What the member acts with, if it is not the credential of its node. The policy then has to
    /// allow everything that the member does, also on this node.
    pub credential: Option<MemberCredential>,
}

impl MemberSpec {
    /// The main agent. A person reads what it writes, so its output goes nowhere by itself.
    pub fn main() -> Self {
        Self {
            capabilities: MeshCap::ALL,
            answers_automatically: false,
            ..Self::worker(MemberId::main(), Label::default())
        }
    }

    /// The person at the keyboard.
    pub fn operator() -> Self {
        Self {
            id: MemberId::operator(),
            takes_turns: false,
            ..Self::main()
        }
    }

    /// An agent that can see others and talk to them.
    pub fn worker(id: MemberId, role: Label) -> Self {
        Self {
            id,
            role,
            model: None,
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
            spawned_by: None,
            takes_turns: true,
            answers_automatically: true,
            credential: None,
        }
    }
}

/// A message in a mailbox.
#[derive(Debug)]
struct Unseen {
    message: Arc<BusMessage>,
    /// It asks for a turn. If the member ends its turn without having seen it, a new one starts.
    wakes: bool,
    /// The other node whose wake budget pays for that turn. A member of this node pays nothing.
    wake_source: Option<NodeId>,
}

/// The parts of a member that exist only until it ends.
#[derive(Debug)]
struct Live {
    generation: u64,
    mailbox: BoundedMailbox<Unseen>,
    /// Messages of channels that the member did not get, because its mailbox was full or its
    /// credential was out of date.
    missed: u64,
    /// What the host has to do and has not taken yet. All of it belongs to the current turn, or to
    /// the next one while the current one ends. An idle member has nothing here.
    pending: VecDeque<MemberEvent>,
    /// Tells the host about something in `pending`.
    news: watch::Sender<()>,
    killed: watch::Sender<Option<Label>>,
    wait: Option<ActiveWait>,
    /// The current turn. An idle member has none, and one whose last answers are on their way has
    /// none any more.
    turn: Option<Turn>,
    takes_turns: bool,
    answers_automatically: bool,
    credential: Option<Arc<OwnCredential>>,
}

impl Live {
    fn push_event(&mut self, event: MemberEvent) {
        self.pending.push_back(event);
        self.news.send_replace(());
    }
}

/// Immutable ownership and policy ancestry captured when a member is registered.
#[derive(Debug, Default)]
struct Ancestry {
    /// Live generations of local ancestors that may steer or end this worker.
    local_controllers: Vec<MemberKey>,
    /// Distinct local member names in the spawn chain, kept even after those generations end so
    /// per-member deny rules and delegation stamping stay intact without truncation.
    local_ancestors: Vec<MemberId>,
    /// The remote member that started this local spawn chain, if any.
    remote_controller: Option<MemberAddress>,
}

#[derive(Debug)]
struct LocalMember {
    record: MemberRecord,
    live: Option<Live>,
    ancestry: Ancestry,
}

/// What this node knows about another one.
#[derive(Debug)]
struct RemoteNode {
    name: NodeName,
    members: BTreeMap<MemberId, MemberRecord>,
}

pub(super) struct BusState {
    node: NodeId,
    node_name: Option<NodeName>,
    session: u64,
    /// The last number of a message, a wait or a registration.
    last_number: u64,
    members: BTreeMap<MemberId, LocalMember>,
    remote: BTreeMap<NodeId, RemoteNode>,
    channels: BTreeMap<ChannelName, Channel>,
    /// The mesh has ended, and nobody can take part any more.
    is_closed: bool,
    /// Whether other nodes want to know what changes here.
    is_connected: bool,
    /// Members whose records other nodes have not received yet.
    changed: BTreeSet<MemberId>,
    /// When members of other nodes have recently started turns here. This outlives a connection, so
    /// nobody gets more turns by connecting again.
    wakes: BTreeMap<NodeId, VecDeque<u64>>,
    /// Decides about members with a credential of their own. Never held while another lock is
    /// taken.
    policy: Option<SharedPolicy>,
    events: broadcast::Sender<BusEvent>,
}

impl fmt::Debug for BusState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusState")
            .field("node", &self.node)
            .field("members", &self.members.len())
            .field("nodes", &self.remote.len())
            .field("channels", &self.channels.len())
            .finish_non_exhaustive()
    }
}

impl BusState {
    pub(super) fn new(
        node: NodeId,
        session: u64,
        now_ms: u64,
        events: broadcast::Sender<BusEvent>,
    ) -> Self {
        let main = Channel::new(
            ChannelName::main(),
            Label::default(),
            MemberAddress::new(node, MemberId::main()),
            now_ms,
        );
        Self {
            node,
            node_name: None,
            session,
            last_number: 0,
            members: BTreeMap::new(),
            remote: BTreeMap::new(),
            channels: BTreeMap::from([(ChannelName::main(), main)]),
            is_closed: false,
            is_connected: false,
            changed: BTreeSet::new(),
            wakes: BTreeMap::new(),
            policy: None,
            events,
        }
    }

    pub(super) fn session(&self) -> u64 {
        self.session
    }

    pub(super) fn set_node_name(&mut self, name: NodeName) {
        self.node_name = Some(name);
    }

    pub(super) fn node_name(&self) -> Option<&NodeName> {
        self.node_name.as_ref()
    }

    /// A number that no message, wait or registration of this run has.
    fn next_number(&mut self) -> Result<u64, MeshError> {
        self.last_number = next_sequence(self.last_number).map_err(MeshError::Credential)?;
        Ok(self.last_number)
    }

    pub(super) fn next_message_id(&mut self) -> Result<MessageId, MeshError> {
        let number = self.next_number()?;
        Ok(MessageId::new(&self.node, self.session, number))
    }

    /// Tells user interfaces. Nobody has to listen, and a slow listener misses old events.
    pub(super) fn emit(&self, event: BusEvent) {
        if self.events.receiver_count() > 0 {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the last listener may have gone since the check, and then nobody misses the event"
            )]
            let _ = self.events.send(event);
        }
    }

    // --- Members of this node ---

    /// Adds a member. `credential` is the checked form of the one in `spec`. When `spawner` is
    /// provided (a local `spawn`), verifies that the spawner generation is still live under the
    /// same lock before capturing its ancestry and checking channel denies.
    pub(super) fn register(
        &mut self,
        spec: MemberSpec,
        credential: Option<Arc<OwnCredential>>,
        spawner: Option<&MemberKey>,
        news: watch::Sender<()>,
        killed: watch::Sender<Option<Label>>,
        now_ms: u64,
    ) -> Result<MemberKey, MeshError> {
        if self.is_closed {
            return Err(MeshError::Closed);
        }
        if let Some(spawner) = spawner {
            self.ensure_current(spawner)?;
        }
        // Whoever calls somebody by name does not have to know how it is written.
        let namesake = self
            .members
            .values()
            .find(|member| member.live.is_some() && same_name(&member.record.member_id, &spec.id));
        if let Some(namesake) = namesake {
            return Err(MeshError::AlreadyExists {
                what: "member",
                name: namesake.record.member_id.to_string(),
            });
        }
        if !self.members.contains_key(&spec.id)
            && self.members.len() >= MAX_MEMBERS_PER_NODE
            && !self.forget_oldest_ended()
        {
            return Err(MeshError::LimitReached {
                what: "members on one node",
                limit: MAX_MEMBERS_PER_NODE,
            });
        }
        let ancestry = self.ancestry_for(spec.spawned_by.as_ref());
        if ancestry.local_ancestors.len() >= MAX_DELEGATORS_PER_HOP {
            return Err(MeshError::LimitReached {
                what: "nested local workers",
                limit: MAX_DELEGATORS_PER_HOP,
            });
        }
        let may_use = |channel: &ChannelName| {
            let target = Target::Channel(channel.clone());
            self.check_not_denied(
                &spec.id,
                &ancestry.local_ancestors,
                &target,
                MeshCap::SEND_A2A,
            )?;
            match &credential {
                Some(own) => self.authorize(&spec.id, own, &target, MeshCap::SEND_A2A, now_ms),
                None => Ok(()),
            }
        };
        for channel in &spec.channels {
            may_use(channel)?;
        }
        let main = ChannelName::main();
        let is_main_open = may_use(&main).is_ok();
        let mut channels = spec.channels;
        if is_main_open {
            channels.insert(main);
        }
        if channels.len() > MAX_CHANNELS_PER_MEMBER {
            return Err(MeshError::LimitReached {
                what: "channels of one member",
                limit: MAX_CHANNELS_PER_MEMBER,
            });
        }
        for channel in &channels {
            self.open_channel(channel)?;
        }
        let generation = self.next_number()?;
        let record = MemberRecord {
            member_id: spec.id.clone(),
            node_id: self.node,
            role: spec.role,
            model: spec.model,
            state: MemberState::Idle,
            channels,
            capabilities: spec.capabilities,
            waiting_for: None,
            spawned_by: spec.spawned_by,
            updated_at_ms: now_ms,
        };
        let live = Live {
            generation,
            mailbox: BoundedMailbox::new(MAILBOX_CAPACITY),
            missed: 0,
            pending: VecDeque::new(),
            news,
            killed,
            wait: None,
            turn: None,
            takes_turns: spec.takes_turns,
            answers_automatically: spec.answers_automatically,
            credential,
        };
        let id = spec.id.clone();
        self.members.insert(
            spec.id,
            LocalMember {
                record,
                live: Some(live),
                ancestry,
            },
        );
        self.note_change(&id);
        Ok(MemberKey { id, generation })
    }

    /// Captures the immutable ownership and policy ancestry of a newly registered member while its
    /// local spawner is live, so later name reuse, eviction, or deep alternating respawns cannot
    /// hijack control or silently truncate ancestors.
    fn ancestry_for(&self, spawned_by: Option<&MemberAddress>) -> Ancestry {
        let Some(spawner) = spawned_by else {
            return Ancestry::default();
        };
        if spawner.node != self.node {
            return Ancestry {
                remote_controller: Some(spawner.clone()),
                ..Ancestry::default()
            };
        }
        let Some(parent) = self.members.get(&spawner.member) else {
            return Ancestry::default();
        };
        let Some(live) = &parent.live else {
            return Ancestry::default();
        };
        let parent_key = MemberKey {
            id: spawner.member.clone(),
            generation: live.generation,
        };
        // Only live generations can steer or kill this worker later, and at most
        // `MAX_MEMBERS_PER_NODE` members can be live at once, so pruning ended generations keeps
        // `local_controllers` bounded without ever dropping a live controller.
        let mut local_controllers = Vec::with_capacity(
            parent
                .ancestry
                .local_controllers
                .len()
                .saturating_add(1)
                .min(MAX_MEMBERS_PER_NODE),
        );
        local_controllers.push(parent_key);
        for key in &parent.ancestry.local_controllers {
            if self.is_current(key) && !local_controllers.contains(key) {
                local_controllers.push(key.clone());
            }
        }
        let mut local_ancestors =
            Vec::with_capacity(parent.ancestry.local_ancestors.len().saturating_add(1));
        local_ancestors.push(spawner.member.clone());
        for ancestor in &parent.ancestry.local_ancestors {
            if !local_ancestors
                .iter()
                .any(|existing| same_name(existing, ancestor))
            {
                local_ancestors.push(ancestor.clone());
            }
        }
        Ancestry {
            local_controllers,
            local_ancestors,
            remote_controller: parent.ancestry.remote_controller.clone(),
        }
    }

    fn forget_oldest_ended(&mut self) -> bool {
        let oldest = self
            .members
            .values()
            .filter(|member| member.live.is_none())
            .min_by_key(|member| member.record.updated_at_ms)
            .map(|member| member.record.member_id.clone());
        let Some(id) = oldest else {
            return false;
        };
        self.members.remove(&id);
        self.note_change(&id);
        true
    }

    fn live(&mut self, id: &MemberId) -> Result<(&mut MemberRecord, &mut Live), MeshError> {
        let member = self
            .members
            .get_mut(id)
            .ok_or_else(|| MeshError::not_found("member", id))?;
        match &mut member.live {
            Some(live) => Ok((&mut member.record, live)),
            None => Err(MeshError::NotRunning(id.to_string())),
        }
    }

    /// The record of a member of this node.
    pub(super) fn record(&self, id: &MemberId) -> Result<&MemberRecord, MeshError> {
        self.members
            .get(id)
            .map(|member| &member.record)
            .ok_or_else(|| MeshError::not_found("member", id))
    }

    /// The member that has a name now.
    pub(super) fn key(&self, id: &MemberId) -> Result<MemberKey, MeshError> {
        let member = self
            .members
            .get(id)
            .ok_or_else(|| MeshError::not_found("member", id))?;
        match &member.live {
            Some(live) => Ok(MemberKey {
                id: id.clone(),
                generation: live.generation,
            }),
            None => Err(MeshError::NotRunning(id.to_string())),
        }
    }

    pub(super) fn is_current(&self, key: &MemberKey) -> bool {
        self.members
            .get(&key.id)
            .and_then(|member| member.live.as_ref())
            .is_some_and(|live| live.generation == key.generation)
    }

    /// Fails if a member has ended, also if another one has its name by now.
    pub(super) fn ensure_current(&self, key: &MemberKey) -> Result<(), MeshError> {
        if self.is_current(key) {
            Ok(())
        } else {
            Err(MeshError::NotRunning(key.id.to_string()))
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.is_closed
    }

    pub(super) fn close(&mut self, now_ms: u64) {
        self.is_closed = true;
        let members: Vec<_> = self.members.keys().cloned().collect();
        for id in members {
            if let Some(member) = self.members.get_mut(&id) {
                member.live = None;
                member.record.state = MemberState::Stopped;
                member.record.waiting_for = None;
                member.record.updated_at_ms = now_ms;
            }
            self.note_change(&id);
        }
        self.remote.clear();
        self.is_connected = false;
        self.changed.clear();
    }

    fn set_state(
        &mut self,
        id: &MemberId,
        state: MemberState,
        waiting_for: Option<WaitTarget>,
        now_ms: u64,
    ) {
        if let Some(member) = self.members.get_mut(id) {
            member.record.state = state;
            member.record.waiting_for = waiting_for;
            member.record.updated_at_ms = now_ms;
        }
        self.note_change(id);
    }

    fn note_change(&mut self, id: &MemberId) {
        if self.is_connected {
            self.changed.insert(id.clone());
        }
        self.emit(match self.members.get(id) {
            Some(member) => BusEvent::Member(member.record.clone()),
            None => BusEvent::MemberGone(MemberAddress::new(self.node, id.clone())),
        });
    }

    /// Unloads the session of an idle member.
    pub(super) fn park(&mut self, id: &MemberId, now_ms: u64) -> Result<(), MeshError> {
        let (record, _) = self.live(id)?;
        if record.state != MemberState::Idle {
            return Err(MeshError::invalid(
                "state",
                format!("`{id}` is {} and not idle", record.state),
            ));
        }
        self.set_state(id, MemberState::Parked, None, now_ms);
        Ok(())
    }

    /// Ends a member whose handle was dropped. Returns what it still owed to others.
    pub(super) fn deregister(&mut self, id: &MemberId, now_ms: u64) -> Vec<AutomaticReply> {
        let owed = self.last_replies(id, &TurnOutcome::Failed("the member has stopped".into()));
        self.end(id, MemberState::Stopped, now_ms);
        owed
    }

    /// Ends a member. Returns what it still owed to others.
    pub(super) fn kill(
        &mut self,
        id: &MemberId,
        reason: Label,
        now_ms: u64,
    ) -> Result<Vec<AutomaticReply>, MeshError> {
        let (_, live) = self.live(id)?;
        let outcome = TurnOutcome::Failed(format!("the member was stopped: {reason}"));
        live.killed.send_replace(Some(reason));
        let owed = self.last_replies(id, &outcome);
        self.end(id, MemberState::Killed, now_ms);
        Ok(owed)
    }

    /// Dropping the parts of `Live` also ends a wait of the member itself.
    fn end(&mut self, id: &MemberId, state: MemberState, now_ms: u64) {
        if let Some(member) = self.members.get_mut(id) {
            member.live = None;
        }
        self.set_state(id, state, None, now_ms);
        self.end_hanging_waits(now_ms);
    }

    /// Interrupts a member. An idle one starts a turn with the instruction, and so does one whose
    /// turn ends before its host has taken the instruction. `wake_source` is the enrolled root
    /// subject of a remote instruction, or `None` for a local one.
    pub(super) fn steer(
        &mut self,
        id: &MemberId,
        note: SteerNote,
        wake_source: Option<NodeId>,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let (record, live) = self.live(id)?;
        if !live.takes_turns {
            return Err(MeshError::invalid(
                "recipient",
                format!("`{id}` is a person and cannot be steered"),
            ));
        }
        if live.pending.len() >= MAX_PENDING_EVENTS {
            return Err(MeshError::Busy(format!("the host of `{id}`")));
        }
        let is_idle = matches!(record.state, MemberState::Idle | MemberState::Parked);
        // A turn starts again with each instruction, so one for a working member costs as much.
        if let Some(source) = wake_source {
            if !self.spend_wake(&source, now_ms) {
                return Err(MeshError::LimitReached {
                    what: "turns for another node in 10 minutes",
                    limit: WAKE_BUDGET,
                });
            }
        }
        let (_, live) = self.live(id)?;
        live.push_event(MemberEvent::Steer(note));
        if is_idle {
            live.turn = Some(Turn::new(Runner::Nobody));
            self.set_state(id, MemberState::Working, None, now_ms);
        }
        Ok(())
    }

    /// Distinct members of this node in `id`'s immutable spawn ancestry.
    pub(super) fn local_ancestors(&self, id: &MemberId) -> Vec<MemberId> {
        self.members
            .get(id)
            .map_or_else(Vec::new, |member| member.ancestry.local_ancestors.clone())
    }

    /// Whether a live member of this node may steer and end `id`, because this exact generation
    /// started `id` directly or through other workers here.
    pub(super) fn is_controlled_by_local(&self, id: &MemberId, actor: &MemberKey) -> bool {
        self.members
            .get(id)
            .is_some_and(|member| member.ancestry.local_controllers.contains(actor))
    }

    /// Whether a member of another node may steer and end `id`: if it has started the member,
    /// directly or through others. The main agent and the operator of a node may do so for all
    /// workers that their node started here.
    pub(super) fn is_controlled_by(&self, id: &MemberId, actor: &MemberAddress) -> bool {
        let leads = [MemberId::main(), MemberId::operator()].contains(&actor.member);
        self.members
            .get(id)
            .and_then(|member| member.ancestry.remote_controller.as_ref())
            .is_some_and(|address| address == actor || (leads && address.node == actor.node))
    }

    pub(super) fn take_unread(&mut self, id: &MemberId) -> Result<Unread, MeshError> {
        let (_, live) = self.live(id)?;
        let messages = live.mailbox.take_all();
        Ok(Unread {
            messages: messages
                .into_iter()
                .map(|entry| entry.item.message)
                .collect(),
            missed: std::mem::take(&mut live.missed),
        })
    }

    pub(super) fn unread_count(&self, id: &MemberId) -> usize {
        self.members
            .get(id)
            .and_then(|member| member.live.as_ref())
            .map_or(0, |live| live.mailbox.len())
    }

    /// Starts to collect changes for other nodes, and returns what they have to know first.
    pub(super) fn connect(&mut self) -> Vec<MemberRecord> {
        self.is_connected = true;
        self.changed.clear();
        self.members
            .values()
            .map(|member| member.record.clone())
            .collect()
    }

    /// Forgets all other nodes, because the connection to them is lost.
    pub(super) fn disconnect(&mut self, now_ms: u64) {
        self.is_connected = false;
        self.changed.clear();
        let nodes: Vec<_> = self.remote.keys().copied().collect();
        for id in nodes {
            self.forget_node(&id, now_ms);
        }
    }

    /// Members whose records have changed since the last call, and those that are forgotten.
    pub(super) fn take_changes(&mut self) -> (Vec<MemberRecord>, Vec<MemberId>) {
        let mut records = Vec::new();
        let mut removed = Vec::new();
        for id in std::mem::take(&mut self.changed) {
            match self.members.get(&id) {
                Some(member) => records.push(member.record.clone()),
                None => removed.push(id),
            }
        }
        (records, removed)
    }

    pub(super) fn has_changes(&self) -> bool {
        !self.changed.is_empty()
    }

    // --- The roster of all nodes ---

    pub(super) fn all_records(&self) -> impl Iterator<Item = &MemberRecord> {
        let remote = self.remote.values().flat_map(|node| node.members.values());
        self.members
            .values()
            .map(|member| &member.record)
            .chain(remote)
    }

    pub(super) fn nodes(&self) -> Vec<(NodeId, NodeName, usize)> {
        self.remote
            .iter()
            .map(|(id, node)| (*id, node.name.clone(), node.members.len()))
            .collect()
    }

    pub(super) fn knows_other_nodes(&self) -> bool {
        !self.remote.is_empty()
    }

    /// Takes over what a router reports about another node. The caller has checked the certificate,
    /// and looks for hanging waits a little later: a message that ends one may still be on its way.
    pub(super) fn apply_roster(&mut self, sync: RosterSync, now_ms: u64) -> Result<(), MeshError> {
        let id = sync.node.node;
        if id == self.node {
            return Err(MeshError::malformed("roster", "it is about this node"));
        }
        if sync.members.iter().any(|record| record.node_id != id) {
            return Err(MeshError::malformed(
                "roster",
                "it contains a member of another node",
            ));
        }
        if sync.left {
            self.forget_node(&id, now_ms);
            return Ok(());
        }
        if !self.remote.contains_key(&id) && self.remote.len() >= MAX_NODES {
            return Err(MeshError::LimitReached {
                what: "nodes",
                limit: MAX_NODES,
            });
        }
        let node = self.remote.entry(id).or_insert_with(|| RemoteNode {
            name: sync.node.name.clone(),
            members: BTreeMap::new(),
        });
        let listed: BTreeSet<_> = sync
            .members
            .iter()
            .map(|record| record.member_id.clone())
            .collect();
        let removed: Vec<_> = node
            .members
            .keys()
            .filter(|member| {
                sync.removed.contains(member) || (sync.complete && !listed.contains(member))
            })
            .cloned()
            .collect();
        for member in &removed {
            node.members.remove(member);
        }
        for record in &sync.members {
            let known = node.members.contains_key(&record.member_id);
            if !known && node.members.len() >= MAX_MEMBERS_PER_NODE {
                return Err(MeshError::LimitReached {
                    what: "members on one node",
                    limit: MAX_MEMBERS_PER_NODE,
                });
            }
            node.members
                .insert(record.member_id.clone(), record.clone());
        }
        for member in removed {
            self.emit(BusEvent::MemberGone(MemberAddress::new(id, member)));
        }
        for record in sync.members {
            self.emit(BusEvent::Member(record));
        }
        Ok(())
    }

    fn forget_node(&mut self, id: &NodeId, now_ms: u64) {
        if let Some(node) = self.remote.remove(id) {
            for member in node.members.into_keys() {
                self.emit(BusEvent::MemberGone(MemberAddress::new(*id, member)));
            }
            self.end_hanging_waits(now_ms);
        }
    }

    /// Whether `node` (an enrolled root subject) may start one more turn here now. Counts it if so.
    /// Only prunes all entries when the map reaches `MAX_NODES`, keeping normal wakes O(1).
    fn spend_wake(&mut self, node: &NodeId, now_ms: u64) -> bool {
        if !self.wakes.contains_key(node) && self.wakes.len() >= MAX_NODES {
            self.wakes.retain(|_, times| {
                times.retain(|at| now_ms.saturating_sub(*at) < WAKE_WINDOW_MS);
                !times.is_empty()
            });
        }
        let times = self.wakes.entry(*node).or_default();
        times.retain(|at| now_ms.saturating_sub(*at) < WAKE_WINDOW_MS);
        if times.len() >= WAKE_BUDGET {
            return false;
        }
        times.push_back(now_ms);
        true
    }

    /// Lets members of other nodes start turns again, because a person is here and sees them.
    pub(super) fn reset_wake_budgets(&mut self) {
        self.wakes.clear();
    }

    // --- Names ---

    /// Finds the member that a person or a model means, however they write its name.
    ///
    /// A name without a node always means this node. It never reaches somebody who has the same name
    /// elsewhere, but the error mentions them.
    pub(super) fn resolve(&self, member: &MemberRef) -> Result<MemberAddress, MeshError> {
        let node = self.resolve_node(member.node.as_ref())?;
        if node != self.node {
            let known = self
                .remote
                .get(&node)
                .and_then(|node| find_name(node.members.values(), &member.member));
            // The policy can hide a member that is there. Its node knows better.
            let id = known.unwrap_or(&member.member);
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let own = self.members.values().map(|member| &member.record);
        if let Some(id) = find_name(own, &member.member) {
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let elsewhere: Vec<_> = self
            .remote
            .values()
            .filter(|node| node.members.keys().any(|id| same_name(id, &member.member)))
            .map(|node| format!("{}/{}", node.name, member.member))
            .collect();
        let name = if elsewhere.is_empty() {
            member.member.to_string()
        } else {
            format!(
                "{}` on this node, only `{}",
                member.member,
                elsewhere.join("`, `")
            )
        };
        Err(MeshError::NotFound {
            what: "member",
            name,
        })
    }

    /// Finds the member that a person or a model means, however they write its name, restricted to
    /// what `viewer` is permitted to `DISCOVER`.
    pub(super) fn resolve_for(
        &self,
        viewer: &MemberId,
        member: &MemberRef,
        now_ms: u64,
    ) -> Result<MemberAddress, MeshError> {
        let node = self.resolve_node_for(viewer, member.node.as_ref(), now_ms)?;
        if node != self.node {
            let known = self.remote.get(&node).and_then(|remote| {
                let visible = remote
                    .members
                    .values()
                    .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
                find_name(visible, &member.member)
            });
            // The policy can hide a member that is there. Its node knows better.
            let id = known.unwrap_or(&member.member);
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let own = self
            .members
            .values()
            .map(|member| &member.record)
            .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
        if let Some(id) = find_name(own, &member.member) {
            return Ok(MemberAddress::new(node, id.clone()));
        }
        Err(self.not_found_member_for(viewer, &member.member, now_ms))
    }

    /// Resolves a local member after the caller has already been authorized to target it (for
    /// example with `SEND_A2A` without `DISCOVER`), keeping `elsewhere` hints filtered by what
    /// `viewer` may `DISCOVER`.
    pub(super) fn resolve_authorized(
        &self,
        viewer: &MemberId,
        member: &MemberRef,
        now_ms: u64,
    ) -> Result<MemberAddress, MeshError> {
        let node = self.resolve_node_for(viewer, member.node.as_ref(), now_ms)?;
        if node != self.node {
            let known = self.remote.get(&node).and_then(|remote| {
                let visible = remote
                    .members
                    .values()
                    .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
                find_name(visible, &member.member)
            });
            let id = known.unwrap_or(&member.member);
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let own = self.members.values().map(|member| &member.record);
        if let Some(id) = find_name(own, &member.member) {
            return Ok(MemberAddress::new(node, id.clone()));
        }
        Err(self.not_found_member_for(viewer, &member.member, now_ms))
    }

    /// Resolves the target address to authorize before revealing whether a local member exists.
    /// Hidden remote node names still fail with `NotFound`.
    pub(super) fn target_for_auth(
        &self,
        viewer: &MemberId,
        member: &MemberRef,
        now_ms: u64,
    ) -> Result<MemberAddress, MeshError> {
        let node = self.resolve_node_for(viewer, member.node.as_ref(), now_ms)?;
        if node != self.node {
            let known = self.remote.get(&node).and_then(|remote| {
                let visible = remote
                    .members
                    .values()
                    .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
                find_name(visible, &member.member)
            });
            let id = known.unwrap_or(&member.member);
            return Ok(MemberAddress::new(node, id.clone()));
        }
        let own = self
            .members
            .values()
            .map(|member| &member.record)
            .filter(|record| self.can_discover(viewer, &record.address(), now_ms));
        let id = find_name(own, &member.member).unwrap_or(&member.member);
        Ok(MemberAddress::new(node, id.clone()))
    }

    fn not_found_member_for(&self, viewer: &MemberId, member: &MemberId, now_ms: u64) -> MeshError {
        let elsewhere: Vec<_> = self
            .remote
            .iter()
            .filter(|(remote_id, remote)| {
                self.can_discover_node(viewer, **remote_id, now_ms)
                    && remote.members.values().any(|record| {
                        same_name(&record.member_id, member)
                            && self.can_discover(viewer, &record.address(), now_ms)
                    })
            })
            .map(|(_, remote)| format!("{}/{}", remote.name, member))
            .collect();
        let name = if elsewhere.is_empty() {
            member.to_string()
        } else {
            format!("{member}` on this node, only `{}", elsewhere.join("`, `"))
        };
        MeshError::NotFound {
            what: "member",
            name,
        }
    }

    /// Finds a node by its name or ID, restricted to nodes that `viewer` may `DISCOVER`. Nothing
    /// means this node.
    pub(super) fn resolve_node_for(
        &self,
        viewer: &MemberId,
        node: Option<&NodeRef>,
        now_ms: u64,
    ) -> Result<NodeId, MeshError> {
        match node {
            None => Ok(self.node),
            Some(NodeRef::Id(id)) => Ok(*id),
            Some(NodeRef::Name(name)) if self.node_name.as_ref() == Some(name) => Ok(self.node),
            Some(NodeRef::Name(name)) => self
                .remote
                .iter()
                .find(|(id, remote)| {
                    remote.name == *name && self.can_discover_node(viewer, **id, now_ms)
                })
                .map(|(id, _)| *id)
                .ok_or_else(|| MeshError::not_found("node", name)),
        }
    }

    /// Finds a node by its name or ID. Nothing means this node.
    pub(super) fn resolve_node(&self, node: Option<&NodeRef>) -> Result<NodeId, MeshError> {
        match node {
            None => Ok(self.node),
            Some(NodeRef::Id(id)) => Ok(*id),
            Some(NodeRef::Name(name)) if self.node_name.as_ref() == Some(name) => Ok(self.node),
            Some(NodeRef::Name(name)) => self
                .remote
                .iter()
                .find(|(_, node)| node.name == *name)
                .map(|(id, _)| *id)
                .ok_or_else(|| MeshError::not_found("node", name)),
        }
    }

    /// The short form of an address, as people write it.
    pub(super) fn display(&self, address: &MemberAddress) -> String {
        if address.node == self.node {
            return address.member.to_string();
        }
        match self.remote.get(&address.node) {
            Some(node) => format!("{}/{}", node.name, address.member),
            None => format!("{}…/{}", address.node.short(), address.member),
        }
    }
}

/// Finds the member with a name. One that has ended counts only if its name was not used again.
fn find_name<'a>(
    records: impl Iterator<Item = &'a MemberRecord>,
    name: &MemberId,
) -> Option<&'a MemberId> {
    records
        .filter(|record| same_name(&record.member_id, name))
        .min_by_key(|record| (record.state.has_ended(), record.member_id != *name))
        .map(|record| &record.member_id)
}
