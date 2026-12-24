//! Messages: composing them, handing them to members, and the turns that they start.

use std::sync::Arc;

use oms_mesh_kernel::automatic_reply;

use super::{BusState, LocalMember, MemberAuthority, MemberKey, Origin, Unseen};
use crate::{
    address::{ChannelName, MemberAddress, MemberId, Recipient},
    caps::MeshCap,
    channels::{
        BusEvent, BusMessage, DeliveryOutcome, DeliveryReceipt, Destination, MAX_MENTIONS,
        MemberEvent, Mention, MessageId, OutgoingMessage, TurnOutcome, WakeTurn,
        mentions::{self, WrittenMention},
        message::same_name,
    },
    error::{ErrorCode, MeshError},
    identity::NodeId,
    policy::Target,
    protocol::MessageFlags,
    roster::MemberState,
    text::Body,
};

/// A message that asks a member for an answer.
#[derive(Debug, Clone)]
struct Question {
    message: Arc<BusMessage>,
    /// The flags that an automatic answer to it gets.
    reply_flags: MessageFlags,
}

/// Who runs a turn, and so ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::channels) enum Runner {
    /// The host has not taken the event yet that started the turn.
    Nobody,
    /// The host.
    Host,
    /// An idle member has a turn for as long as it waits.
    Wait,
}

/// The current turn of a member, and what it owes to others.
#[derive(Debug)]
pub(super) struct Turn {
    runner: Runner,
    /// The questions that its host has taken.
    asked: Vec<Question>,
    /// Where the member has sent something since the turn began.
    answered: Vec<Destination>,
}

impl Turn {
    pub(super) fn new(runner: Runner) -> Self {
        Self {
            runner,
            asked: Vec::new(),
            answered: Vec::new(),
        }
    }

    /// Notes what `member` has to answer now that its host has these messages.
    fn take_questions(&mut self, wake: &WakeTurn, member: &MemberAddress) {
        let questions = wake.messages.iter().filter_map(|message| {
            let reply_flags = automatic_reply(message.flags_for(member), true)?.into();
            Some(Question {
                message: Arc::clone(message),
                reply_flags,
            })
        });
        self.asked.extend(questions);
    }
}

/// Where a composed message still has to go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::channels) enum Route {
    /// To a member of this node.
    Local,
    /// To this node and to all others with members in the channel.
    Channel(ChannelName),
    /// To a member of another node.
    Remote(MemberAddress),
}

/// A local member sending a message, with its authority captured atomically at composition time so
/// ending the member cannot escalate delivery to the host node's credential and local spawn
/// ancestors stay attached on the wire.
#[derive(Debug, Clone)]
pub(in crate::channels) struct Sender {
    pub(in crate::channels) key: MemberKey,
    pub(in crate::channels) authority: MemberAuthority,
}

/// A message that is complete, but not delivered yet.
#[derive(Debug)]
pub(in crate::channels) struct Composed {
    pub(in crate::channels) message: Arc<BusMessage>,
    /// The member that sends it, or `None` for a message from another node.
    pub(in crate::channels) sender: Option<Sender>,
    /// The enrolled root subject that pays for remote turns, or `None` for local messages.
    pub(in crate::channels) wake_source: Option<NodeId>,
    pub(in crate::channels) route: Route,
    pub(in crate::channels) unreached: Vec<String>,
}

/// A message from another node. The caller has checked who sent it and that it may.
#[derive(Debug, Clone)]
pub(in crate::channels) struct Incoming {
    pub(in crate::channels) id: MessageId,
    pub(in crate::channels) from: MemberAddress,
    pub(in crate::channels) to: Destination,
    pub(in crate::channels) body: Body,
    pub(in crate::channels) reply_to: Option<MessageId>,
    pub(in crate::channels) flags: MessageFlags,
    pub(in crate::channels) mentions: Vec<Mention>,
    pub(in crate::channels) sent_at_ms: u64,
    /// The enrolled root subject of the sender's credential.
    pub(in crate::channels) wake_source: NodeId,
}

/// The output of a turn on its way back to whoever asked for it.
#[derive(Debug, Clone)]
pub(in crate::channels) struct AutomaticReply {
    question: Question,
    body: Body,
    /// The member's authority captured when the turn or member ended.
    pub(in crate::channels) authority: MemberAuthority,
}

impl AutomaticReply {
    /// Where the answer goes.
    pub(in crate::channels) fn target(&self) -> Target {
        let question = &self.question.message;
        match &question.to {
            Destination::Channel(channel) => Target::Channel(channel.clone()),
            Destination::Member(_) => Target::Member(question.from.clone()),
        }
    }
}

fn failed(reason: &str) -> DeliveryOutcome {
    DeliveryOutcome::Failed {
        reason: reason.to_owned(),
    }
}

impl BusState {
    /// Turns what a member wants to say into a message, and finds out whom it reaches. The caller
    /// has checked that the member may write there.
    pub(in crate::channels) fn compose(
        &mut self,
        sender: &MemberKey,
        outgoing: OutgoingMessage,
        now_ms: u64,
    ) -> Result<Composed, MeshError> {
        let authority = self.authority_of(sender)?;
        let from = &sender.id;
        let mut flags = MessageFlags {
            progress: outgoing.progress,
            ..MessageFlags::default()
        };
        let mut mentions = Vec::new();
        let mut unreached = Vec::new();
        let to = match outgoing.to {
            Recipient::Channel(channel) => Destination::Channel(channel),
            Recipient::Everyone => {
                mentions.push(Mention::Everyone);
                Destination::Channel(ChannelName::main())
            }
            Recipient::Member(member) => {
                let address = self.resolve_authorized(from, &member, now_ms)?;
                if address.node == self.node && address.member == *from {
                    return Err(MeshError::invalid(
                        "recipient",
                        "a member cannot write to itself",
                    ));
                }
                Destination::Member(address)
            }
        };
        if let Destination::Channel(channel) = &to {
            self.open_channel(channel)?;
            for written in mentions::find(outgoing.body.as_str()) {
                match self.resolve_mention(from, channel, &written, now_ms) {
                    Some(mention) if mentions.contains(&mention) => {}
                    Some(mention) if mentions.len() < MAX_MENTIONS => mentions.push(mention),
                    _ => unreached.push(written.to_string()),
                }
            }
            flags.broadcast = mentions
                .iter()
                .any(|mention| matches!(mention, Mention::Everyone | Mention::Channel(_)));
        }
        let message = BusMessage {
            id: self.next_message_id()?,
            from: MemberAddress::new(self.node, from.clone()),
            to,
            body: outgoing.body,
            reply_to: outgoing.reply_to,
            flags,
            mentions,
            sent_at_ms: now_ms,
            channel_seq: None,
        };
        let sender = Sender {
            key: sender.clone(),
            authority,
        };
        self.number(message, Some(sender), None, unreached)
    }

    /// Composes the automatic answer to a question. The kernel has chosen its flags, so that nobody
    /// answers it automatically.
    pub(in crate::channels) fn compose_reply(
        &mut self,
        sender: &MemberKey,
        reply: AutomaticReply,
        now_ms: u64,
    ) -> Result<Composed, MeshError> {
        let AutomaticReply {
            question,
            body,
            authority,
        } = reply;
        let authority = self.authority_for_reply(sender, &authority);
        let asker = question.message.from.clone();
        let (to, mentions) = match &question.message.to {
            Destination::Channel(channel) => (
                Destination::Channel(channel.clone()),
                vec![Mention::Member(asker)],
            ),
            Destination::Member(_) => (Destination::Member(asker), Vec::new()),
        };
        let message = BusMessage {
            id: self.next_message_id()?,
            from: MemberAddress::new(self.node, sender.id.clone()),
            to,
            body,
            reply_to: Some(question.message.id),
            flags: question.reply_flags,
            mentions,
            sent_at_ms: now_ms,
            channel_seq: None,
        };
        let sender = Sender {
            key: sender.clone(),
            authority,
        };
        self.number(message, Some(sender), None, Vec::new())
    }

    /// Prepares a message from another node.
    pub(in crate::channels) fn compose_incoming(
        &self,
        incoming: Incoming,
    ) -> Result<Composed, MeshError> {
        if incoming.mentions.len() > MAX_MENTIONS {
            return Err(MeshError::LimitReached {
                what: "mentions in a message",
                limit: MAX_MENTIONS,
            });
        }
        let message = BusMessage {
            id: incoming.id,
            from: incoming.from,
            to: incoming.to,
            body: incoming.body,
            reply_to: incoming.reply_to,
            flags: incoming.flags,
            mentions: incoming.mentions,
            sent_at_ms: incoming.sent_at_ms,
            channel_seq: None,
        };
        self.number(message, None, Some(incoming.wake_source), Vec::new())
    }

    /// Gives a channel message its number. Nothing changes until [`Self::commit`].
    fn number(
        &self,
        mut message: BusMessage,
        sender: Option<Sender>,
        wake_source: Option<NodeId>,
        unreached: Vec<String>,
    ) -> Result<Composed, MeshError> {
        let route = match &message.to {
            Destination::Channel(name) => {
                let channel = self
                    .channels
                    .get(name)
                    .ok_or_else(|| MeshError::not_found("channel", name))?;
                if channel.record.archived {
                    return Err(MeshError::Archived(name.clone()));
                }
                message.channel_seq = Some(channel.next_seq()?);
                Route::Channel(name.clone())
            }
            Destination::Member(address) if address.node == self.node => Route::Local,
            Destination::Member(address) => Route::Remote(address.clone()),
        };
        Ok(Composed {
            message: Arc::new(message),
            sender,
            wake_source,
            route,
            unreached,
        })
    }

    /// Finds out whom a mention means. Everybody in the channel can be called. Somebody on this
    /// node can be called into a channel that they have not joined, if the sender may write to
    /// them directly.
    fn resolve_mention(
        &self,
        from: &MemberId,
        channel: &ChannelName,
        written: &WrittenMention,
        now_ms: u64,
    ) -> Option<Mention> {
        let may_write =
            |target: Target| self.check(from, &target, MeshCap::SEND_A2A, now_ms).is_ok();
        let call_outsider = |other: &LocalMember| {
            let address = other.record.address();
            let can_come = other.live.is_some()
                && self.can_discover(from, &address, now_ms)
                && self.may_read(other, channel, now_ms).is_ok();
            (can_come && may_write(Target::Member(address.clone())))
                .then_some(Mention::Member(address))
        };
        match written {
            WrittenMention::Everyone => Some(Mention::Everyone),
            WrittenMention::Channel(name) => (self.channels.contains_key(name)
                && may_write(Target::Channel(name.clone())))
            .then(|| Mention::Channel(name.clone())),
            WrittenMention::Member(member) if member.node.is_none() => {
                let in_channel = self.all_records().any(|record| {
                    record.channels.contains(channel)
                        && !record.state.has_ended()
                        && same_name(&record.member_id, &member.member)
                        && self.can_discover(from, &record.address(), now_ms)
                });
                if in_channel {
                    return Some(Mention::Name(member.member.clone()));
                }
                self.members
                    .values()
                    .filter(|other| same_name(&other.record.member_id, &member.member))
                    .find_map(call_outsider)
            }
            WrittenMention::Member(member) => {
                let address = self.resolve_for(from, member, now_ms).ok()?;
                let in_channel = self.all_records().any(|record| {
                    record.address() == address
                        && record.channels.contains(channel)
                        && self.can_discover(from, &record.address(), now_ms)
                });
                if in_channel {
                    return Some(Mention::Member(address));
                }
                (address.node == self.node)
                    .then(|| self.members.get(&address.member))
                    .flatten()
                    .and_then(call_outsider)
            }
        }
    }

    /// Delivers a composed message to the members of this node. `sender` is the one of
    /// [`Composed`].
    pub(in crate::channels) fn commit(
        &mut self,
        message: &Arc<BusMessage>,
        sender: Option<&MemberKey>,
        wake_source: Option<NodeId>,
        now_ms: u64,
    ) -> Vec<DeliveryReceipt> {
        if let (Destination::Channel(name), Some(seq)) = (&message.to, message.channel_seq) {
            self.append(name, message, seq);
        }
        // A progress note says that the answer comes later, so the turn still owes it. An automatic
        // answer belongs to an earlier turn.
        if !message.flags.progress && !message.flags.wake_relay {
            if let Some(sender) = sender.filter(|sender| self.is_current(sender)) {
                self.note_answer(&sender.id, &message.to);
            }
        }
        let origin = if sender.is_some() {
            Origin::Local
        } else {
            Origin::Remote
        };
        self.emit(BusEvent::Message(Arc::clone(message)));
        let recipients: Vec<_> = self
            .members
            .values()
            .filter(|member| member.live.is_some() && member.record.address() != message.from)
            .filter_map(|member| {
                let asked = attention(message, origin, &member.record.address(), |channel| {
                    member.record.channels.contains(channel)
                })?;
                let allowed = self.may_receive(member, message, now_ms);
                let is_late = match allowed {
                    Ok(()) => false,
                    Err(error) if error.code() == ErrorCode::StaleCredential => true,
                    Err(_) => return None,
                };
                Some((member.record.member_id.clone(), asked, is_late))
            })
            .collect();
        let mut receipts: Vec<_> = recipients
            .into_iter()
            .map(|(id, asked, is_late)| {
                let wakes = asked && !message.flags.progress;
                DeliveryReceipt {
                    to: MemberAddress::new(self.node, id.clone()),
                    outcome: if is_late {
                        self.miss(&id, "its credential is out of date")
                    } else {
                        self.deliver(&id, message, wakes, wake_source, now_ms)
                    },
                }
            })
            .collect();
        if let Destination::Member(address) = &message.to {
            if receipts.is_empty() && address.node == self.node {
                receipts.push(DeliveryReceipt {
                    to: address.clone(),
                    outcome: failed("it has ended"),
                });
            }
        }
        receipts
    }

    /// Notes that a member has sent something, so its turn owes no answer to that place.
    fn note_answer(&mut self, id: &MemberId, place: &Destination) {
        let turn = self.live(id).ok().and_then(|(_, live)| live.turn.as_mut());
        if let Some(turn) = turn.filter(|turn| !turn.answered.contains(place)) {
            turn.answered.push(place.clone());
        }
    }

    fn deliver(
        &mut self,
        id: &MemberId,
        message: &Arc<BusMessage>,
        wakes: bool,
        wake_source: Option<NodeId>,
        now_ms: u64,
    ) -> DeliveryOutcome {
        let address = MemberAddress::new(self.node, id.clone());
        let Ok((record, live)) = self.live(id) else {
            return failed("it has ended");
        };
        let idle = matches!(record.state, MemberState::Idle | MemberState::Parked);
        if let Some(wait) = live
            .wait
            .take_if(|wait| wait.request.accepts(message, &address))
        {
            let received = wait
                .resolve
                .send(Ok((Arc::clone(message), wake_source)))
                .is_ok();
            self.set_state(id, MemberState::Working, None, now_ms);
            if received {
                return DeliveryOutcome::Injected;
            }
            // The caller of the wait gave up just now, so the message goes to the mailbox.
            return self.enqueue(id, message, wakes, false, wake_source);
        }
        if idle && wakes && live.takes_turns {
            // Whoever wants the turn pays for it, whatever others have left in the mailbox.
            let allowed = wake_source.is_none_or(|source| self.spend_wake(&source, now_ms));
            if allowed {
                return self.start_turn(id, Some(message), now_ms);
            }
            return match &message.to {
                Destination::Channel(_) => self.enqueue(id, message, false, true, wake_source),
                Destination::Member(_) => {
                    failed("your node has started too many turns here, try again later")
                }
            };
        }
        self.enqueue(id, message, wakes, idle, wake_source)
    }

    pub(super) fn enqueue(
        &mut self,
        id: &MemberId,
        message: &Arc<BusMessage>,
        wakes: bool,
        idle: bool,
        wake_source: Option<NodeId>,
    ) -> DeliveryOutcome {
        let Ok((_, live)) = self.live(id) else {
            return failed("it has ended");
        };
        let unseen = Unseen {
            message: Arc::clone(message),
            wakes,
            wake_source: wakes.then_some(wake_source).flatten(),
        };
        match live.mailbox.push(unseen) {
            Ok(_) if idle => DeliveryOutcome::Queued,
            Ok(_) => DeliveryOutcome::Injected,
            Err(_) => self.miss(id, "its mailbox is full"),
        }
    }

    /// Counts a message that a member does not get, so it learns about the gap.
    fn miss(&mut self, id: &MemberId, reason: &str) -> DeliveryOutcome {
        if let Ok((_, live)) = self.live(id) {
            live.missed = live.missed.saturating_add(1);
        }
        failed(reason)
    }

    /// Starts a turn of an idle member with everything in its mailbox, and with `message`.
    fn start_turn(
        &mut self,
        id: &MemberId,
        message: Option<&Arc<BusMessage>>,
        now_ms: u64,
    ) -> DeliveryOutcome {
        let Ok((record, live)) = self.live(id) else {
            return failed("it has ended");
        };
        let revived = record.state == MemberState::Parked;
        let unseen = live.mailbox.take_all().into_iter();
        let messages = unseen
            .map(|entry| entry.item.message)
            .chain(message.cloned())
            .collect();
        let missed = std::mem::take(&mut live.missed);
        live.turn = Some(Turn::new(Runner::Nobody));
        live.push_event(MemberEvent::Wake(WakeTurn {
            messages,
            missed,
            revived,
        }));
        self.set_state(id, MemberState::Working, None, now_ms);
        if revived {
            DeliveryOutcome::Revived
        } else {
            DeliveryOutcome::Woken
        }
    }

    /// Notes that the host or a wait needs a turn. The host takes over a turn that runs already.
    pub(in crate::channels) fn begin_turn(
        &mut self,
        id: &MemberId,
        runner: Runner,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let (_, live) = self.live(id)?;
        match &mut live.turn {
            Some(turn) if runner == Runner::Host => turn.runner = runner,
            Some(_) => {}
            None => {
                live.turn = Some(Turn::new(runner));
                // What came while the last turn ended belongs to this one.
                live.news.send_replace(());
                self.set_state(id, MemberState::Working, None, now_ms);
            }
        }
        Ok(())
    }

    /// The next thing that the host has to do. It belongs to the current turn, which the host runs
    /// from now on.
    pub(in crate::channels) fn take_event(
        &mut self,
        id: &MemberId,
    ) -> Result<Option<MemberEvent>, MeshError> {
        let address = MemberAddress::new(self.node, id.clone());
        let (_, live) = self.live(id)?;
        // While a turn ends, everything here waits for the next one.
        let Some(turn) = &mut live.turn else {
            return Ok(None);
        };
        let event = live.pending.pop_front();
        if event.is_some() {
            turn.runner = Runner::Host;
        }
        if let Some(MemberEvent::Wake(wake)) = &event {
            turn.take_questions(wake, &address);
        }
        Ok(event)
    }

    /// What a member still owes when it ends, also to those whose questions its host has not taken.
    pub(super) fn last_replies(
        &mut self,
        id: &MemberId,
        outcome: &TurnOutcome,
    ) -> Vec<AutomaticReply> {
        let address = MemberAddress::new(self.node, id.clone());
        let local_ancestors = self.local_ancestors(id);
        let Ok((_, live)) = self.live(id) else {
            return Vec::new();
        };
        let mut turn = live
            .turn
            .take()
            .unwrap_or_else(|| Turn::new(Runner::Nobody));
        for event in live.pending.drain(..) {
            if let MemberEvent::Wake(wake) = event {
                turn.take_questions(&wake, &address);
            }
        }
        if live.answers_automatically {
            let authority = MemberAuthority {
                credential: live.credential.clone(),
                local_ancestors,
            };
            owed_replies(turn, outcome, &authority)
        } else {
            Vec::new()
        }
    }

    /// Ends the turn that the host runs, and returns the answers that it owes. The member counts as
    /// working until [`Self::complete_turn`]. Returns `None` if the host runs no turn.
    pub(in crate::channels) fn finish_turn(
        &mut self,
        id: &MemberId,
        outcome: &TurnOutcome,
    ) -> Option<Vec<AutomaticReply>> {
        let local_ancestors = self.local_ancestors(id);
        let (_, live) = self.live(id).ok()?;
        let turn = live.turn.take_if(|turn| turn.runner == Runner::Host)?;
        Some(if live.answers_automatically {
            let authority = MemberAuthority {
                credential: live.credential.clone(),
                local_ancestors,
            };
            owed_replies(turn, outcome, &authority)
        } else {
            Vec::new()
        })
    }

    /// Notes that the answers of the last turn have been sent. If the host or a wait has begun
    /// another turn since then, that one goes on.
    pub(in crate::channels) fn complete_turn(&mut self, id: &MemberId, now_ms: u64) {
        if self.live(id).is_ok_and(|(_, live)| live.turn.is_none()) {
            self.end_turn(id, now_ms);
        }
    }

    /// Ends the turn that an idle member had only because it waited, unless it waits again.
    pub(in crate::channels) fn end_waiting_turn(&mut self, id: &MemberId, now_ms: u64) {
        let is_over = self.live(id).is_ok_and(|(_, live)| {
            let turn = live.turn.as_ref();
            live.wait.is_none() && turn.is_some_and(|turn| turn.runner == Runner::Wait)
        });
        if is_over {
            self.end_turn(id, now_ms);
        }
    }

    /// Ends a turn. A new one starts at once if the host has not taken everything, or if a message
    /// that asks for it arrived in between.
    fn end_turn(&mut self, id: &MemberId, now_ms: u64) {
        let Ok((record, live)) = self.live(id) else {
            return;
        };
        if matches!(record.state, MemberState::Idle | MemberState::Parked) {
            return;
        }
        live.wait = None;
        live.turn = None;
        if live.pending.is_empty() {
            self.set_state(id, MemberState::Idle, None, now_ms);
            if self.pays_for_queued_turn(id, now_ms) {
                self.start_turn(id, None, now_ms);
            }
        } else {
            live.turn = Some(Turn::new(Runner::Nobody));
            live.news.send_replace(());
            self.set_state(id, MemberState::Working, None, now_ms);
        }
        self.end_hanging_waits(now_ms);
    }

    /// Whether a message in the mailbox starts a turn now. One from this node is enough, or one
    /// from another node that may start one more.
    fn pays_for_queued_turn(&mut self, id: &MemberId, now_ms: u64) -> bool {
        let Ok((_, live)) = self.live(id) else {
            return false;
        };
        if !live.takes_turns {
            return false;
        }
        let waking = live.mailbox.entries().iter().map(|entry| &entry.item);
        let sources: Vec<_> = waking
            .filter(|unseen| unseen.wakes)
            .map(|unseen| unseen.wake_source)
            .collect();
        sources.contains(&None)
            || sources
                .iter()
                .flatten()
                .any(|node| self.spend_wake(node, now_ms))
    }
}

/// The answers that a turn owes at its end: one to everybody who started it with a question and has
/// not heard from the member since. A failed turn is always reported.
fn owed_replies(
    turn: Turn,
    outcome: &TurnOutcome,
    authority: &MemberAuthority,
) -> Vec<AutomaticReply> {
    let has_failed = matches!(outcome, TurnOutcome::Failed(_));
    let body = outcome.as_reply();
    let mut replies: Vec<AutomaticReply> = Vec::new();
    for question in turn.asked.into_iter().rev() {
        let message = &question.message;
        let place = match &message.to {
            Destination::Channel(channel) => Destination::Channel(channel.clone()),
            Destination::Member(_) => Destination::Member(message.from.clone()),
        };
        let is_answered = turn.answered.contains(&place) && !has_failed;
        let is_covered = replies.iter().any(|reply| {
            let covered = &reply.question.message;
            covered.from == message.from && covered.channel() == message.channel()
        });
        if !is_answered && !is_covered {
            replies.push(AutomaticReply {
                question,
                body: body.clone(),
                authority: authority.clone(),
            });
        }
    }
    replies.reverse();
    replies
}

/// Whether a message is for a member, and if so whether it asks for its attention.
///
/// A message from another node reaches only members of its channel. Its sender was allowed to write
/// to that channel, and not to anybody else.
fn attention(
    message: &BusMessage,
    origin: Origin,
    member: &MemberAddress,
    is_in: impl Fn(&ChannelName) -> bool,
) -> Option<bool> {
    let channel = match &message.to {
        Destination::Member(address) => return (address == member).then_some(true),
        Destination::Channel(channel) => channel,
    };
    let joined = is_in(channel);
    let called = message.mentions.iter().any(|mention| match mention {
        Mention::Everyone => joined,
        Mention::Name(name) => joined && same_name(name, &member.member),
        Mention::Member(address) => address == member,
        Mention::Channel(other) => is_in(other),
    });
    (joined || (called && origin == Origin::Local)).then_some(called)
}
