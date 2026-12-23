//! Messages: composing them, handing them to members, and the turns that they start.

use std::sync::Arc;

use oms_mesh_kernel::automatic_reply;

use super::{BusState, LocalMember, Origin, Unseen};
use crate::channels::handle::HostedEvent;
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

/// What the current turn of a member owes to others.
#[derive(Debug, Default)]
pub(super) struct Turn {
    /// What the turn was started with.
    asked: Vec<Question>,
    /// Where the member has sent something since the turn began.
    answered: Vec<Destination>,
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

/// A message that is complete, but not delivered yet.
#[derive(Debug)]
pub(in crate::channels) struct Composed {
    pub(in crate::channels) message: Arc<BusMessage>,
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
}

/// The output of a turn on its way back to whoever asked for it.
#[derive(Debug, Clone)]
pub(in crate::channels) struct AutomaticReply {
    question: Question,
    body: Body,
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
        from: &MemberId,
        outgoing: OutgoingMessage,
        now_ms: u64,
    ) -> Result<Composed, MeshError> {
        self.live(from)?;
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
                let address = self.resolve(&member)?;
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
        self.number(message, unreached)
    }

    /// Composes the automatic answer to a question. The kernel has chosen its flags, so that nobody
    /// answers it automatically.
    pub(in crate::channels) fn compose_reply(
        &mut self,
        from: &MemberId,
        reply: AutomaticReply,
        now_ms: u64,
    ) -> Result<Composed, MeshError> {
        let AutomaticReply { question, body } = reply;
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
            from: MemberAddress::new(self.node, from.clone()),
            to,
            body,
            reply_to: Some(question.message.id),
            flags: question.reply_flags,
            mentions,
            sent_at_ms: now_ms,
            channel_seq: None,
        };
        self.number(message, Vec::new())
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
        self.number(message, Vec::new())
    }

    /// Gives a channel message its number. Nothing changes until [`Self::commit`].
    fn number(
        &self,
        mut message: BusMessage,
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
            let can_come = other.live.is_some() && self.may_read(other, channel, now_ms).is_ok();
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
                let address = self.resolve(member).ok()?;
                let in_channel = self
                    .all_records()
                    .any(|record| record.address() == address && record.channels.contains(channel));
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

    /// Delivers a composed message to the members of this node.
    pub(in crate::channels) fn commit(
        &mut self,
        message: &Arc<BusMessage>,
        origin: Origin,
        now_ms: u64,
    ) -> Vec<DeliveryReceipt> {
        if let (Destination::Channel(name), Some(seq)) = (&message.to, message.channel_seq) {
            if let Some(channel) = self.channels.get_mut(name) {
                channel.append(message, seq);
            }
        }
        // A progress note says that the answer comes later, so the turn still owes it.
        if origin == Origin::Local && !message.flags.progress {
            if let Ok((_, live)) = self.live(&message.from.member) {
                if !live.turn.answered.contains(&message.to) {
                    live.turn.answered.push(message.to.clone());
                }
            }
        }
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
                        self.deliver(&id, message, wakes, origin, now_ms)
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

    fn deliver(
        &mut self,
        id: &MemberId,
        message: &Arc<BusMessage>,
        wakes: bool,
        origin: Origin,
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
            let received = wait.resolve.send(Ok(Arc::clone(message))).is_ok();
            self.set_state(id, MemberState::Working, None, now_ms);
            if received {
                return DeliveryOutcome::Injected;
            }
            // The caller of the wait gave up just now, so the message goes to the mailbox.
            return self.enqueue(id, message, wakes, false, origin);
        }
        if idle && wakes && live.takes_turns {
            return self.start_turn(id, Some((message, origin)), now_ms);
        }
        self.enqueue(id, message, wakes, idle, origin)
    }

    pub(super) fn enqueue(
        &mut self,
        id: &MemberId,
        message: &Arc<BusMessage>,
        wakes: bool,
        idle: bool,
        origin: Origin,
    ) -> DeliveryOutcome {
        let Ok((_, live)) = self.live(id) else {
            return failed("it has ended");
        };
        let unseen = Unseen {
            message: Arc::clone(message),
            wakes,
            wake_source: (wakes && origin == Origin::Remote).then_some(message.from.node),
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
        message: Option<(&Arc<BusMessage>, Origin)>,
        now_ms: u64,
    ) -> DeliveryOutcome {
        let queued_source = self
            .members
            .get(id)
            .and_then(|member| member.live.as_ref())
            .and_then(|live| {
                live.mailbox
                    .entries()
                    .iter()
                    .find_map(|entry| entry.item.wake_source)
            });
        let direct_source = message
            .and_then(|(message, origin)| (origin == Origin::Remote).then_some(message.from.node));
        if let Some(node) = queued_source.or(direct_source) {
            if !self.spend_wake(&node, now_ms) {
                return match message {
                    Some((message, origin)) if matches!(message.to, Destination::Channel(_)) => {
                        self.enqueue(id, message, false, true, origin)
                    }
                    _ => failed("your node has started too many turns here, try again later"),
                };
            }
        }
        let turn_id = match self.next_number() {
            Ok(turn_id) => turn_id,
            Err(error) => return failed(&error.to_string()),
        };
        let address = MemberAddress::new(self.node, id.clone());
        let Ok((record, live)) = self.live(id) else {
            return failed("it has ended");
        };
        let revived = record.state == MemberState::Parked;
        let Ok(permit) = live.events.try_reserve() else {
            return failed("its host takes no events");
        };
        let unseen = live.mailbox.take_all().into_iter();
        let messages: Vec<_> = unseen
            .map(|entry| entry.item.message)
            .chain(message.map(|(message, _)| Arc::clone(message)))
            .collect();
        live.turn = Turn {
            asked: messages
                .iter()
                .filter_map(|message| {
                    let reply_flags = automatic_reply(message.flags_for(&address), true)?.into();
                    Some(Question {
                        message: Arc::clone(message),
                        reply_flags,
                    })
                })
                .collect(),
            answered: Vec::new(),
        };
        live.turn_id = Some(turn_id);
        permit.send(HostedEvent {
            event: MemberEvent::Wake(WakeTurn {
                messages,
                missed: std::mem::take(&mut live.missed),
                revived,
            }),
            turn_id,
        });
        self.set_state(id, MemberState::Working, None, now_ms);
        if revived {
            DeliveryOutcome::Revived
        } else {
            DeliveryOutcome::Woken
        }
    }

    /// Notes that the host starts a turn by itself, for example for the input of a person.
    pub(in crate::channels) fn begin_turn(
        &mut self,
        id: &MemberId,
        now_ms: u64,
    ) -> Result<(bool, u64), MeshError> {
        let (record, live) = self.live(id)?;
        let was_idle = matches!(record.state, MemberState::Idle | MemberState::Parked);
        if !was_idle {
            let turn_id = live
                .turn_id
                .ok_or_else(|| MeshError::invalid("turn", format!("`{id}` has no active turn")))?;
            return Ok((false, turn_id));
        }
        let turn_id = self.next_number()?;
        let (_, live) = self.live(id)?;
        live.turn = Turn::default();
        live.turn_id = Some(turn_id);
        self.set_state(id, MemberState::Working, None, now_ms);
        Ok((true, turn_id))
    }

    /// The answers that a turn owes at its end: one to everybody who started it with a question and
    /// has not heard from the member since. A failed turn is always reported.
    pub(in crate::channels) fn owed_replies(
        &mut self,
        id: &MemberId,
        outcome: &TurnOutcome,
    ) -> Vec<AutomaticReply> {
        let Ok((_, live)) = self.live(id) else {
            return Vec::new();
        };
        let turn = std::mem::take(&mut live.turn);
        if !live.answers_automatically {
            return Vec::new();
        }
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
                });
            }
        }
        replies.reverse();
        replies
    }
    pub(in crate::channels) fn finish_turn(
        &mut self,
        id: &MemberId,
        generation: u64,
        turn_id: u64,
        outcome: &TurnOutcome,
    ) -> Vec<AutomaticReply> {
        let is_current = self
            .members
            .get(id)
            .and_then(|member| member.live.as_ref())
            .is_some_and(|live| live.generation == generation && live.turn_id == Some(turn_id));
        if !is_current {
            return Vec::new();
        }
        let owed = self.owed_replies(id, outcome);
        if let Ok((_, live)) = self.live(id) {
            live.turn_id = None;
        }
        owed
    }

    pub(in crate::channels) fn complete_turn(
        &mut self,
        id: &MemberId,
        generation: u64,
        now_ms: u64,
    ) {
        let is_finishing = self
            .members
            .get(id)
            .and_then(|member| member.live.as_ref())
            .is_some_and(|live| live.generation == generation && live.turn_id.is_none());
        if is_finishing {
            self.end_turn(id, now_ms);
        }
    }

    /// Ends a turn. A new one starts at once if a message that asks for it arrived in between.
    pub(in crate::channels) fn end_turn(&mut self, id: &MemberId, now_ms: u64) {
        let Ok((record, live)) = self.live(id) else {
            return;
        };
        if matches!(record.state, MemberState::Idle | MemberState::Parked) {
            return;
        }
        let asks_again =
            live.takes_turns && live.mailbox.entries().iter().any(|entry| entry.item.wakes);
        live.wait = None;
        live.turn_id = None;
        self.set_state(id, MemberState::Idle, None, now_ms);
        if asks_again {
            self.start_turn(id, None, now_ms);
        }
        self.end_hanging_waits(now_ms);
    }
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
