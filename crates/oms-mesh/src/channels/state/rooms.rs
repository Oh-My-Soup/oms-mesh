//! Channels: creating, joining, leaving, archiving and reading them.

use std::{collections::VecDeque, sync::Arc};

use oms_mesh_kernel::next_sequence;

use super::{BusState, MemberKey};
use crate::{
    address::{ChannelName, MemberAddress, MemberId},
    caps::MeshCap,
    channels::{
        BusEvent, BusMessage, ChannelPage, MAX_PAGE, SCROLLBACK_BYTES, SCROLLBACK_CAPACITY,
    },
    error::MeshError,
    roster::{ChannelRecord, MAX_CHANNELS, MAX_CHANNELS_PER_MEMBER},
    text::Label,
};

/// A channel with its latest messages.
#[derive(Debug)]
pub(super) struct Channel {
    pub(super) record: ChannelRecord,
    last_seq: u64,
    scrollback: VecDeque<Arc<BusMessage>>,
    /// The memory that `scrollback` needs.
    bytes: usize,
}

/// A change of a channel that is checked, but neither stored nor made. Nothing else may change a
/// channel until it is made.
#[derive(Debug)]
pub(in crate::channels) struct ChannelPlan {
    /// The channel as it will be.
    pub(in crate::channels) record: ChannelRecord,
    /// Archived channels that make room for it.
    pub(in crate::channels) forgotten: Vec<ChannelName>,
    /// The member that creates the channel, and so joins it.
    creator: Option<MemberKey>,
}

impl ChannelPlan {
    fn update(record: ChannelRecord) -> Self {
        Self {
            record,
            forgotten: Vec::new(),
            creator: None,
        }
    }
}

/// About how much memory a message needs.
fn memory_of(message: &BusMessage) -> usize {
    size_of_val(message)
        .saturating_add(message.body.as_str().len())
        .saturating_add(size_of_val(message.mentions.as_slice()))
}

impl Channel {
    pub(super) fn new(
        name: ChannelName,
        topic: Label,
        created_by: MemberAddress,
        created_at_ms: u64,
    ) -> Self {
        Self {
            record: ChannelRecord {
                name,
                topic,
                created_by,
                created_at_ms,
                archived: false,
            },
            last_seq: 0,
            scrollback: VecDeque::new(),
            bytes: 0,
        }
    }

    pub(super) fn next_seq(&self) -> Result<u64, MeshError> {
        next_sequence(self.last_seq).map_err(MeshError::Credential)
    }

    /// Adds a message whose number came from [`Self::next_seq`].
    fn append(&mut self, message: &Arc<BusMessage>, seq: u64) {
        self.last_seq = seq;
        if self.scrollback.len() >= SCROLLBACK_CAPACITY {
            self.forget_oldest_message();
        }
        self.scrollback.push_back(Arc::clone(message));
        self.bytes = self.bytes.saturating_add(memory_of(message));
    }

    /// Makes room in memory. Returns `false` if there is no message.
    fn forget_oldest_message(&mut self) -> bool {
        let Some(message) = self.scrollback.pop_front() else {
            return false;
        };
        self.bytes = self.bytes.saturating_sub(memory_of(&message));
        true
    }
}

impl BusState {
    /// A channel that takes new messages and members.
    pub(super) fn open_channel(&self, name: &ChannelName) -> Result<&ChannelRecord, MeshError> {
        let channel = self
            .channels
            .get(name)
            .ok_or_else(|| MeshError::not_found("channel", name))?;
        if channel.record.archived {
            return Err(MeshError::Archived(name.clone()));
        }
        Ok(&channel.record)
    }

    /// Adds a message whose number came from [`Channel::next_seq`].
    pub(super) fn append(&mut self, name: &ChannelName, message: &Arc<BusMessage>, seq: u64) {
        if let Some(channel) = self.channels.get_mut(name) {
            channel.append(message, seq);
        }
        self.limit_scrollback();
    }

    /// The memory that the messages of all channels need.
    fn scrollback_bytes(&self) -> usize {
        self.channels
            .values()
            .fold(0, |sum: usize, channel| sum.saturating_add(channel.bytes))
    }

    /// Forgets messages until the rest fits into memory. Channels that need little keep theirs.
    fn limit_scrollback(&mut self) {
        while self.scrollback_bytes() > SCROLLBACK_BYTES {
            let largest = self
                .channels
                .values_mut()
                .max_by_key(|channel| channel.bytes);
            if !largest.is_some_and(Channel::forget_oldest_message) {
                break;
            }
        }
    }

    pub(in crate::channels) fn channel_records(&self) -> Vec<ChannelRecord> {
        self.channels
            .values()
            .map(|channel| channel.record.clone())
            .collect()
    }

    /// Plans a new channel of a member of this node.
    pub(in crate::channels) fn plan_creation(
        &self,
        by: &MemberKey,
        name: ChannelName,
        topic: Label,
        now_ms: u64,
    ) -> Result<ChannelPlan, MeshError> {
        if self.channels.contains_key(&name) {
            return Err(MeshError::AlreadyExists {
                what: "channel",
                name: name.to_string(),
            });
        }
        self.may_join_another(&by.id)?;
        let created_by = MemberAddress::new(self.node, by.id.clone());
        Ok(ChannelPlan {
            record: Channel::new(name, topic, created_by, now_ms).record,
            forgotten: self.room_for_channel()?,
            creator: Some(by.clone()),
        })
    }

    /// The archived channel that has to go before there can be one more, if there are too many.
    fn room_for_channel(&self) -> Result<Vec<ChannelName>, MeshError> {
        if self.channels.len() < MAX_CHANNELS {
            return Ok(Vec::new());
        }
        let records = self.channels.values().map(|channel| &channel.record);
        let oldest = ChannelRecord::oldest_archived(records).ok_or(MeshError::LimitReached {
            what: "channels",
            limit: MAX_CHANNELS,
        })?;
        Ok(vec![oldest])
    }

    /// Makes a change that is stored. Nothing here can fail.
    pub(in crate::channels) fn apply_channel(&mut self, plan: ChannelPlan, now_ms: u64) {
        let ChannelPlan {
            record,
            forgotten,
            creator,
        } = plan;
        for name in forgotten {
            self.channels.remove(&name);
            self.emit(BusEvent::ChannelGone(name));
        }
        if let Some(channel) = self.channels.get_mut(&record.name) {
            channel.record = record.clone();
        } else {
            self.restore_channel(record.clone(), 0, Vec::new());
        }
        self.emit(BusEvent::Channel(record.clone()));
        if record.archived {
            self.empty_channel(&record.name, now_ms);
        }
        if let Some(creator) = creator.filter(|creator| self.is_current(creator)) {
            // It may have joined others while the channel was stored, and then it has no room left.
            if self.may_join_another(&creator.id).is_ok() {
                self.add_to_channel(&creator.id, record.name, now_ms);
            }
        }
    }

    /// Puts a channel back as it was when the program ended.
    pub(in crate::channels) fn restore_channel(
        &mut self,
        record: ChannelRecord,
        last_seq: u64,
        messages: Vec<Arc<BusMessage>>,
    ) {
        let bytes = messages.iter().fold(0, |sum: usize, message| {
            sum.saturating_add(memory_of(message))
        });
        self.channels.insert(
            record.name.clone(),
            Channel {
                record,
                last_seq,
                scrollback: messages.into(),
                bytes,
            },
        );
        self.limit_scrollback();
    }

    /// Plans to take over a channel from another node. A channel that exists here keeps its topic,
    /// but is archived once anybody has archived it. Returns `None` if there is nothing new.
    pub(in crate::channels) fn plan_adoption(
        &self,
        record: ChannelRecord,
    ) -> Result<Option<ChannelPlan>, MeshError> {
        if let Some(known) = self.channels.get(&record.name) {
            let is_news =
                record.archived && !known.record.archived && record.name != ChannelName::main();
            return Ok(is_news.then(|| {
                ChannelPlan::update(ChannelRecord {
                    archived: true,
                    ..known.record.clone()
                })
            }));
        }
        // One that takes no messages is not worth the loss of another one.
        if record.archived && self.channels.len() >= MAX_CHANNELS {
            return Ok(None);
        }
        Ok(Some(ChannelPlan {
            record,
            forgotten: self.room_for_channel()?,
            creator: None,
        }))
    }

    /// Fails if a member cannot join one more channel.
    fn may_join_another(&self, member: &MemberId) -> Result<(), MeshError> {
        let record = self.record(member)?;
        if record.channels.len() >= MAX_CHANNELS_PER_MEMBER {
            return Err(MeshError::LimitReached {
                what: "channels of one member",
                limit: MAX_CHANNELS_PER_MEMBER,
            });
        }
        Ok(())
    }

    pub(in crate::channels) fn join(
        &mut self,
        member: &MemberId,
        name: &ChannelName,
        now_ms: u64,
    ) -> Result<bool, MeshError> {
        self.open_channel(name)?;
        let (record, _) = self.live(member)?;
        if record.channels.contains(name) {
            return Ok(false);
        }
        self.may_join_another(member)?;
        self.add_to_channel(member, name.clone(), now_ms);
        Ok(true)
    }

    fn add_to_channel(&mut self, id: &MemberId, name: ChannelName, now_ms: u64) {
        if let Some(member) = self.members.get_mut(id) {
            member.record.channels.insert(name);
            member.record.updated_at_ms = now_ms;
            self.note_change(id);
        }
    }

    pub(in crate::channels) fn part(
        &mut self,
        member: &MemberId,
        name: &ChannelName,
        now_ms: u64,
    ) -> Result<bool, MeshError> {
        let (record, _) = self.live(member)?;
        let left = record.channels.remove(name);
        if left {
            record.updated_at_ms = now_ms;
            self.note_change(member);
        }
        Ok(left)
    }

    pub(in crate::channels) fn plan_topic(
        &self,
        name: &ChannelName,
        topic: Label,
    ) -> Result<ChannelPlan, MeshError> {
        let record = self.open_channel(name)?.clone();
        Ok(ChannelPlan::update(ChannelRecord { topic, ..record }))
    }

    /// Plans to close a channel for new messages. Only its creator may do this, or somebody who may
    /// change the policy.
    pub(in crate::channels) fn plan_archive(
        &self,
        name: &ChannelName,
        by: &MemberAddress,
        caps: MeshCap,
    ) -> Result<ChannelPlan, MeshError> {
        if *name == ChannelName::main() {
            return Err(MeshError::invalid(
                "channel",
                format!("{name} cannot be archived"),
            ));
        }
        let record = self.open_channel(name)?;
        if record.created_by != *by && !caps.contains(MeshCap::ADMIN_POLICY) {
            return Err(MeshError::MissingCapability {
                member: by.to_string(),
                capability: MeshCap::ADMIN_POLICY.to_string(),
            });
        }
        Ok(ChannelPlan::update(ChannelRecord {
            archived: true,
            ..record.clone()
        }))
    }

    /// Nobody stays in an archived channel, so that it does not count for its members any more, and
    /// nobody waits for it.
    fn empty_channel(&mut self, name: &ChannelName, now_ms: u64) {
        let mut left = Vec::new();
        for (id, member) in &mut self.members {
            if member.record.channels.remove(name) {
                member.record.updated_at_ms = now_ms;
                let waits_here = member
                    .live
                    .as_ref()
                    .and_then(|live| live.wait.as_ref())
                    .is_some_and(|wait| wait.request.channel.as_ref() == Some(name));
                left.push((id.clone(), waits_here));
            }
        }
        for (id, waits_here) in left {
            self.note_change(&id);
            if waits_here {
                self.refuse_wait(&id, MeshError::Archived(name.clone()), now_ms);
            }
        }
    }

    /// The messages after number `since`, or the latest ones. Archived channels can be read too.
    pub(in crate::channels) fn read_channel(
        &self,
        name: &ChannelName,
        since: Option<u64>,
        limit: usize,
    ) -> Result<ChannelPage, MeshError> {
        let channel = self
            .channels
            .get(name)
            .ok_or_else(|| MeshError::not_found("channel", name))?;
        let limit = limit.clamp(1, MAX_PAGE);
        let messages = if let Some(seq) = since {
            let newer = channel
                .scrollback
                .iter()
                .filter(|message| message.channel_seq > Some(seq));
            newer.take(limit).cloned().collect()
        } else {
            let skipped = channel.scrollback.len().saturating_sub(limit);
            channel.scrollback.iter().skip(skipped).cloned().collect()
        };
        Ok(ChannelPage {
            channel: channel.record.clone(),
            messages,
            last_seq: channel.last_seq,
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::broadcast;

    use super::*;
    use crate::{
        channels::{Destination, MessageId},
        identity::MeshIdentity,
        protocol::MessageFlags,
        text::MAX_MESSAGE_BYTES,
    };

    #[test]
    fn large_messages_push_out_each_other_and_not_the_small_ones() {
        let node = MeshIdentity::from_secret_bytes(&[1; 32]).node_id();
        let author = MemberAddress::new(node, MemberId::main());
        let mut state = BusState::new(node, 1, 0, broadcast::channel(1).0);
        let [quiet, loud @ ..] =
            ["#quiet", "#a", "#b", "#c", "#d"].map(|name| name.parse::<ChannelName>().unwrap());
        for name in [&quiet].into_iter().chain(&loud) {
            let channel = Channel::new(name.clone(), Label::default(), author.clone(), 0);
            state.restore_channel(channel.record, 0, Vec::new());
        }
        let message = |to: &ChannelName, text: &str| {
            Arc::new(BusMessage {
                id: MessageId::new(&node, 1, 1),
                from: author.clone(),
                to: Destination::Channel(to.clone()),
                body: text.parse().unwrap(),
                reply_to: None,
                flags: MessageFlags::default(),
                mentions: Vec::new(),
                sent_at_ms: 0,
                channel_seq: None,
            })
        };
        state.append(&quiet, &message(&quiet, "hello"), 1);
        let large = message(&quiet, &"x".repeat(MAX_MESSAGE_BYTES));
        let count = 400;
        for seq in 1..=count {
            for name in &loud {
                state.append(name, &large, seq);
            }
        }
        assert!(state.scrollback_bytes() <= SCROLLBACK_BYTES);
        assert_eq!(state.channels[&quiet].scrollback.len(), 1);
        let kept = loud.map(|name| {
            let channel = &state.channels[&name];
            assert_eq!(channel.last_seq, count, "{name}");
            channel.scrollback.len()
        });
        assert!(kept.iter().all(|kept| *kept > 200), "{kept:?}");
    }
}
