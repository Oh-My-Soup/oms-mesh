//! Channels: creating, joining, leaving, archiving and reading them.

use std::{collections::VecDeque, sync::Arc};

use oms_mesh_kernel::next_sequence;

use super::BusState;
use crate::{
    address::{ChannelName, MemberAddress, MemberId},
    caps::MeshCap,
    channels::{BusEvent, BusMessage, ChannelPage, MAX_PAGE, SCROLLBACK_CAPACITY},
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
        }
    }

    pub(super) fn next_seq(&self) -> Result<u64, MeshError> {
        next_sequence(self.last_seq).map_err(MeshError::Credential)
    }

    /// Adds a message whose number came from [`Self::next_seq`].
    pub(super) fn append(&mut self, message: &Arc<BusMessage>, seq: u64) {
        self.last_seq = seq;
        if self.scrollback.len() >= SCROLLBACK_CAPACITY {
            self.scrollback.pop_front();
        }
        self.scrollback.push_back(Arc::clone(message));
    }
}

impl BusState {
    /// A channel that takes new messages and members.
    pub(super) fn open_channel(&mut self, name: &ChannelName) -> Result<&mut Channel, MeshError> {
        let channel = self
            .channels
            .get_mut(name)
            .ok_or_else(|| MeshError::not_found("channel", name))?;
        if channel.record.archived {
            return Err(MeshError::Archived(name.clone()));
        }
        Ok(channel)
    }

    pub(in crate::channels) fn channel_records(&self) -> Vec<ChannelRecord> {
        self.channels
            .values()
            .map(|channel| channel.record.clone())
            .collect()
    }

    /// Checks a channel creation without changing memory, so it can be stored first.
    pub(in crate::channels) fn plan_channel(
        &self,
        by: &MemberId,
        name: ChannelName,
        topic: Label,
        now_ms: u64,
    ) -> Result<(ChannelRecord, Vec<ChannelName>), MeshError> {
        if self.channels.contains_key(&name) {
            return Err(MeshError::AlreadyExists {
                what: "channel",
                name: name.to_string(),
            });
        }
        let member = self
            .members
            .get(by)
            .filter(|member| member.live.is_some())
            .ok_or_else(|| MeshError::NotRunning(by.to_string()))?;
        if member.record.channels.len() >= MAX_CHANNELS_PER_MEMBER {
            return Err(MeshError::LimitReached {
                what: "channels of one member",
                limit: MAX_CHANNELS_PER_MEMBER,
            });
        }
        let forgotten = if self.channels.len() >= MAX_CHANNELS {
            let records = self.channels.values().map(|channel| &channel.record);
            vec![
                ChannelRecord::oldest_archived(records).ok_or(MeshError::LimitReached {
                    what: "channels",
                    limit: MAX_CHANNELS,
                })?,
            ]
        } else {
            Vec::new()
        };
        let created_by = MemberAddress::new(self.node, by.clone());
        let record = Channel::new(name, topic, created_by, now_ms).record;
        Ok((record, forgotten))
    }

    /// Applies a channel creation that has already been stored. Nothing here can fail.
    pub(in crate::channels) fn apply_channel(
        &mut self,
        by: &MemberId,
        record: ChannelRecord,
        forgotten: &[ChannelName],
        now_ms: u64,
    ) {
        for name in forgotten {
            self.channels.remove(name);
            self.emit(BusEvent::ChannelGone(name.clone()));
        }
        self.restore_channel(record.clone(), 0, Vec::new());
        self.emit(BusEvent::Channel(record.clone()));
        if let Some(member) = self
            .members
            .get_mut(by)
            .filter(|member| member.live.is_some())
        {
            member.record.channels.insert(record.name);
            member.record.updated_at_ms = now_ms;
            self.note_change(by);
        }
    }

    /// Forgets archived channels until there is room for one more.
    fn make_room_for_channel(&mut self) -> Result<(), MeshError> {
        while self.channels.len() >= MAX_CHANNELS {
            let records = self.channels.values().map(|channel| &channel.record);
            let oldest =
                ChannelRecord::oldest_archived(records).ok_or(MeshError::LimitReached {
                    what: "channels",
                    limit: MAX_CHANNELS,
                })?;
            self.channels.remove(&oldest);
            self.emit(BusEvent::ChannelGone(oldest.clone()));
            self.forgotten_channels.push(oldest);
        }
        Ok(())
    }

    /// The channels that were forgotten since the last call. The transcript has to forget them too.
    pub(in crate::channels) fn take_forgotten_channels(&mut self) -> Vec<ChannelName> {
        std::mem::take(&mut self.forgotten_channels)
    }

    /// Puts a channel back as it was when the program ended.
    pub(in crate::channels) fn restore_channel(
        &mut self,
        record: ChannelRecord,
        last_seq: u64,
        messages: Vec<Arc<BusMessage>>,
    ) {
        self.channels.insert(
            record.name.clone(),
            Channel {
                record,
                last_seq,
                scrollback: messages.into(),
            },
        );
    }

    /// Takes over a channel from another node. A channel that exists here keeps its topic, but is
    /// archived once anybody has archived it. Returns the channel if there is anything new.
    pub(in crate::channels) fn adopt_channel(
        &mut self,
        record: ChannelRecord,
        now_ms: u64,
    ) -> Result<Option<ChannelRecord>, MeshError> {
        if let Some(known) = self.channels.get(&record.name) {
            let is_news =
                record.archived && !known.record.archived && record.name != ChannelName::main();
            return is_news
                .then(|| self.close_channel(&record.name, now_ms))
                .transpose();
        }
        // One that takes no messages is not worth the loss of another one.
        if record.archived && self.channels.len() >= MAX_CHANNELS {
            return Ok(None);
        }
        self.make_room_for_channel()?;
        self.restore_channel(record.clone(), 0, Vec::new());
        self.emit(BusEvent::Channel(record.clone()));
        Ok(Some(record))
    }

    /// Fails if a member cannot join one more channel.
    fn may_join_another(&mut self, member: &MemberId) -> Result<(), MeshError> {
        let (record, _) = self.live(member)?;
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
        let (record, _) = self.live(member)?;
        record.channels.insert(name.clone());
        record.updated_at_ms = now_ms;
        self.note_change(member);
        Ok(true)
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

    pub(in crate::channels) fn set_topic(
        &mut self,
        name: &ChannelName,
        topic: Label,
    ) -> Result<ChannelRecord, MeshError> {
        let channel = self.open_channel(name)?;
        channel.record.topic = topic;
        let record = channel.record.clone();
        self.emit(BusEvent::Channel(record.clone()));
        Ok(record)
    }

    /// Closes a channel for new messages. Only its creator may do this, or somebody who may change
    /// the policy.
    pub(in crate::channels) fn archive(
        &mut self,
        name: &ChannelName,
        by: &MemberAddress,
        caps: MeshCap,
        now_ms: u64,
    ) -> Result<ChannelRecord, MeshError> {
        if *name == ChannelName::main() {
            return Err(MeshError::invalid(
                "channel",
                format!("{name} cannot be archived"),
            ));
        }
        let channel = self.open_channel(name)?;
        if channel.record.created_by != *by && !caps.contains(MeshCap::ADMIN_POLICY) {
            return Err(MeshError::MissingCapability {
                member: by.to_string(),
                capability: MeshCap::ADMIN_POLICY.to_string(),
            });
        }
        self.close_channel(name, now_ms)
    }

    /// Takes no new messages from now on. Nobody stays in the channel, so that it does not count for
    /// its members any more, and nobody waits for it.
    fn close_channel(
        &mut self,
        name: &ChannelName,
        now_ms: u64,
    ) -> Result<ChannelRecord, MeshError> {
        let channel = self.open_channel(name)?;
        channel.record.archived = true;
        let record = channel.record.clone();
        self.emit(BusEvent::Channel(record.clone()));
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
        Ok(record)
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
