//! Channels: creating, configuring, joining, leaving and reading them.

use serde::Serialize;

use super::{ChannelBus, Publishing, RelayTicket};
use crate::{
    address::{ChannelName, MemberId},
    caps::MeshCap,
    channels::{
        ChannelPage, MAX_PAGE, RemoteDelivery,
        state::{BusState, ChannelPlan, MemberAuthority, MemberKey},
    },
    error::MeshError,
    policy::Target,
    protocol::{ChannelEvent, EnvelopeBody, EnvelopeTarget},
    roster::ChannelRecord,
    runtime::blocking,
    text::Label,
};

/// A change of a channel, and whether other nodes know it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelChange {
    pub channel: ChannelRecord,
    pub remote: RemoteDelivery,
}

/// A channel that has changed on this node.
pub(super) struct Changed {
    channel: ChannelRecord,
    /// Set if a member of this node has changed it.
    relayed: Option<Result<RelayTicket, MeshError>>,
}

impl ChannelBus {
    pub fn channels(&self) -> Vec<ChannelRecord> {
        self.with_state(|state, _| state.channel_records())
    }

    /// Creates a channel. Its creator joins it.
    pub async fn create_channel(
        &self,
        by: &MemberId,
        name: ChannelName,
        topic: Label,
    ) -> Result<ChannelChange, MeshError> {
        let event = ChannelEvent::Create {
            topic: topic.clone(),
            created_by: self.address(by),
        };
        let target = name.clone();
        self.change_own_channel(by, &target, event, |state, by, now_ms| {
            state.plan_creation(by, name, topic, now_ms)
        })
        .await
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
        self.change_own_channel(by, name, event, |state, _, _| state.plan_topic(name, topic))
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
        self.change_own_channel(by, name, ChannelEvent::Archive, |state, by, now_ms| {
            let caps = match state.check(&by.id, &Target::Policy, MeshCap::ADMIN_POLICY, now_ms) {
                Ok(()) => MeshCap::ADMIN_POLICY,
                Err(_) => MeshCap::NONE,
            };
            state.plan_archive(name, &address, caps)
        })
        .await
    }

    /// Changes a channel for a member of this node, and tells the others.
    async fn change_own_channel(
        &self,
        by: &MemberId,
        name: &ChannelName,
        event: ChannelEvent,
        plan: impl FnOnce(&BusState, &MemberKey, u64) -> Result<ChannelPlan, MeshError>,
    ) -> Result<ChannelChange, MeshError> {
        let by = self.key(by)?;
        self.check_as(&by, &Target::Channel(name.clone()), MeshCap::SEND_A2A)
            .await?;
        let publishing = self.publishing().await?;
        let (plan, authority) = self.with_member(&by, |state, now_ms| {
            let authority = state.authority_of(&by)?;
            let plan = plan(state, &by, now_ms)?;
            Ok((plan, authority))
        })?;
        let changed = self.change_channel(publishing, plan, Some((by, authority, event)));
        let Changed { channel, relayed } = changed.await?;
        let remote = match relayed {
            None | Some(Err(MeshError::NotConnected)) => RemoteDelivery::None,
            Some(Err(error)) => RemoteDelivery::failed(&error),
            Some(Ok(ticket)) => match ticket.outcome().await {
                Ok(_) => RemoteDelivery::Relayed,
                Err(error) => RemoteDelivery::failed(&error),
            },
        };
        Ok(ChannelChange { channel, remote })
    }

    /// Stores a change of a channel, makes it and tells other nodes, in this order. `publishing`
    /// has to be held since before the plan, so nobody can change anything in between. This is done
    /// completely or not at all, also if the caller gives up.
    ///
    /// `news` is what other nodes hear, and from whom.
    pub(super) async fn change_channel(
        &self,
        publishing: Publishing,
        plan: ChannelPlan,
        news: Option<(MemberKey, MemberAuthority, ChannelEvent)>,
    ) -> Result<Changed, MeshError> {
        let is_stored = publishing.transcript.is_some();
        let bus = self.clone();
        let change = move || bus.make_change(publishing, plan, news);
        if is_stored {
            blocking(change).await
        } else {
            change()
        }
    }

    fn make_change(
        &self,
        mut publishing: Publishing,
        plan: ChannelPlan,
        news: Option<(MemberKey, MemberAuthority, ChannelEvent)>,
    ) -> Result<Changed, MeshError> {
        if let Some(transcript) = publishing.transcript.as_mut() {
            transcript.save_channel(&plan.record, &plan.forgotten)?;
        }
        let channel = plan.record.clone();
        self.with_state(|state, now_ms| state.apply_channel(plan, now_ms));
        let relayed = news.map(|(from, authority, event)| {
            let target = EnvelopeTarget::Channel(channel.name.clone());
            self.relay(&from, authority, target, EnvelopeBody::ChannelEvent(event))
        });
        Ok(Changed { channel, relayed })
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
        let publishing = self.publishing().await?;
        if publishing.transcript.is_none() {
            return Ok(page);
        }
        let limit = limit.clamp(1, MAX_PAGE);
        blocking(move || {
            let messages = match publishing.transcript.as_ref() {
                Some(transcript) => transcript.page(&page.channel.name, since, limit)?,
                None => Vec::new(),
            };
            Ok(ChannelPage { messages, ..page })
        })
        .await
    }
}
