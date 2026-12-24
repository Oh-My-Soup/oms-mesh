//! The one record of a member, whether it runs in this process or on another node.

use std::{collections::BTreeSet, fmt};

use serde::{Deserialize, Serialize};

use crate::{
    address::{ChannelName, MemberAddress, MemberId, ServiceName},
    caps::MeshCap,
    identity::NodeId,
    text::Label,
};

/// Most members that a node can have, including those that have stopped.
pub const MAX_MEMBERS_PER_NODE: usize = 256;
/// Most channels that a node keeps. An archived one makes room for a new one if necessary.
pub const MAX_CHANNELS: usize = 512;
/// Most channels that one member can join. A frame can hold all members of a node because of this.
pub const MAX_CHANNELS_PER_MEMBER: usize = 32;
/// Most services that a node can offer.
pub const MAX_SERVICES_PER_NODE: usize = 128;

/// What a member is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberState {
    /// It runs a turn. Messages reach it at its next step, without interrupting it.
    Working,
    /// It runs a turn and waits for a message in it.
    Waiting,
    /// It has no turn. A message that asks it something starts one.
    Idle,
    /// Like `Idle`, but its session is unloaded and has to be loaded first.
    Parked,
    /// It has ended by itself. Nothing starts it again.
    Stopped,
    /// Somebody ended it.
    Killed,
}

impl MemberState {
    /// Whether the member has a turn that is not waiting.
    pub const fn is_running(self) -> bool {
        matches!(self, Self::Working)
    }

    pub const fn has_ended(self) -> bool {
        matches!(self, Self::Stopped | Self::Killed)
    }
}

impl fmt::Display for MemberState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Working => "working",
            Self::Waiting => "waiting",
            Self::Idle => "idle",
            Self::Parked => "parked",
            Self::Stopped => "stopped",
            Self::Killed => "killed",
        })
    }
}

/// Whose message can end the wait of a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitTarget {
    Anyone,
    Member(MemberAddress),
    /// Something other than a member, such as a job, ends the wait too. Also stands for a member
    /// that the reader of the record must not know about.
    Independent,
}

/// A member of the swarm. The same record describes a subagent in this process and a worker on
/// another machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberRecord {
    pub member_id: MemberId,
    pub node_id: NodeId,
    pub role: Label,
    pub model: Option<Label>,
    pub state: MemberState,
    pub channels: BTreeSet<ChannelName>,
    pub capabilities: MeshCap,
    /// Set exactly while the state is `Waiting`.
    pub waiting_for: Option<WaitTarget>,
    /// The member that started this one.
    pub spawned_by: Option<MemberAddress>,
    pub updated_at_ms: u64,
}

impl MemberRecord {
    pub fn address(&self) -> MemberAddress {
        MemberAddress::new(self.node_id, self.member_id.clone())
    }

    /// The record as somebody may see it who does not know all members and channels.
    pub(crate) fn shown_to(
        &self,
        knows: impl Fn(&MemberAddress) -> bool,
        uses: impl Fn(&ChannelName) -> bool,
    ) -> Self {
        let is_waiting_for_stranger =
            matches!(&self.waiting_for, Some(WaitTarget::Member(member)) if !knows(member));
        Self {
            channels: self
                .channels
                .iter()
                .filter(|channel| uses(channel))
                .cloned()
                .collect(),
            waiting_for: if is_waiting_for_stranger {
                Some(WaitTarget::Independent)
            } else {
                self.waiting_for.clone()
            },
            spawned_by: self.spawned_by.clone().filter(knows),
            ..self.clone()
        }
    }
}

/// A channel, without its messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelRecord {
    pub name: ChannelName,
    pub topic: Label,
    pub created_by: MemberAddress,
    pub created_at_ms: u64,
    /// An archived channel can be read, but takes no new messages.
    pub archived: bool,
}

impl ChannelRecord {
    /// The archived channel that was created first. It is the one to forget if there are too many.
    pub(crate) fn oldest_archived<'a>(
        channels: impl Iterator<Item = &'a Self>,
    ) -> Option<ChannelName> {
        channels
            .filter(|channel| channel.archived)
            .min_by_key(|channel| channel.created_at_ms)
            .map(|channel| channel.name.clone())
    }
}

/// A service that a node offers to others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRecord {
    pub name: ServiceName,
    pub node: NodeId,
    pub description: Label,
}
