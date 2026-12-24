//! Messages, where they go, and what became of them.

use std::{fmt, str::FromStr, sync::Arc, time::Duration};

use oms_mesh_kernel::FrameFlags;
use serde::{Deserialize, Serialize};

use crate::{
    address::{ChannelName, MemberAddress, MemberId, Recipient, printable, serde_as_text},
    error::MeshError,
    identity::NodeId,
    protocol::MessageFlags,
    roster::{ChannelRecord, MemberRecord, WaitTarget},
    text::Body,
};

/// Identifies a message in the whole mesh.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId {
    /// The beginning of the ID of the node that sent it.
    node: [u8; 6],
    session: u64,
    seq: u64,
}

impl MessageId {
    pub(crate) fn new(node: &NodeId, session: u64, seq: u64) -> Self {
        let [first, second, third, fourth, fifth, sixth, ..] = node.principal().0;
        Self {
            node: [first, second, third, fourth, fifth, sixth],
            session,
            seq,
        }
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}-{:x}-{}",
            hex::encode(self.node),
            self.session,
            self.seq
        )
    }
}

impl fmt::Debug for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for MessageId {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        let parse = || {
            let mut parts = text.split('-');
            let mut node = [0; 6];
            hex::decode_to_slice(parts.next()?, &mut node).ok()?;
            let session = u64::from_str_radix(parts.next()?, 16).ok()?;
            let seq = parts.next()?.parse().ok()?;
            parts
                .next()
                .is_none()
                .then_some(Self { node, session, seq })
        };
        parse().ok_or_else(|| MeshError::invalid("message ID", format!("`{}`", printable(text))))
    }
}

serde_as_text!(MessageId);

/// Whom a message in a channel wakes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mention {
    /// `@all`: everybody in the channel.
    Everyone,
    /// `@Scout`: members of the channel with this name, on any node.
    Name(MemberId),
    /// `@laptop/Scout`: exactly this member.
    Member(MemberAddress),
    /// `@#ops`: everybody in another channel.
    Channel(ChannelName),
}

/// Where a message goes, with all names resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Destination {
    Channel(ChannelName),
    Member(MemberAddress),
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Channel(channel) => channel.fmt(f),
            Self::Member(member) => member.fmt(f),
        }
    }
}

/// A message as every member sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusMessage {
    pub id: MessageId,
    pub from: MemberAddress,
    pub to: Destination,
    pub body: Body,
    pub reply_to: Option<MessageId>,
    pub flags: MessageFlags,
    pub mentions: Vec<Mention>,
    pub sent_at_ms: u64,
    /// The number of the message in its channel. Each node counts for itself.
    pub channel_seq: Option<u64>,
}

impl BusMessage {
    pub fn channel(&self) -> Option<&ChannelName> {
        match &self.to {
            Destination::Channel(channel) => Some(channel),
            Destination::Member(_) => None,
        }
    }

    /// Whether the message is for this member in particular, and not only for a channel.
    pub fn addresses(&self, member: &MemberAddress) -> bool {
        match &self.to {
            Destination::Member(address) => address == member,
            Destination::Channel(_) => self.mentions.iter().any(|mention| match mention {
                Mention::Name(name) => same_name(name, &member.member),
                Mention::Member(address) => address == member,
                Mention::Everyone | Mention::Channel(_) => false,
            }),
        }
    }

    /// The flags as they apply to one recipient. A message that does not address it in particular
    /// is a broadcast to it, so it owes no answer.
    pub(super) fn flags_for(&self, member: &MemberAddress) -> FrameFlags {
        FrameFlags {
            broadcast: self.flags.broadcast || !self.addresses(member),
            wake_relay: self.flags.wake_relay,
            progress: self.flags.progress,
        }
    }
}

impl From<FrameFlags> for MessageFlags {
    fn from(flags: FrameFlags) -> Self {
        let FrameFlags {
            broadcast,
            wake_relay,
            progress,
        } = flags;
        Self {
            broadcast,
            wake_relay,
            progress,
        }
    }
}

/// Mentions ignore upper and lower case, as people do.
pub(crate) fn same_name(left: &MemberId, right: &MemberId) -> bool {
    left.as_str().eq_ignore_ascii_case(right.as_str())
}

/// A message that a member wants to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    pub to: Recipient,
    pub body: Body,
    pub reply_to: Option<MessageId>,
    /// Says that the real answer comes later. Such a message wakes nobody and ends no wait.
    pub progress: bool,
}

impl OutgoingMessage {
    pub fn new(to: Recipient, body: Body) -> Self {
        Self {
            to,
            body,
            reply_to: None,
            progress: false,
        }
    }
}

/// How a message reached a member. It does not say what the member did with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryOutcome {
    /// The member runs. It sees the message at its next step, or it was waiting for it.
    Injected,
    /// The member was idle, and the message started a turn.
    Woken,
    /// Like `Woken`, but the session of the member has to be loaded first.
    Revived,
    /// The member is idle. It sees the message in its next turn.
    Queued,
    Failed {
        reason: String,
    },
}

impl fmt::Display for DeliveryOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Injected => f.write_str("delivered"),
            Self::Woken => f.write_str("woken"),
            Self::Revived => f.write_str("revived"),
            Self::Queued => f.write_str("queued"),
            Self::Failed { reason } => write!(f, "failed: {reason}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    pub to: MemberAddress,
    pub outcome: DeliveryOutcome,
}

/// What became of a channel message beyond this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteDelivery {
    /// The node is not connected to others, or the message is for one member.
    None,
    /// The router has passed it on to every node with members in the channel.
    Relayed,
    /// Members on this node have the message, others do not.
    Failed { reason: String },
}

impl RemoteDelivery {
    pub(super) fn failed(error: &MeshError) -> Self {
        Self::Failed {
            reason: error.to_string(),
        }
    }
}

/// What became of a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostReceipt {
    pub message: MessageId,
    pub deliveries: Vec<DeliveryReceipt>,
    pub remote: RemoteDelivery,
    /// Mentions that match nobody who can see the message.
    pub unreached: Vec<String>,
}

impl PostReceipt {
    /// Why the message did not arrive: at the only recipient, or in a channel on other nodes.
    pub fn undelivered(&self) -> Option<String> {
        match (&self.remote, &self.deliveries[..]) {
            (RemoteDelivery::Failed { reason }, _) => Some(reason.clone()),
            (_, [only]) => match &only.outcome {
                DeliveryOutcome::Failed { reason } => Some(reason.clone()),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Some messages of a channel, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelPage {
    pub channel: ChannelRecord,
    pub messages: Vec<Arc<BusMessage>>,
    /// The number of the latest message in the channel.
    pub last_seq: u64,
}

/// What a member waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitRequest {
    /// Only messages of this member count.
    pub from: Option<MemberAddress>,
    /// Any message in this channel counts. Otherwise only messages for the waiting member do.
    pub channel: Option<ChannelName>,
    pub timeout: Duration,
    /// Something other than a member can end the wait too, such as a job that the caller watches at
    /// the same time.
    pub independent: bool,
}

impl WaitRequest {
    /// Longest wait. Whoever needs more time asks again.
    pub const MAX_TIMEOUT: Duration = Duration::from_hours(1);

    pub const fn for_anyone(timeout: Duration) -> Self {
        Self {
            from: None,
            channel: None,
            timeout,
            independent: false,
        }
    }

    pub const fn for_member(from: MemberAddress, timeout: Duration) -> Self {
        Self {
            from: Some(from),
            channel: None,
            timeout,
            independent: false,
        }
    }

    pub(super) fn target(&self) -> WaitTarget {
        match &self.from {
            _ if self.independent => WaitTarget::Independent,
            Some(from) => WaitTarget::Member(from.clone()),
            None => WaitTarget::Anyone,
        }
    }

    /// Whether a message ends the wait of `waiter`. Progress notes never do. Broadcasts only do for
    /// somebody who waits for a channel.
    pub(super) fn accepts(&self, message: &BusMessage, waiter: &MemberAddress) -> bool {
        let from_matches = self.from.as_ref().is_none_or(|from| *from == message.from);
        let place_matches = match &self.channel {
            Some(channel) => message.channel() == Some(channel),
            None => message.addresses(waiter),
        };
        from_matches && place_matches && !message.flags.progress
    }
}

/// Something that happened on the bus, for a user interface.
#[derive(Debug, Clone)]
pub enum BusEvent {
    Message(Arc<BusMessage>),
    /// A member is new, or something about it has changed.
    Member(MemberRecord),
    MemberGone(MemberAddress),
    Channel(ChannelRecord),
    /// An archived channel had to make room for a new one. It cannot be read any more.
    ChannelGone(ChannelName),
    /// Something the person at the keyboard should know.
    Notice(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::MeshIdentity;

    fn address(node: u8, member: &str) -> MemberAddress {
        let node = MeshIdentity::from_secret_bytes(&[node; 32]).node_id();
        MemberAddress::new(node, member.parse().unwrap())
    }

    fn message(from: &MemberAddress, to: Destination, mentions: Vec<Mention>) -> BusMessage {
        BusMessage {
            id: MessageId::new(&from.node, 1, 1),
            from: from.clone(),
            to,
            body: "hello".parse().unwrap(),
            reply_to: None,
            flags: MessageFlags::default(),
            mentions,
            sent_at_ms: 0,
            channel_seq: None,
        }
    }

    #[test]
    fn a_wait_ends_with_an_answer_and_not_with_chatter_or_progress() {
        let (me, scout) = (address(1, "main"), address(1, "Scout"));
        let wait = WaitRequest::for_member(scout.clone(), Duration::ZERO);
        let direct = message(&scout, Destination::Member(me.clone()), Vec::new());
        assert!(wait.accepts(&direct, &me));
        assert!(!wait.accepts(&direct, &address(1, "other")));

        let mut progress = direct.clone();
        progress.flags.progress = true;
        assert!(!wait.accepts(&progress, &me));

        let ops: ChannelName = "#ops".parse().unwrap();
        let to_ops = |mentions| message(&scout, Destination::Channel(ops.clone()), mentions);
        assert!(!wait.accepts(&to_ops(Vec::new()), &me));
        assert!(!wait.accepts(&to_ops(vec![Mention::Everyone]), &me));
        assert!(wait.accepts(&to_ops(vec![Mention::Name("Main".parse().unwrap())]), &me));

        let in_ops = WaitRequest {
            from: None,
            channel: Some(ops.clone()),
            ..wait.clone()
        };
        assert!(in_ops.accepts(&to_ops(Vec::new()), &me));
        assert!(!in_ops.accepts(&direct, &me));

        let elsewhere = address(2, "Scout");
        let other = message(&elsewhere, Destination::Member(me.clone()), Vec::new());
        assert!(!wait.accepts(&other, &me), "it is another Scout");
    }

    #[test]
    fn a_message_id_survives_its_text_form() {
        let id = MessageId::new(&address(1, "main").node, 1_700_000_000_123, 42);
        assert_eq!(id.to_string().parse::<MessageId>().unwrap(), id);
        for text in ["", "00-1-1", "000000000000-g-1", "000000000000-1-1-1"] {
            assert!(text.parse::<MessageId>().is_err(), "{text:?}");
        }
    }
}
