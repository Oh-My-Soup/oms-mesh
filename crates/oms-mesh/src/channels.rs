//! The channel and mailbox bus: how the members of a swarm talk, wherever they run.
//!
//! Every node has one [`ChannelBus`]. It knows its own members and, once the node is connected, the
//! members of other nodes, in one roster. A message goes to a channel or to one member:
//!
//! - A member that is working is not interrupted. The message waits in its mailbox until its next
//!   step, see [`MemberHandle::take_unread`].
//! - A member that waits for this message gets it at once.
//! - An idle member starts a turn if the message asks it something, by writing to it directly or
//!   with a mention. Other messages of its channels wait for its next turn.
//!
//! When such a turn ends without an answer, the bus sends its output back. This automatic answer
//! never causes another one, which `oms-mesh-kernel` proves, so two idle members cannot keep each
//! other awake.

mod bus;
mod handle;
mod mentions;
mod message;
mod state;
mod transcript;

pub use self::{
    bus::{BusConfig, ChannelBus, ChannelChange, SpawnRequest, WorkerHost},
    handle::{MemberEvent, MemberHandle, SteerNote, TurnOutcome, Unread, WakeTurn},
    message::{
        BusEvent, BusMessage, ChannelPage, DeliveryOutcome, DeliveryReceipt, Destination, Mention,
        MessageId, OutgoingMessage, PostReceipt, RemoteDelivery, WaitRequest,
    },
    state::{MemberCredential, MemberSpec},
};
pub(crate) use self::{
    bus::{Outgoing, RelayTicket, RemoteSpawn, Uplink, WorkerRights},
    message::same_name,
    state::{MemberKey, OwnCredential},
};

/// Most unread messages of one member.
pub const MAILBOX_CAPACITY: usize = 256;
/// Messages of a channel that stay in memory.
pub const SCROLLBACK_CAPACITY: usize = 500;
/// Most memory for the messages of all channels together. The channel that needs the most of it
/// forgets its oldest messages first.
pub const SCROLLBACK_BYTES: usize = 64 * 1024 * 1024;
/// Most messages that one call returns.
pub const MAX_PAGE: usize = 200;
/// Most members that one message can mention.
pub const MAX_MENTIONS: usize = 32;
