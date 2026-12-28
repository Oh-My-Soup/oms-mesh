//! What mesh programs say to each other, and how.
//!
//! A connection starts with three messages, [`Hello`], [`Challenge`] and [`AuthProof`], in which
//! both sides prove that they hold the key of their identity. Addresses are never trusted. The same
//! messages agree on two keys, one for each direction, and everything after them is encrypted and
//! numbered. Nobody on the way can read, change, repeat or insert a [`Frame`].
//!
//! Every frame starts with its length, which is checked against [`MAX_FRAME_BYTES`] before any
//! memory is allocated for it. A program that has not proved its identity yet can send no more than
//! [`MAX_HANDSHAKE_BYTES`]. Every wait for the other side ends after a deadline.

mod envelope;
mod framing;
mod handshake;
mod messages;
mod outbox;

use std::time::Duration;

pub(crate) use self::outbox::Outbox;
pub use self::{
    envelope::{
        ChannelEvent, DirectMessage, EnvelopeBody, EnvelopeHeader, EnvelopeId, EnvelopeTarget,
        InvokeService, MessageFlags, OpenedEnvelope, OpenedReply, PostMessage, RelayEnvelope,
        RelayReply, ReplyBody, ServiceResponse, SpawnWorker, SteerMember, StopMember,
    },
    framing::{FrameReader, FrameWriter},
    handshake::{AuthProof, Bytes32, Challenge, Connection, Hello, accept, connect},
    messages::{
        Attach, Attached, CycleEntry, Enrollment, Frame, RosterSync, RouterAddress, WaitRefusal,
    },
};

/// Raised when the messages change in a way that older programs do not understand.
/// Version 2 signs the delegators of each attenuation, even when the list is empty.
pub const PROTOCOL_VERSION: u16 = 2;
/// Longest encrypted frame.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Longest message of the handshake.
pub const MAX_HANDSHAKE_BYTES: usize = 2 * 1024;
/// Longest time for the whole handshake.
pub const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Longest time for the rest of a frame after its first byte, and for writing a frame.
pub const FRAME_DEADLINE: Duration = Duration::from_secs(10);
/// How often a program says that it is still there.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// How long the other side may be silent before the connection counts as dead.
pub const IDLE_DEADLINE: Duration = Duration::from_secs(45);
/// How much the clocks of two nodes may differ.
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;
/// How old an envelope may be when it arrives.
pub const MAX_ENVELOPE_AGE_MS: u64 = 120_000;
/// Longest time until a node answers a message for one of its members.
pub const REPLY_DEADLINE: Duration = Duration::from_secs(30);
/// Longest time until a node answers a request that it has to work for, such as a call of a service.
pub const WORK_DEADLINE: Duration = Duration::from_secs(300);
