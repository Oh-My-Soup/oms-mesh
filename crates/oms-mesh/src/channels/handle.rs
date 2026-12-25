//! The side of a member that its host holds: events for it, and what it does.

use std::sync::Arc;

use tokio::sync::watch;

use super::{
    BusMessage, ChannelBus, OutgoingMessage, PostReceipt, WaitRequest,
    state::{BusState, MemberKey, Runner},
};
use crate::{
    address::{MemberAddress, MemberId},
    error::MeshError,
    text::{Body, Label},
};

/// A member started a turn because of these messages.
#[derive(Debug, Clone)]
pub struct WakeTurn {
    /// Everything that the member has not seen yet, oldest first.
    pub messages: Vec<Arc<BusMessage>>,
    /// Messages that are missing, because the mailbox was full or the credential of the member out
    /// of date.
    pub missed: u64,
    /// The session of the member has to be loaded first.
    pub revived: bool,
}

/// An instruction that a member has to follow at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteerNote {
    pub from: MemberAddress,
    pub note: Body,
}

/// Something that the host of a member has to do.
#[derive(Debug, Clone)]
pub enum MemberEvent {
    /// Run a turn, and call [`MemberHandle::finish_turn`] at its end.
    Wake(WakeTurn),
    /// Interrupt the current turn with this instruction, or run one if there is none.
    Steer(SteerNote),
}

/// Messages from the mailbox of a member.
#[derive(Debug, Clone, Default)]
pub struct Unread {
    pub messages: Vec<Arc<BusMessage>>,
    /// Messages that are missing, because the mailbox was full or the credential of the member out
    /// of date.
    pub missed: u64,
}

/// How a turn ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnOutcome {
    /// With this output, which may be empty.
    Finished(String),
    Failed(String),
}

impl TurnOutcome {
    /// The text for whoever waits for an answer. It says so if there is none, so nobody waits on.
    pub(super) fn as_reply(&self) -> Body {
        let text = match self {
            Self::Finished(output) => output.clone(),
            Self::Failed(error) => format!("[the turn failed: {}]", error.trim()),
        };
        Body::shortened(&text).unwrap_or_else(Body::no_answer)
    }
}

/// A running member of this process. Dropping the handle ends the member.
///
/// All methods take `&self`, so one task can wait for events while another one runs the turn.
#[derive(Debug)]
pub struct MemberHandle {
    bus: ChannelBus,
    address: MemberAddress,
    key: MemberKey,
    /// Changes when there is something to do, and ends together with the member.
    news: watch::Receiver<()>,
    killed: watch::Receiver<Option<Label>>,
}

impl MemberHandle {
    pub(super) fn new(
        bus: ChannelBus,
        address: MemberAddress,
        key: MemberKey,
        news: watch::Receiver<()>,
        killed: watch::Receiver<Option<Label>>,
    ) -> Self {
        Self {
            bus,
            address,
            key,
            news,
            killed,
        }
    }

    pub(crate) fn key(&self) -> &MemberKey {
        &self.key
    }

    pub fn id(&self) -> &MemberId {
        &self.address.member
    }

    pub fn address(&self) -> &MemberAddress {
        &self.address
    }

    pub fn bus(&self) -> &ChannelBus {
        &self.bus
    }

    /// The next thing to do, or `None` once somebody has ended the member.
    ///
    /// An event belongs to the turn that runs at this moment. What nobody takes before the end of a
    /// turn starts another one, so it never gets the output of a turn that did not know it.
    pub async fn next_event(&self) -> Option<MemberEvent> {
        let mut news = self.news.clone();
        loop {
            // Something that happens after the look at the bus counts as a change.
            news.mark_unchanged();
            let take = |state: &mut BusState, _| state.take_event(&self.key.id);
            match self.bus.with_member(&self.key, take) {
                Ok(Some(event)) => return Some(event),
                Ok(None) => news.changed().await.ok()?,
                Err(_) => return None,
            }
        }
    }

    /// Resolves with the reason once somebody has ended the member. The host then has to stop its
    /// turn.
    pub async fn killed(&self) -> Label {
        let mut killed = self.killed.clone();
        // The other end is gone without a reason only if the member was never killed.
        match killed
            .wait_for(Option::is_some)
            .await
            .map(|reason| reason.clone())
        {
            Ok(reason) => reason.unwrap_or_default(),
            Err(_) => std::future::pending().await,
        }
    }

    pub async fn send(&self, message: OutgoingMessage) -> Result<PostReceipt, MeshError> {
        self.bus.send_as(&self.key, message).await
    }

    /// Everything that has arrived during the turn. Has to be called at each step of the turn, so
    /// messages reach the member without interrupting it.
    pub fn take_unread(&self) -> Result<Unread, MeshError> {
        let take = |state: &mut BusState, _| state.take_unread(&self.key.id);
        self.bus.with_member(&self.key, take)
    }

    /// Waits for a message, see [`ChannelBus::wait`].
    pub async fn wait(&self, request: WaitRequest) -> Result<Option<Arc<BusMessage>>, MeshError> {
        self.bus.wait_as(&self.key, request).await
    }

    /// Notes that the host starts a turn by itself, for example for the input of a person. A turn
    /// that has begun already goes on, and now the host runs it.
    pub fn begin_turn(&self) -> Result<(), MeshError> {
        self.bus.with_member(&self.key, |state, now_ms| {
            state.begin_turn(&self.key.id, Runner::Host, now_ms)
        })
    }

    /// Ends a turn. Has to be called after every turn, also after one that failed.
    ///
    /// If other members started the turn with a question and have not got an answer, they get the
    /// output. The next turn may start before this returns.
    pub async fn finish_turn(&self, outcome: TurnOutcome) {
        self.bus.finish_turn(&self.key, &outcome).await;
    }

    /// Notes that the session of the idle member was unloaded.
    pub fn park(&self) -> Result<(), MeshError> {
        self.bus
            .with_member(&self.key, |state, now_ms| state.park(&self.key.id, now_ms))
    }
}

impl Drop for MemberHandle {
    fn drop(&mut self) {
        self.bus.deregister(&self.key);
    }
}
