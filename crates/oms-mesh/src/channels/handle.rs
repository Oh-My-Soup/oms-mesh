//! The side of a member that its host holds: events for it, and what it does.

use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use tokio::sync::{Mutex, mpsc, watch};

use super::{BusMessage, ChannelBus, OutgoingMessage, PostReceipt, WaitRequest};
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

/// An event together with the turn that it belongs to. The ID stays inside the handle so hosts
/// cannot accidentally complete a newer turn with an older result.
#[derive(Debug)]
pub(super) struct HostedEvent {
    pub(super) event: MemberEvent,
    pub(super) turn_id: u64,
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
    generation: u64,
    events: Mutex<mpsc::Receiver<HostedEvent>>,
    active_turn: StdMutex<Option<u64>>,
    killed: watch::Receiver<Option<Label>>,
}

impl MemberHandle {
    pub(super) fn new(
        bus: ChannelBus,
        address: MemberAddress,
        generation: u64,
        events: mpsc::Receiver<HostedEvent>,
        killed: watch::Receiver<Option<Label>>,
    ) -> Self {
        Self {
            bus,
            address,
            generation,
            events: Mutex::new(events),
            active_turn: StdMutex::new(None),
            killed,
        }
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
    pub async fn next_event(&self) -> Option<MemberEvent> {
        let mut events = self.events.lock().await;
        let hosted = tokio::select! {
            biased;
            _ = self.killed() => return None,
            event = events.recv() => event?,
        };
        let mut active = self
            .active_turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if active.is_none() || matches!(hosted.event, MemberEvent::Wake(_)) {
            *active = Some(hosted.turn_id);
        }
        Some(hosted.event)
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

    fn ensure_current(&self) -> Result<(), MeshError> {
        self.bus.ensure_current(self.id(), self.generation)
    }

    pub async fn send(&self, message: OutgoingMessage) -> Result<PostReceipt, MeshError> {
        self.ensure_current()?;
        self.bus.send(self.id(), message).await
    }

    /// Everything that has arrived during the turn. Has to be called at each step of the turn, so
    /// messages reach the member without interrupting it.
    pub fn take_unread(&self) -> Result<Unread, MeshError> {
        self.ensure_current()?;
        self.bus.take_unread(self.id())
    }

    /// Waits for a message, see [`ChannelBus::wait`].
    pub async fn wait(&self, request: WaitRequest) -> Result<Option<Arc<BusMessage>>, MeshError> {
        self.ensure_current()?;
        self.bus.wait(self.id(), request).await
    }

    /// Notes that the host starts a turn by itself, for example for the input of a person.
    pub fn begin_turn(&self) -> Result<(), MeshError> {
        let turn_id = self.bus.begin_turn(self.id(), self.generation)?;
        *self
            .active_turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(turn_id);
        Ok(())
    }

    /// Ends a turn. Has to be called after every turn, also after one that failed.
    ///
    /// If other members started the turn with a question and have not got an answer, they get the
    /// output. The next turn may start before this returns.
    pub async fn finish_turn(&self, outcome: TurnOutcome) {
        let turn_id = self
            .active_turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(turn_id) = turn_id {
            self.bus
                .finish_turn(self.id(), self.generation, turn_id, &outcome)
                .await;
        }
    }

    /// Notes that the session of the idle member was unloaded.
    pub fn park(&self) -> Result<(), MeshError> {
        self.ensure_current()?;
        self.bus.park(self.id())
    }
}

impl Drop for MemberHandle {
    fn drop(&mut self) {
        self.bus.deregister(self.id(), self.generation);
    }
}
