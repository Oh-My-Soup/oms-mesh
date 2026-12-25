//! Waiting for a message: who may wait, and how a wait ends.

use std::sync::Arc;

use tokio::sync::oneshot;

use super::BusState;
use crate::{
    address::{MemberAddress, MemberId},
    channels::{BusMessage, WaitRequest},
    error::{ErrorCode, MeshError},
    identity::NodeId,
    protocol::{CycleEntry, WaitRefusal},
    roster::{MemberState, WaitTarget},
    waiting::WaitView,
};

type WaitResult = Result<(Arc<BusMessage>, Option<NodeId>), MeshError>;

/// The one wait of a member.
#[derive(Debug)]
pub(super) struct ActiveWait {
    ticket: u64,
    pub(super) request: WaitRequest,
    pub(super) resolve: oneshot::Sender<WaitResult>,
}

/// How a wait begins.
#[derive(Debug)]
pub(in crate::channels) enum WaitStart {
    /// The message was in the mailbox already.
    Ready(Arc<BusMessage>),
    Waiting {
        ticket: u64,
        result: oneshot::Receiver<WaitResult>,
    },
}

impl BusState {
    /// Takes a message from the mailbox that ends the wait, or starts to wait for one.
    ///
    /// Fails if nobody could end the wait: the awaited member does not run, waits for this one
    /// itself, or no other member runs at all.
    pub(in crate::channels) fn begin_wait(
        &mut self,
        id: &MemberId,
        request: WaitRequest,
        now_ms: u64,
    ) -> Result<WaitStart, MeshError> {
        let address = MemberAddress::new(self.node, id.clone());
        let (_, live) = self.live(id)?;
        let ready = live
            .mailbox
            .entries()
            .iter()
            .position(|entry| request.accepts(&entry.item.message, &address));
        if let Some(entry) = ready.and_then(|index| live.mailbox.remove_at(index)) {
            return Ok(WaitStart::Ready(entry.item.message));
        }
        if let Some(channel) = &request.channel {
            self.open_channel(channel)?;
            if !self.record(id)?.channels.contains(channel) {
                return Err(MeshError::invalid(
                    "channel",
                    format!("`{id}` has not joined {channel}, so nothing would arrive"),
                ));
            }
        }
        let target = request.target();
        if !matches!(target, WaitTarget::Independent) {
            if let Err(error) = self.check_credential(id, now_ms) {
                if error.code() == ErrorCode::StaleCredential {
                    return Err(error);
                }
            }
        }
        if let WaitTarget::Member(member) = &target {
            if !self.can_wait_for(id, member, now_ms) {
                return Err(MeshError::not_found("member", member));
            }
        }
        if let Err(error) =
            WaitView::of_node(self.node, self.all_records()).admit(&address, &target)
        {
            let sanitized = match WaitRefusal::of(&error) {
                Some(refusal) => self.sanitize_wait_refusal(id, refusal, now_ms).into(),
                None => error,
            };
            return Err(sanitized);
        }
        let ticket = self.next_number()?;
        let (resolve, result) = oneshot::channel();
        let (_, live) = self.live(id)?;
        live.wait = Some(ActiveWait {
            ticket,
            request,
            resolve,
        });
        self.set_state(id, MemberState::Waiting, Some(target), now_ms);
        Ok(WaitStart::Waiting { ticket, result })
    }

    /// Stops a wait that its caller has given up. Returns `false` if it had already ended.
    pub(in crate::channels) fn abandon_wait(
        &mut self,
        id: &MemberId,
        ticket: u64,
        now_ms: u64,
    ) -> bool {
        let Ok((_, live)) = self.live(id) else {
            return false;
        };
        if live.wait.as_ref().is_none_or(|wait| wait.ticket != ticket) {
            return false;
        }
        live.wait = None;
        self.set_state(id, MemberState::Working, None, now_ms);
        true
    }

    /// Ends the wait of a member with an error.
    pub(in crate::channels) fn refuse_wait(
        &mut self,
        id: &MemberId,
        error: MeshError,
        now_ms: u64,
    ) {
        let Some(wait) = self.live(id).ok().and_then(|(_, live)| live.wait.take()) else {
            return;
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the caller may have given up at the same time and then needs no reason"
        )]
        let _ = wait.resolve.send(Err(error));
        self.set_state(id, MemberState::Working, None, now_ms);
    }

    /// Puts a message back that ended a wait whose caller was gone already.
    pub(in crate::channels) fn return_message(
        &mut self,
        id: &MemberId,
        message: &Arc<BusMessage>,
        wake_source: Option<NodeId>,
    ) {
        self.enqueue(id, message, true, false, wake_source);
    }

    /// Hides members in a wait cycle that `viewer` may not `DISCOVER`, matching how the router
    /// sanitizes cross-node wait refusals.
    pub(in crate::channels) fn sanitize_wait_refusal(
        &self,
        viewer: &MemberId,
        refusal: WaitRefusal,
        now_ms: u64,
    ) -> WaitRefusal {
        match refusal {
            WaitRefusal::Cycle(entries) => WaitRefusal::Cycle(
                entries
                    .into_iter()
                    .map(|entry| match entry {
                        CycleEntry::Member(address)
                            if !self.can_discover(viewer, &address, now_ms) =>
                        {
                            CycleEntry::Hidden
                        }
                        shown => shown,
                    })
                    .collect(),
            ),
            other => other,
        }
    }

    /// Ends each wait on this node that nobody can end any more. Has to be called whenever a member
    /// stops running.
    pub(in crate::channels) fn end_hanging_waits(&mut self, now_ms: u64) {
        let hopeless = WaitView::of_node(self.node, self.all_records()).hopeless();
        for (address, reason) in hopeless {
            if address.node != self.node {
                continue;
            }
            let sanitized = match WaitRefusal::of(&reason) {
                Some(refusal) => self
                    .sanitize_wait_refusal(&address.member, refusal, now_ms)
                    .into(),
                None => reason,
            };
            self.refuse_wait(&address.member, sanitized, now_ms);
        }
    }
}
