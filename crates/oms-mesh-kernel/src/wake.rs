use vstd::prelude::*;

verus! {

/// What kind of message this is, apart from its text.
#[derive(Debug, Clone, Copy)]
pub struct FrameFlags {
    /// Addressed to everybody, so nobody in particular was asked.
    pub broadcast: bool,
    /// The automatic answer of a member that a message woke.
    pub wake_relay: bool,
    /// A note that the real answer comes later.
    pub progress: bool,
}

/// The member was idle, and the message asks it something.
pub open spec fn triggers_wake_reply_spec(flags: FrameFlags, recipient_was_idle: bool) -> bool {
    recipient_was_idle && !flags.broadcast && !flags.wake_relay && !flags.progress
}

/// Whether the output of the turn that this message starts goes back to its sender by itself.
///
/// It never does for a broadcast or for another automatic answer. Two idle members would otherwise
/// keep each other awake forever.
pub fn should_trigger_wake_reply(flags: FrameFlags, recipient_was_idle: bool) -> (res: bool)
    ensures
        res == triggers_wake_reply_spec(flags, recipient_was_idle),
        flags.broadcast ==> !res,
        flags.wake_relay ==> !res,
        flags.progress ==> !res,
{
    recipient_was_idle && !flags.broadcast && !flags.wake_relay && !flags.progress
}

/// The flags of the automatic answer to a message, or `None` if it gets no such answer.
pub fn automatic_reply(flags: FrameFlags, recipient_was_idle: bool) -> (res: Option<FrameFlags>)
    ensures
        res is Some <==> triggers_wake_reply_spec(flags, recipient_was_idle),
        res matches Some(reply) ==> answers_spec(flags, reply),
{
    if should_trigger_wake_reply(flags, recipient_was_idle) {
        Some(FrameFlags { broadcast: false, wake_relay: true, progress: false })
    } else {
        None
    }
}

/// `reply` is the automatic answer to `message`, whatever its recipient was doing.
pub open spec fn answers_spec(message: FrameFlags, reply: FrameFlags) -> bool {
    &&& triggers_wake_reply_spec(message, true)
    &&& reply.wake_relay
    &&& !reply.broadcast
    &&& !reply.progress
}

pub open spec fn reply_step_spec(messages: Seq<FrameFlags>, i: int) -> bool {
    answers_spec(messages[i], messages[i + 1])
}

/// Each message is the automatic answer to the one before it.
pub open spec fn reply_chain_spec(messages: Seq<FrameFlags>) -> bool {
    forall|i: int| 0 <= i < messages.len() - 1 ==> #[trigger] reply_step_spec(messages, i)
}

/// An automatic answer is never answered automatically, so a chain ends after one answer.
pub proof fn theorem_automatic_replies_end(messages: Seq<FrameFlags>)
    requires
        reply_chain_spec(messages),
    ensures
        messages.len() <= 2,
{
    if messages.len() > 2 {
        assert(reply_step_spec(messages, 0));
        assert(reply_step_spec(messages, 1));
        assert(messages[1].wake_relay);
        assert(!messages[1].wake_relay);
    }
}

} // verus!
