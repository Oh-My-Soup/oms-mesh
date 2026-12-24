use vstd::prelude::*;

use crate::error::MeshKernelError;

verus! {

/// The sequence number after `last`. It never wraps.
pub fn next_sequence(last: u64) -> (res: Result<u64, MeshKernelError>)
    ensures
        last < u64::MAX ==> res == Ok::<u64, MeshKernelError>((last + 1) as u64),
        last == u64::MAX ==> res == Err::<u64, MeshKernelError>(
            MeshKernelError::SequenceExhausted,
        ),
        res matches Ok(next) ==> next > last,
{
    if last == u64::MAX {
        Err(MeshKernelError::SequenceExhausted)
    } else {
        Ok(last + 1)
    }
}

/// Accepts each message number of a sender at most once, in rising order.
///
/// A number consists of a session and a sequence number in it. Senders start a higher session each
/// time they start, so numbers of an earlier run never pass again.
#[derive(Debug, Clone, Copy)]
pub struct SequenceGate {
    session: u64,
    last_accepted: u64,
}

impl SequenceGate {
    pub closed spec fn session_spec(self) -> u64 {
        self.session
    }

    pub closed spec fn last_spec(self) -> u64 {
        self.last_accepted
    }

    /// The number is higher than all that the gate has accepted.
    pub open spec fn passes_spec(self, session: u64, seq: u64) -> bool {
        session > self.session_spec() || (session == self.session_spec() && seq > self.last_spec())
    }

    /// `later` accepts nothing that `self` refuses.
    pub open spec fn only_rises_spec(self, later: SequenceGate) -> bool {
        later.session_spec() > self.session_spec() || (later.session_spec() == self.session_spec()
            && later.last_spec() >= self.last_spec())
    }

    /// A gate that has accepted nothing. Sessions and sequence numbers count from 1.
    pub fn new() -> (res: Self)
        ensures
            res.session_spec() == 0,
            res.last_spec() == 0,
    {
        SequenceGate { session: 0, last_accepted: 0 }
    }

    pub fn accept(&mut self, session: u64, seq: u64) -> (res: Result<(), MeshKernelError>)
        ensures
            res is Ok <==> old(self).passes_spec(session, seq),
            res is Ok ==> {
                &&& final(self).session_spec() == session
                &&& final(self).last_spec() == seq
            },
            res is Err ==> {
                &&& res == Err::<(), MeshKernelError>(MeshKernelError::StaleSequence)
                &&& *final(self) == *old(self)
            },
            old(self).only_rises_spec(*final(self)),
            !final(self).passes_spec(session, seq),
    {
        if session < self.session || (session == self.session && seq <= self.last_accepted) {
            return Err(MeshKernelError::StaleSequence);
        }
        self.session = session;
        self.last_accepted = seq;
        Ok(())
    }
}

/// A number that a gate refuses, for example because it was accepted before, never passes again.
pub proof fn theorem_refused_numbers_stay_refused(
    gate: SequenceGate,
    later: SequenceGate,
    session: u64,
    seq: u64,
)
    requires
        gate.only_rises_spec(later),
        !gate.passes_spec(session, seq),
    ensures
        !later.passes_spec(session, seq),
{
}

#[derive(Debug)]
pub struct MailboxEntry<T> {
    pub seq: u64,
    pub item: T,
}

/// The unread messages of one member, oldest first.
///
/// It holds at most `capacity` messages. Sequence numbers rise and are never used twice, also
/// after messages were removed.
#[derive(Debug)]
pub struct BoundedMailbox<T> {
    entries: Vec<MailboxEntry<T>>,
    next_seq: u64,
    capacity: usize,
}

impl<T> BoundedMailbox<T> {
    pub closed spec fn view(&self) -> Seq<MailboxEntry<T>> {
        self.entries@
    }

    pub closed spec fn next_seq_spec(&self) -> u64 {
        self.next_seq
    }

    pub closed spec fn capacity_spec(&self) -> usize {
        self.capacity
    }

    /// Holds for every mailbox: the fields are private, and each method keeps it.
    pub open spec fn inv(&self) -> bool {
        &&& self@.len() <= self.capacity_spec()
        &&& forall|i: int| 0 <= i < self@.len() ==> (#[trigger] self@[i]).seq < self.next_seq_spec()
        &&& forall|i: int, j: int|
            0 <= i < j < self@.len() ==> (#[trigger] self@[i]).seq < (#[trigger] self@[j]).seq
    }

    pub fn new(capacity: usize) -> (res: Self)
        ensures
            res.inv(),
            res@.len() == 0,
            res.next_seq_spec() == 1,
            res.capacity_spec() == capacity,
    {
        BoundedMailbox { entries: Vec::new(), next_seq: 1, capacity }
    }

    pub fn len(&self) -> (res: usize)
        ensures
            res == self@.len(),
    {
        self.entries.len()
    }

    pub fn is_empty(&self) -> (res: bool)
        ensures
            res == (self@.len() == 0),
    {
        self.entries.len() == 0
    }

    /// The unread messages, oldest first.
    pub fn entries(&self) -> (res: &[MailboxEntry<T>])
        ensures
            res@ == self@,
    {
        self.entries.as_slice()
    }

    /// Adds a message at the end and returns its sequence number. A full mailbox refuses it and
    /// keeps what it has.
    pub fn push(&mut self, item: T) -> (res: Result<u64, MeshKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).capacity_spec() == old(self).capacity_spec(),
            res matches Ok(seq) ==> {
                &&& seq == old(self).next_seq_spec()
                &&& final(self)@ == old(self)@.push(MailboxEntry { seq, item })
                &&& final(self).next_seq_spec() == seq + 1
            },
            res is Err ==> *final(self) == *old(self),
            old(self)@.len() == old(self).capacity_spec() ==> res == Err::<u64, MeshKernelError>(
                MeshKernelError::MailboxFull,
            ),
            old(self)@.len() < old(self).capacity_spec() && old(self).next_seq_spec() < u64::MAX
                ==> res is Ok,
    {
        if self.entries.len() >= self.capacity {
            return Err(MeshKernelError::MailboxFull);
        }
        let seq = self.next_seq;
        let following = match next_sequence(seq) {
            Ok(following) => following,
            Err(error) => return Err(error),
        };
        self.entries.push(MailboxEntry { seq, item });
        self.next_seq = following;
        Ok(seq)
    }

    /// Takes the message at `index` out and keeps the order of the others.
    pub fn remove_at(&mut self, index: usize) -> (res: Option<MailboxEntry<T>>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).capacity_spec() == old(self).capacity_spec(),
            final(self).next_seq_spec() == old(self).next_seq_spec(),
            index < old(self)@.len() ==> {
                &&& res == Some(old(self)@[index as int])
                &&& final(self)@ == old(self)@.remove(index as int)
            },
            index >= old(self)@.len() ==> res is None && *final(self) == *old(self),
    {
        if index >= self.entries.len() {
            return None;
        }
        Some(self.entries.remove(index))
    }

    /// Takes all messages out.
    pub fn take_all(&mut self) -> (res: Vec<MailboxEntry<T>>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self)@.len() == 0,
            final(self).capacity_spec() == old(self).capacity_spec(),
            final(self).next_seq_spec() == old(self).next_seq_spec(),
            res@ == old(self)@,
    {
        let mut taken: Vec<MailboxEntry<T>> = Vec::new();
        core::mem::swap(&mut self.entries, &mut taken);
        taken
    }
}

} // verus!

impl Default for SequenceGate {
    fn default() -> Self {
        Self::new()
    }
}
