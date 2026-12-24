use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Whoever holds one signing key: a node, or an agent with a key of its own.
///
/// The bytes are the full SHA-256 digest of the public key. Nothing is cut off, so two principals
/// are equal only if their digests are.
#[derive(Debug, Clone, Copy)]
pub struct PrincipalId(pub [u8; 32]);

impl PrincipalId {
    pub const fn new(digest: [u8; 32]) -> (res: Self)
        ensures
            res == PrincipalId(digest),
    {
        PrincipalId(digest)
    }

    /// A principal whose bytes are all `byte`. For traces and tests.
    pub fn from_fill(byte: u8) -> (res: Self)
        ensures
            forall|i: int| 0 <= i < 32 ==> res.0@[i] == byte,
    {
        PrincipalId([byte; 32])
    }

    pub fn equals(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        let mut idx: usize = 0;
        while idx < 32
            invariant
                0 <= idx <= 32,
                forall|k: int| 0 <= k < idx ==> self.0@[k] == other.0@[k],
            decreases 32 - idx,
        {
            if self.0[idx] != other.0[idx] {
                assert(self.0@[idx as int] != other.0@[idx as int]);
                return false;
            }
            idx = idx + 1;
        }
        proof {
            assert forall|k: int| 0 <= k < 32 implies self.0[k] == other.0[k] by {
                assert(self.0@[k] == other.0@[k]);
            };
            assert(self.0 =~= other.0);
        }
        true
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for PrincipalId {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for PrincipalId {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.equals(other)
    }
}

impl Eq for PrincipalId {}

} // verus!
