use vstd::prelude::*;

verus! {

/// `value` begins with `prefix`.
pub open spec fn has_prefix_spec(value: Seq<u8>, prefix: Seq<u8>) -> bool {
    &&& prefix.len() <= value.len()
    &&& forall|k: int| 0 <= k < prefix.len() ==> value[k] == #[trigger] prefix[k]
}

/// Compares two byte strings.
pub fn bytes_equal(left: &[u8], right: &[u8]) -> (res: bool)
    ensures
        res == (left@ == right@),
{
    if left.len() != right.len() {
        return false;
    }
    let mut idx: usize = 0;
    while idx < left.len()
        invariant
            left@.len() == right@.len(),
            0 <= idx <= left@.len(),
            forall|k: int| 0 <= k < idx ==> left@[k] == right@[k],
        decreases left.len() - idx,
    {
        if left[idx] != right[idx] {
            assert(left@[idx as int] != right@[idx as int]);
            return false;
        }
        idx = idx + 1;
    }
    assert(left@ =~= right@);
    true
}

/// Whether `value` begins with `prefix`.
pub fn has_prefix(value: &[u8], prefix: &[u8]) -> (res: bool)
    ensures
        res == has_prefix_spec(value@, prefix@),
{
    if prefix.len() > value.len() {
        return false;
    }
    let mut idx: usize = 0;
    while idx < prefix.len()
        invariant
            prefix@.len() <= value@.len(),
            0 <= idx <= prefix@.len(),
            forall|k: int| 0 <= k < idx ==> value@[k] == #[trigger] prefix@[k],
        decreases prefix.len() - idx,
    {
        if value[idx] != prefix[idx] {
            assert(value@[idx as int] != prefix@[idx as int]);
            return false;
        }
        idx = idx + 1;
    }
    true
}

} // verus!
