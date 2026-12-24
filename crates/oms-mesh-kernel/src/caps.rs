use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// A set of capabilities, one bit for each. The kernel gives the bits no meaning.
#[derive(Debug, Clone, Copy)]
pub struct CapSet(pub u32);

impl CapSet {
    /// Every capability of `self` is also in `other`.
    pub open spec fn subset_of_spec(self, other: CapSet) -> bool {
        self.0 & other.0 == self.0
    }

    /// The sets share at least one capability.
    pub open spec fn overlaps_spec(self, other: CapSet) -> bool {
        self.0 & other.0 != 0
    }

    /// The set holds the capability with this bit number.
    pub open spec fn holds_spec(self, bit: u32) -> bool {
        (self.0 >> bit) & 1 == 1
    }

    pub const fn new(bits: u32) -> (res: Self)
        ensures
            res == CapSet(bits),
    {
        CapSet(bits)
    }

    pub const fn bits(self) -> (res: u32)
        ensures
            res == self.0,
    {
        self.0
    }

    pub const fn is_empty(self) -> (res: bool)
        ensures
            res == (self.0 == 0),
    {
        self.0 == 0
    }

    pub fn subset_of(self, other: CapSet) -> (res: bool)
        ensures
            res == self.subset_of_spec(other),
    {
        self.0 & other.0 == self.0
    }

    pub fn overlaps(self, other: CapSet) -> (res: bool)
        ensures
            res == self.overlaps_spec(other),
    {
        self.0 & other.0 != 0
    }

    pub fn union(self, other: CapSet) -> (res: CapSet)
        ensures
            res == CapSet(self.0 | other.0),
    {
        CapSet(self.0 | other.0)
    }

    /// The largest set that is contained in both.
    pub fn intersect(self, other: CapSet) -> (res: CapSet)
        ensures
            res == CapSet(self.0 & other.0),
            res.subset_of_spec(self),
            res.subset_of_spec(other),
            forall|set: CapSet|
                #![trigger set.subset_of_spec(res)]
                set.subset_of_spec(self) && set.subset_of_spec(other) ==> set.subset_of_spec(res),
    {
        let ghost left = self.0;
        let ghost right = other.0;
        proof {
            assert((left & right) & left == left & right) by (bit_vector);
            assert((left & right) & right == left & right) by (bit_vector);
            assert forall|set: CapSet|
                #![trigger set.subset_of_spec(CapSet(left & right))]
                set.subset_of_spec(self) && set.subset_of_spec(other) implies set.subset_of_spec(
                CapSet(left & right),
            ) by {
                let bits = set.0;
                assert(bits & (left & right) == bits) by (bit_vector)
                    requires
                        bits & left == bits,
                        bits & right == bits,
                ;
            };
        }
        CapSet(self.0 & other.0)
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for CapSet {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for CapSet {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.0 == other.0
    }
}

impl Eq for CapSet {}

pub proof fn lemma_subset_reflexive(set: CapSet)
    ensures
        set.subset_of_spec(set),
{
    let bits = set.0;
    assert(bits & bits == bits) by (bit_vector);
}

pub proof fn lemma_subset_transitive(small: CapSet, middle: CapSet, large: CapSet)
    requires
        small.subset_of_spec(middle),
        middle.subset_of_spec(large),
    ensures
        small.subset_of_spec(large),
{
    let (a, b, c) = (small.0, middle.0, large.0);
    assert(a & c == a) by (bit_vector)
        requires
            a & b == a,
            b & c == b,
    ;
}

/// A subset holds no capability that the larger set lacks.
pub proof fn lemma_subset_holds_only_bits_of_the_larger_set(small: CapSet, large: CapSet, bit: u32)
    requires
        small.subset_of_spec(large),
        bit < 32,
        small.holds_spec(bit),
    ensures
        large.holds_spec(bit),
{
    let (a, b) = (small.0, large.0);
    assert((b >> bit) & 1 == 1) by (bit_vector)
        requires
            a & b == a,
            bit < 32,
            (a >> bit) & 1 == 1,
    ;
}

} // verus!
