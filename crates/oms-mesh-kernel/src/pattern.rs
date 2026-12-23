use vstd::prelude::*;

#[cfg(verus_only)]
use crate::bytes::has_prefix_spec;
use crate::bytes::{bytes_equal, has_prefix};

verus! {

/// Which targets a rule or a credential speaks about. Targets are compared byte for byte.
#[derive(Debug)]
pub enum Pattern {
    /// Every target.
    Any,
    /// Exactly this target.
    Exact(Vec<u8>),
    /// Every target that begins with these bytes.
    Prefix(Vec<u8>),
}

impl Pattern {
    pub open spec fn matches_spec(self, target: Seq<u8>) -> bool {
        match self {
            Pattern::Any => true,
            Pattern::Exact(text) => text@ == target,
            Pattern::Prefix(text) => has_prefix_spec(target, text@),
        }
    }

    /// Whether `self` is at least as wide as `narrower`, decided from the text of both.
    pub open spec fn covers_spec(self, narrower: Pattern) -> bool {
        match (self, narrower) {
            (Pattern::Any, _) => true,
            (Pattern::Exact(wide), Pattern::Exact(narrow)) => wide@ == narrow@,
            (Pattern::Prefix(wide), Pattern::Exact(narrow)) => has_prefix_spec(narrow@, wide@),
            (Pattern::Prefix(wide), Pattern::Prefix(narrow)) => has_prefix_spec(narrow@, wide@),
            _ => false,
        }
    }

    pub fn matches(&self, target: &[u8]) -> (res: bool)
        ensures
            res == self.matches_spec(target@),
    {
        match self {
            Pattern::Any => true,
            Pattern::Exact(text) => bytes_equal(text.as_slice(), target),
            Pattern::Prefix(text) => has_prefix(target, text.as_slice()),
        }
    }

    /// `true` only if every target of `narrower` is also a target of `self`.
    pub fn covers(&self, narrower: &Pattern) -> (res: bool)
        ensures
            res == self.covers_spec(*narrower),
            res ==> forall|target: Seq<u8>|
                #![trigger narrower.matches_spec(target)]
                narrower.matches_spec(target) ==> self.matches_spec(target),
    {
        proof {
            if self.covers_spec(*narrower) {
                lemma_covers_is_sound(*self, *narrower);
            }
        }
        match (self, narrower) {
            (Pattern::Any, _) => true,
            (Pattern::Exact(wide), Pattern::Exact(narrow)) => bytes_equal(
                wide.as_slice(),
                narrow.as_slice(),
            ),
            (Pattern::Prefix(wide), Pattern::Exact(narrow)) => has_prefix(
                narrow.as_slice(),
                wide.as_slice(),
            ),
            (Pattern::Prefix(wide), Pattern::Prefix(narrow)) => has_prefix(
                narrow.as_slice(),
                wide.as_slice(),
            ),
            _ => false,
        }
    }
}

/// Some pattern of the scope matches the target. An empty scope admits nothing.
pub open spec fn scope_admits_spec(scope: Seq<Pattern>, target: Seq<u8>) -> bool {
    exists|k: int| 0 <= k < scope.len() && (#[trigger] scope[k]).matches_spec(target)
}

/// Every pattern of `child` is covered by a pattern of `parent`.
pub open spec fn scope_within_spec(child: Seq<Pattern>, parent: Seq<Pattern>) -> bool {
    forall|i: int|
        0 <= i < child.len() ==> pattern_covered_spec(parent, #[trigger] child[i])
}

/// Some pattern of `parent` covers `narrower`.
pub open spec fn pattern_covered_spec(parent: Seq<Pattern>, narrower: Pattern) -> bool {
    exists|j: int| 0 <= j < parent.len() && (#[trigger] parent[j]).covers_spec(narrower)
}

pub proof fn lemma_covers_is_sound(wide: Pattern, narrow: Pattern)
    requires
        wide.covers_spec(narrow),
    ensures
        forall|target: Seq<u8>|
            #![trigger narrow.matches_spec(target)]
            narrow.matches_spec(target) ==> wide.matches_spec(target),
{
    assert forall|target: Seq<u8>| #![trigger narrow.matches_spec(target)] narrow.matches_spec(
        target,
    ) implies wide.matches_spec(target) by {
        match (wide, narrow) {
            (Pattern::Prefix(outer), Pattern::Prefix(inner)) => {
                assert forall|k: int|
                    0 <= k < outer@.len() implies target[k] == #[trigger] outer@[k] by {
                    assert(inner@[k] == outer@[k]);
                };
            },
            _ => {},
        }
    };
}

/// A scope that lies within another admits no further target.
pub proof fn lemma_scope_within_admits_no_more(
    child: Seq<Pattern>,
    parent: Seq<Pattern>,
    target: Seq<u8>,
)
    requires
        scope_within_spec(child, parent),
        scope_admits_spec(child, target),
    ensures
        scope_admits_spec(parent, target),
{
    let i = choose|k: int| 0 <= k < child.len() && (#[trigger] child[k]).matches_spec(target);
    assert(pattern_covered_spec(parent, child[i]));
    let j = choose|j: int| 0 <= j < parent.len() && (#[trigger] parent[j]).covers_spec(child[i]);
    lemma_covers_is_sound(parent[j], child[i]);
    assert(parent[j].matches_spec(target));
}

/// Whether some pattern of the scope matches the target.
pub fn scope_admits(scope: &[Pattern], target: &[u8]) -> (res: bool)
    ensures
        res == scope_admits_spec(scope@, target@),
{
    let mut idx: usize = 0;
    while idx < scope.len()
        invariant
            0 <= idx <= scope@.len(),
            forall|k: int| 0 <= k < idx ==> !(#[trigger] scope@[k]).matches_spec(target@),
        decreases scope.len() - idx,
    {
        if scope[idx].matches(target) {
            assert(scope@[idx as int].matches_spec(target@));
            return true;
        }
        idx = idx + 1;
    }
    false
}

fn pattern_covered(parent: &[Pattern], narrower: &Pattern) -> (res: bool)
    ensures
        res == pattern_covered_spec(parent@, *narrower),
{
    let mut idx: usize = 0;
    while idx < parent.len()
        invariant
            0 <= idx <= parent@.len(),
            forall|j: int| 0 <= j < idx ==> !(#[trigger] parent@[j]).covers_spec(*narrower),
        decreases parent.len() - idx,
    {
        if parent[idx].covers(narrower) {
            assert(parent@[idx as int].covers_spec(*narrower));
            return true;
        }
        idx = idx + 1;
    }
    false
}

/// Whether `child` admits only targets that `parent` admits, decided pattern by pattern.
///
/// The answer can be `false` for a child that is in fact narrower, for example when two patterns
/// of the parent cover one of the child only together. It is never wrongly `true`.
pub fn scope_within(child: &[Pattern], parent: &[Pattern]) -> (res: bool)
    ensures
        res == scope_within_spec(child@, parent@),
{
    let mut idx: usize = 0;
    while idx < child.len()
        invariant
            0 <= idx <= child@.len(),
            forall|i: int| 0 <= i < idx ==> pattern_covered_spec(parent@, #[trigger] child@[i]),
        decreases child.len() - idx,
    {
        if !pattern_covered(parent, &child[idx]) {
            assert(!pattern_covered_spec(parent@, child@[idx as int]));
            return false;
        }
        idx = idx + 1;
    }
    true
}

} // verus!
