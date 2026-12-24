use vstd::prelude::*;

#[cfg(verus_only)]
use crate::caps::lemma_subset_reflexive;
use crate::{
    bytes::bytes_equal, caps::CapSet, error::MeshKernelError, pattern::Pattern,
    principal::PrincipalId,
};

verus! {

#[derive(Debug, Clone, Copy)]
pub enum RuleEffect {
    Allow,
    Deny,
}

/// Whom a rule speaks about.
#[derive(Debug)]
pub enum SubjectPattern {
    /// Everybody whose identity was proved. There is no pattern for anybody else.
    AnyAuthenticated,
    /// A principal, whichever of its members acts.
    Principal(PrincipalId),
    /// One member of a principal.
    Member {
        principal: PrincipalId,
        member: Vec<u8>,
    },
}

impl SubjectPattern {
    pub open spec fn matches_spec(self, principal: PrincipalId, member: Seq<u8>) -> bool {
        match self {
            SubjectPattern::AnyAuthenticated => true,
            SubjectPattern::Principal(expected) => expected == principal,
            SubjectPattern::Member { principal: expected, member: name } => expected == principal
                && name@ == member,
        }
    }

    pub fn matches(&self, principal: &PrincipalId, member: &[u8]) -> (res: bool)
        ensures
            res == self.matches_spec(*principal, member@),
    {
        match self {
            SubjectPattern::AnyAuthenticated => true,
            SubjectPattern::Principal(expected) => expected.equals(principal),
            SubjectPattern::Member { principal: expected, member: name } => expected.equals(
                principal,
            ) && bytes_equal(name.as_slice(), member),
        }
    }
}

#[derive(Debug)]
pub struct PolicyRule {
    pub effect: RuleEffect,
    pub subject: SubjectPattern,
    pub target: Pattern,
    pub caps: CapSet,
}

impl PolicyRule {
    /// The rule speaks about this subject and this target.
    pub open spec fn applies_spec(
        self,
        principal: PrincipalId,
        member: Seq<u8>,
        target: Seq<u8>,
    ) -> bool {
        self.subject.matches_spec(principal, member) && self.target.matches_spec(target)
    }

    /// The rule allows at least one of the requested capabilities.
    pub open spec fn allows_spec(
        self,
        principal: PrincipalId,
        member: Seq<u8>,
        target: Seq<u8>,
        requested: CapSet,
    ) -> bool {
        &&& self.effect == RuleEffect::Allow
        &&& self.applies_spec(principal, member, target)
        &&& self.caps.overlaps_spec(requested)
    }

    /// The rule denies at least one of the requested capabilities.
    pub open spec fn denies_spec(
        self,
        principal: PrincipalId,
        member: Seq<u8>,
        target: Seq<u8>,
        requested: CapSet,
    ) -> bool {
        &&& self.effect == RuleEffect::Deny
        &&& self.applies_spec(principal, member, target)
        &&& self.caps.overlaps_spec(requested)
    }

    pub fn applies(&self, principal: &PrincipalId, member: &[u8], target: &[u8]) -> (res: bool)
        ensures
            res == self.applies_spec(*principal, member@, target@),
    {
        self.subject.matches(principal, member) && self.target.matches(target)
    }
}

/// Some rule denies one of the requested capabilities.
pub open spec fn denied_spec(
    rules: Seq<PolicyRule>,
    principal: PrincipalId,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
) -> bool {
    exists|k: int|
        0 <= k < rules.len() && (#[trigger] rules[k]).denies_spec(
            principal,
            member,
            target,
            requested,
        )
}

/// All capabilities that the allow rules for this subject and target give together.
pub open spec fn allowed_caps_spec(
    rules: Seq<PolicyRule>,
    principal: PrincipalId,
    member: Seq<u8>,
    target: Seq<u8>,
) -> CapSet
    decreases rules.len(),
{
    if rules.len() == 0 {
        CapSet(0)
    } else {
        let earlier = allowed_caps_spec(rules.drop_last(), principal, member, target);
        let rule = rules.last();
        if rule.effect == RuleEffect::Allow && rule.applies_spec(principal, member, target) {
            CapSet(earlier.0 | rule.caps.0)
        } else {
            earlier
        }
    }
}

/// The request names a capability, allow rules cover all of them, and no rule denies any.
pub open spec fn policy_allows_spec(
    rules: Seq<PolicyRule>,
    principal: PrincipalId,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
) -> bool {
    &&& requested.0 != 0
    &&& requested.subset_of_spec(allowed_caps_spec(rules, principal, member, target))
    &&& !denied_spec(rules, principal, member, target, requested)
}

/// The answer of [`authorize`].
#[derive(Debug, Clone, Copy)]
pub enum PolicyDecision {
    Allow {
        granted: CapSet,
    },
    Deny {
        reason: MeshKernelError,
    },
}

/// If no allow rule covers a requested capability, the allow rules give none of them.
pub proof fn lemma_no_allow_rule_grants_nothing(
    rules: Seq<PolicyRule>,
    principal: PrincipalId,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
)
    requires
        forall|k: int|
            0 <= k < rules.len() ==> !(#[trigger] rules[k]).allows_spec(
                principal,
                member,
                target,
                requested,
            ),
    ensures
        allowed_caps_spec(rules, principal, member, target).0 & requested.0 == 0,
    decreases rules.len(),
{
    let wanted = requested.0;
    if rules.len() == 0 {
        assert(0u32 & wanted == 0) by (bit_vector);
    } else {
        let earlier_rules = rules.drop_last();
        assert forall|k: int| 0 <= k < earlier_rules.len() implies !(
        #[trigger] earlier_rules[k]).allows_spec(principal, member, target, requested) by {
            assert(earlier_rules[k] == rules[k]);
        };
        lemma_no_allow_rule_grants_nothing(earlier_rules, principal, member, target, requested);
        let rule = rules.last();
        assert(rule == rules[rules.len() - 1]);
        assert(!rule.allows_spec(principal, member, target, requested));
        if rule.effect == RuleEffect::Allow && rule.applies_spec(principal, member, target) {
            let earlier = allowed_caps_spec(earlier_rules, principal, member, target).0;
            let added = rule.caps.0;
            assert((earlier | added) & wanted == 0) by (bit_vector)
                requires
                    earlier & wanted == 0,
                    added & wanted == 0,
            ;
        }
    }
}

/// Every capability that the allow rules give together comes from one of them.
pub proof fn lemma_allowed_bit_comes_from_a_rule(
    rules: Seq<PolicyRule>,
    principal: PrincipalId,
    member: Seq<u8>,
    target: Seq<u8>,
    bit: u32,
)
    requires
        bit < 32,
        allowed_caps_spec(rules, principal, member, target).holds_spec(bit),
    ensures
        exists|k: int|
            0 <= k < rules.len() && (#[trigger] rules[k]).effect == RuleEffect::Allow
                && rules[k].applies_spec(principal, member, target) && rules[k].caps.holds_spec(
                bit,
            ),
    decreases rules.len(),
{
    if rules.len() == 0 {
        assert((0u32 >> bit) & 1 == 0) by (bit_vector);
    } else {
        let earlier_rules = rules.drop_last();
        let earlier = allowed_caps_spec(earlier_rules, principal, member, target);
        let rule = rules.last();
        if rule.effect == RuleEffect::Allow && rule.applies_spec(principal, member, target) {
            let (old_bits, new_bits) = (earlier.0, rule.caps.0);
            assert((old_bits >> bit) & 1 == 1 || (new_bits >> bit) & 1 == 1) by (bit_vector)
                requires
                    bit < 32,
                    ((old_bits | new_bits) >> bit) & 1 == 1,
            ;
            if rule.caps.holds_spec(bit) {
                assert(rules[rules.len() - 1] == rule);
                return;
            }
        }
        assert(earlier.holds_spec(bit));
        lemma_allowed_bit_comes_from_a_rule(earlier_rules, principal, member, target, bit);
        let k = choose|k: int|
            0 <= k < earlier_rules.len() && (#[trigger] earlier_rules[k]).effect
                == RuleEffect::Allow && earlier_rules[k].applies_spec(principal, member, target)
                && earlier_rules[k].caps.holds_spec(bit);
        assert(rules[k] == earlier_rules[k]);
    }
}

/// Whether a rule denies one of the requested capabilities.
pub fn is_denied(
    rules: &[PolicyRule],
    principal: &PrincipalId,
    member: &[u8],
    target: &[u8],
    requested: CapSet,
) -> (res: bool)
    ensures
        res == denied_spec(rules@, *principal, member@, target@, requested),
{
    let mut idx: usize = 0;
    while idx < rules.len()
        invariant
            0 <= idx <= rules@.len(),
            forall|k: int|
                0 <= k < idx ==> !(#[trigger] rules@[k]).denies_spec(
                    *principal,
                    member@,
                    target@,
                    requested,
                ),
        decreases rules.len() - idx,
    {
        let rule = &rules[idx];
        let is_deny = match rule.effect {
            RuleEffect::Deny => true,
            RuleEffect::Allow => false,
        };
        if is_deny && rule.caps.overlaps(requested) && rule.applies(principal, member, target) {
            assert(rules@[idx as int].denies_spec(*principal, member@, target@, requested));
            return true;
        }
        idx = idx + 1;
    }
    false
}

/// Decides whether the policy lets a subject use all `requested` capabilities on `target`.
///
/// The answer is `Deny` unless allow rules cover the whole request, and always `Deny` if a deny
/// rule covers any part of it. The order of the rules does not matter.
pub fn authorize(
    rules: &[PolicyRule],
    principal: &PrincipalId,
    member: &[u8],
    target: &[u8],
    requested: CapSet,
) -> (decision: PolicyDecision)
    ensures
        decision is Allow <==> policy_allows_spec(
            rules@,
            *principal,
            member@,
            target@,
            requested,
        ),
        decision is Allow ==> {
            &&& decision->granted == requested
            &&& decision->granted.subset_of_spec(requested)
            &&& decision->granted.subset_of_spec(
                allowed_caps_spec(rules@, *principal, member@, target@),
            )
        },
        (forall|k: int|
            0 <= k < rules@.len() ==> !(#[trigger] rules@[k]).allows_spec(
                *principal,
                member@,
                target@,
                requested,
            )) ==> decision is Deny,
        denied_spec(rules@, *principal, member@, target@, requested) ==> decision is Deny,
        decision matches PolicyDecision::Deny { reason } ==> reason == if requested.0 == 0 {
            MeshKernelError::EmptyRequest
        } else if denied_spec(rules@, *principal, member@, target@, requested) {
            MeshKernelError::ExplicitDeny
        } else {
            MeshKernelError::NoMatchingAllow
        },
{
    proof {
        lemma_subset_reflexive(requested);
    }
    if requested.is_empty() {
        return PolicyDecision::Deny { reason: MeshKernelError::EmptyRequest };
    }
    if is_denied(rules, principal, member, target, requested) {
        return PolicyDecision::Deny { reason: MeshKernelError::ExplicitDeny };
    }
    let mut allowed = CapSet::new(0);
    let mut idx: usize = 0;
    assert(rules@.take(0) =~= Seq::<PolicyRule>::empty());
    while idx < rules.len()
        invariant
            0 <= idx <= rules@.len(),
            allowed == allowed_caps_spec(
                rules@.take(idx as int),
                *principal,
                member@,
                target@,
            ),
        decreases rules.len() - idx,
    {
        let rule = &rules[idx];
        let is_allow = match rule.effect {
            RuleEffect::Allow => true,
            RuleEffect::Deny => false,
        };
        proof {
            let next = rules@.take(idx + 1);
            assert(next.drop_last() =~= rules@.take(idx as int));
            assert(next.last() == rules@[idx as int]);
        }
        if is_allow && rule.applies(principal, member, target) {
            allowed = allowed.union(rule.caps);
        }
        idx = idx + 1;
    }
    proof {
        assert(rules@.take(rules@.len() as int) =~= rules@);
        if forall|k: int|
            0 <= k < rules@.len() ==> !(#[trigger] rules@[k]).allows_spec(
                *principal,
                member@,
                target@,
                requested,
            ) {
            lemma_no_allow_rule_grants_nothing(rules@, *principal, member@, target@, requested);
            let (given, wanted) = (allowed.0, requested.0);
            assert(wanted & given != wanted) by (bit_vector)
                requires
                    given & wanted == 0,
                    wanted != 0,
            ;
        }
    }
    if requested.subset_of(allowed) {
        PolicyDecision::Allow { granted: requested }
    } else {
        PolicyDecision::Deny { reason: MeshKernelError::NoMatchingAllow }
    }
}

} // verus!
