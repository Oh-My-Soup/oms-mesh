use vstd::prelude::*;

#[cfg(verus_only)]
use crate::{
    caps::{CapSet, lemma_subset_holds_only_bits_of_the_larger_set, lemma_subset_transitive},
    chain::{
        DelegationHop, RootGrant, agent_denied_spec, caps_after_spec, chain_valid_spec,
        delegation_hops_spec, delegator_denied_spec, expiry_after_spec, holder_after_spec,
        hop_attenuates_spec, keeps_task_spec, lemma_chain_only_narrows, participant_denied_spec,
        participant_fenced_spec, request_allowed_spec, scope_after_spec, task_after_spec,
    },
    fence::{FenceState, fenced_spec},
    pattern::scope_admits_spec,
    policy::{
        PolicyRule, RuleEffect, allowed_caps_spec, denied_spec,
        lemma_allowed_bit_comes_from_a_rule, lemma_no_allow_rule_grants_nothing,
        policy_allows_spec,
    },
    principal::PrincipalId,
};

verus! {

/// Theorem 1: without an allow rule for a requested capability, nothing is allowed.
pub proof fn theorem_deny_by_default(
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
        !policy_allows_spec(rules, principal, member, target, requested),
{
    lemma_no_allow_rule_grants_nothing(rules, principal, member, target, requested);
    let (given, wanted) = (allowed_caps_spec(rules, principal, member, target).0, requested.0);
    if wanted != 0 {
        assert(wanted & given != wanted) by (bit_vector)
            requires
                given & wanted == 0,
                wanted != 0,
        ;
    }
}

/// Theorem 2: one matching deny rule is enough, whatever the other rules say and wherever it is.
pub proof fn theorem_deny_rule_dominates(
    rules: Seq<PolicyRule>,
    k: int,
    principal: PrincipalId,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
)
    requires
        0 <= k < rules.len(),
        rules[k].denies_spec(principal, member, target, requested),
    ensures
        !policy_allows_spec(rules, principal, member, target, requested),
{
    assert(denied_spec(rules, principal, member, target, requested));
}

/// Theorem 3: each capability that is allowed was requested, and is in an allow rule that matches.
pub proof fn theorem_every_granted_capability_has_a_rule(
    rules: Seq<PolicyRule>,
    principal: PrincipalId,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
    bit: u32,
)
    requires
        policy_allows_spec(rules, principal, member, target, requested),
        bit < 32,
        requested.holds_spec(bit),
    ensures
        exists|k: int|
            0 <= k < rules.len() && (#[trigger] rules[k]).effect == RuleEffect::Allow
                && rules[k].applies_spec(principal, member, target) && rules[k].caps.holds_spec(
                bit,
            ),
{
    lemma_subset_holds_only_bits_of_the_larger_set(
        requested,
        allowed_caps_spec(rules, principal, member, target),
        bit,
    );
    lemma_allowed_bit_comes_from_a_rule(rules, principal, member, target, bit);
}

/// Theorem 4: a request that is allowed at the end of a chain is within what the root and every
/// hop before the end had, in capabilities, lifetime and targets, and belongs to the task that they
/// were bound to.
pub proof fn theorem_delegation_never_widens(
    rules: Seq<PolicyRule>,
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fence: FenceState,
    now_ms: u64,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
    task: Option<Seq<u8>>,
    count: int,
)
    requires
        request_allowed_spec(rules, root, hops, fence, now_ms, member, target, requested, task),
        0 <= count <= hops.len(),
    ensures
        requested.subset_of_spec(caps_after_spec(root, hops, count)),
        now_ms < expiry_after_spec(root, hops, count),
        scope_admits_spec(scope_after_spec(root, hops, count), target),
        keeps_task_spec(task_after_spec(hops, count), task),
        requested.subset_of_spec(root.caps),
        now_ms < root.not_after_ms,
        scope_admits_spec(root.scope@, target),
        delegation_hops_spec(hops) <= root.max_hops,
{
    let end = hops.len() as int;
    lemma_chain_only_narrows(root, hops, count, end);
    lemma_subset_transitive(
        requested,
        caps_after_spec(root, hops, end),
        caps_after_spec(root, hops, count),
    );
    lemma_chain_only_narrows(root, hops, 0, end);
    lemma_subset_transitive(requested, caps_after_spec(root, hops, end), root.caps);
}

/// Theorem 5: a credential that is refused as stale or revoked is refused in every later state too,
/// at any time.
pub proof fn theorem_revocation_is_permanent(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    before: FenceState,
    after: FenceState,
    later_ms: u64,
)
    requires
        after.extends_spec(before),
        root.policy_epoch < before.policy_epoch || participant_fenced_spec(
            root,
            hops,
            before.fences@,
        ),
    ensures
        !chain_valid_spec(root, hops, after, later_ms),
{
    if participant_fenced_spec(root, hops, before.fences@) {
        if fenced_spec(before.fences@, root.subject, root.revocation_epoch) {
            assert(fenced_spec(after.fences@, root.subject, root.revocation_epoch));
        } else {
            let k = choose|k: int|
                0 <= k < hops.len() && fenced_spec(
                    before.fences@,
                    (#[trigger] hops[k]).delegate,
                    root.revocation_epoch,
                );
            assert(fenced_spec(after.fences@, hops[k].delegate, root.revocation_epoch));
        }
        assert(participant_fenced_spec(root, hops, after.fences@));
    }
}

/// Theorem 5, for a delegate: revoking anybody in the chain also ends what they passed on.
pub proof fn theorem_revoked_delegate_ends_the_chain(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    k: int,
    fence: FenceState,
    now_ms: u64,
)
    requires
        0 <= k < hops.len(),
        fenced_spec(fence.fences@, hops[k].delegate, root.revocation_epoch),
    ensures
        !chain_valid_spec(root, hops, fence, now_ms),
{
    assert(participant_fenced_spec(root, hops, fence.fences@));
}

/// Whoever is denied something cannot do it with a credential that somebody else passed on, and the
/// acting member cannot do it by getting a key and a credential of its own from its node.
pub proof fn theorem_denied_participant_ends_the_request(
    rules: Seq<PolicyRule>,
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fence: FenceState,
    now_ms: u64,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
    task: Option<Seq<u8>>,
    count: int,
)
    requires
        0 <= count <= hops.len(),
        denied_spec(rules, holder_after_spec(root, hops, count), member, target, requested),
    ensures
        !request_allowed_spec(rules, root, hops, fence, now_ms, member, target, requested, task),
{
    assert(participant_denied_spec(rules, root, hops, count, member, target, requested));
}

/// A member with a key of its own that is denied something cannot let another member do it: a
/// credential that ever went through its key is refused for that, whoever acts with it.
pub proof fn theorem_denied_agent_ends_the_request(
    rules: Seq<PolicyRule>,
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fence: FenceState,
    now_ms: u64,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
    task: Option<Seq<u8>>,
    k: int,
)
    requires
        0 <= k < hops.len(),
        hops[k].agent matches Some(name) && denied_spec(
            rules,
            hops[k].signer,
            name@,
            target,
            requested,
        ),
    ensures
        !request_allowed_spec(rules, root, hops, fence, now_ms, member, target, requested, task),
{
    assert(agent_denied_spec(rules, hops[k], target, requested));
}

/// A member that is denied something cannot bypass that deny by delegating rights to another
/// principal: any credential whose chain records that member as a delegator is refused, whoever
/// acts with it.
pub proof fn theorem_denied_delegator_ends_the_request(
    rules: Seq<PolicyRule>,
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fence: FenceState,
    now_ms: u64,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
    task: Option<Seq<u8>>,
    k: int,
    j: int,
)
    requires
        0 <= k < hops.len(),
        0 <= j < hops[k].delegators@.len(),
        denied_spec(rules, hops[k].signer, hops[k].delegators@[j]@, target, requested),
    ensures
        !request_allowed_spec(rules, root, hops, fence, now_ms, member, target, requested, task),
{
    assert(delegator_denied_spec(rules, hops[k], target, requested));
}

/// The holder of a chain cannot turn it into one for somebody else without signing for it: each hop
/// names the holder before it as its signer.
pub proof fn theorem_only_the_holder_delegates(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fence: FenceState,
    now_ms: u64,
    k: int,
)
    requires
        chain_valid_spec(root, hops, fence, now_ms),
        0 <= k < hops.len(),
    ensures
        k == 0 ==> hops[k].signer == root.subject,
        k > 0 ==> hops[k].signer == hops[k - 1].delegate,
{
    assert(hop_attenuates_spec(root, hops, k));
}

} // verus!
