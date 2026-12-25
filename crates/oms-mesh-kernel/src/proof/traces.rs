use vstd::prelude::*;

use crate::{
    caps::CapSet,
    chain::{Access, DelegationHop, EffectiveGrant, RootGrant, authorize_request, evaluate_chain},
    error::MeshKernelError,
    fence::FenceState,
    mailbox::{BoundedMailbox, SequenceGate},
    pattern::Pattern,
    policy::{PolicyDecision, PolicyRule, RuleEffect, SubjectPattern, authorize},
    principal::PrincipalId,
    wait_graph::{WaitEdge, check_wait_edge_acyclic},
    wait_state::{MemberActivity, WaitSource, check_wait_admission, find_hanging_wait},
    wake::{FrameFlags, automatic_reply},
};
#[cfg(verus_only)]
use crate::{
    chain::{
        allowed_member_spec, chain_valid_spec, delegation_hops_spec, delegator_denied_spec,
        hop_attenuates_spec, is_self_hop_spec, participant_denied_spec, stays_with_root_spec,
    },
    fence::fenced_spec,
    pattern::{pattern_covered_spec, scope_admits_spec, scope_within_spec},
    policy::{allowed_caps_spec, denied_spec},
    wait_graph::{has_edge_spec, path_step_spec, reaches_spec, wait_path_spec},
    wait_state::{wait_edges_in_range_spec, wait_state_live_spec},
};

verus! {

/// The first capability of the traces.
pub const READ: u32 = 1;

/// The second capability of the traces.
pub const WRITE: u32 = 2;

fn allow_read(subject: PrincipalId) -> (rule: PolicyRule)
    ensures
        rule.effect == RuleEffect::Allow,
        rule.subject == SubjectPattern::Principal(subject),
        rule.target == Pattern::Any,
        rule.caps == CapSet(READ),
{
    PolicyRule {
        effect: RuleEffect::Allow,
        subject: SubjectPattern::Principal(subject),
        target: Pattern::Any,
        caps: CapSet(READ),
    }
}

/// What one rule of [`allow_read`] adds up to.
proof fn lemma_one_rule_allows_read(rules: Seq<PolicyRule>, subject: PrincipalId, target: Seq<u8>)
    requires
        rules.len() == 1,
        rules[0].effect == RuleEffect::Allow,
        rules[0].subject == SubjectPattern::Principal(subject),
        rules[0].target == Pattern::Any,
        rules[0].caps == CapSet(READ),
    ensures
        CapSet(READ).subset_of_spec(allowed_caps_spec(rules, subject, Seq::empty(), target)),
{
    assert(rules.drop_last() =~= Seq::<PolicyRule>::empty());
    assert(rules.last() == rules[0]);
    reveal_with_fuel(allowed_caps_spec, 3);
    assert(1u32 & (0u32 | 1u32) == 1u32) by (bit_vector);
}

/// Without a rule nothing is allowed. A rule allows the request, and a deny rule takes it away.
pub fn verified_trace_policy() -> (res: (PolicyDecision, PolicyDecision, PolicyDecision))
    ensures
        res.0 == (PolicyDecision::Deny { reason: MeshKernelError::NoMatchingAllow }),
        res.1 == (PolicyDecision::Allow { granted: CapSet(READ) }),
        res.2 == (PolicyDecision::Deny { reason: MeshKernelError::ExplicitDeny }),
{
    let alice = PrincipalId::from_fill(1);
    let member: Vec<u8> = Vec::new();
    assert(member@ =~= Seq::<u8>::empty());
    let mut target: Vec<u8> = Vec::new();
    target.push(35);
    let requested = CapSet(READ);
    let mut rules: Vec<PolicyRule> = Vec::new();
    let nothing = authorize(
        rules.as_slice(),
        &alice,
        member.as_slice(),
        target.as_slice(),
        requested,
    );
    rules.push(allow_read(alice));
    proof {
        lemma_one_rule_allows_read(rules@, alice, target@);
        assert(!denied_spec(rules@, alice, member@, target@, requested));
    }
    let allowed = authorize(
        rules.as_slice(),
        &alice,
        member.as_slice(),
        target.as_slice(),
        requested,
    );
    rules.push(
        PolicyRule {
            effect: RuleEffect::Deny,
            subject: SubjectPattern::AnyAuthenticated,
            target: Pattern::Any,
            caps: CapSet(READ | WRITE),
        },
    );
    proof {
        assert((1u32 | 2u32) & 1u32 != 0u32) by (bit_vector);
        assert(rules@[1].denies_spec(alice, member@, target@, requested));
        assert(denied_spec(rules@, alice, member@, target@, requested));
    }
    let denied = authorize(
        rules.as_slice(),
        &alice,
        member.as_slice(),
        target.as_slice(),
        requested,
    );
    (nothing, allowed, denied)
}

/// A grant of `READ` on everything, from time 0 to 1000, that can be passed on twice.
fn root_for(subject: PrincipalId) -> (root: RootGrant)
    ensures
        root.subject == subject,
        root.caps == CapSet(READ),
        root.scope@ =~= seq![Pattern::Any],
        root.not_before_ms == 0,
        root.not_after_ms == 1_000,
        root.policy_epoch == 1,
        root.revocation_epoch == 1,
        root.max_hops == 2,
{
    let mut scope: Vec<Pattern> = Vec::new();
    scope.push(Pattern::Any);
    RootGrant {
        subject,
        caps: CapSet(READ),
        scope,
        not_before_ms: 0,
        not_after_ms: 1_000,
        policy_epoch: 1,
        revocation_epoch: 1,
        max_hops: 2,
    }
}

/// Passes `caps` on for the one target `#`, until time 500.
fn pass_on(from: PrincipalId, to: PrincipalId, caps: CapSet) -> (hops: Vec<DelegationHop>)
    ensures
        hops@.len() == 1,
        hops@[0].signer == from,
        hops@[0].delegate == to,
        hops@[0].agent is None,
        hops@[0].delegators@.len() == 0,
        hops@[0].caps == caps,
        hops@[0].scope@.len() == 1,
        hops@[0].scope@[0] matches Pattern::Exact(text) && text@ == seq![35u8],
        hops@[0].not_after_ms == 500,
        hops@[0].task is None,
{
    let mut exact: Vec<u8> = Vec::new();
    exact.push(35);
    assert(exact@ =~= seq![35u8]);
    let mut scope: Vec<Pattern> = Vec::new();
    scope.push(Pattern::Exact(exact));
    let mut hops: Vec<DelegationHop> = Vec::new();
    hops.push(
        DelegationHop {
            signer: from,
            delegate: to,
            agent: None,
            delegators: Vec::new(),
            caps,
            scope,
            not_after_ms: 500,
            task: None,
        },
    );
    hops
}

/// The holder of a grant passes part of it on, and the delegate can use that part. A chain that
/// claims a further capability is refused, and the good chain too once the delegate is revoked.
pub fn verified_trace_delegation() -> (res: (
    Result<EffectiveGrant, MeshKernelError>,
    Result<EffectiveGrant, MeshKernelError>,
    Result<EffectiveGrant, MeshKernelError>,
))
    ensures
        res.0 matches Ok(grant) && grant.caps == CapSet(READ) && grant.not_after_ms == 500
            && grant.hops == 1,
        res.1 == Err::<EffectiveGrant, MeshKernelError>(
            MeshKernelError::CapabilityEscalation { hop: 0 },
        ),
        res.2 == Err::<EffectiveGrant, MeshKernelError>(MeshKernelError::Revoked),
{
    let alice = PrincipalId::from_fill(1);
    let bob = PrincipalId::from_fill(2);
    assert(alice.0@[0] != bob.0@[0]);
    let root = root_for(alice);
    let hops = pass_on(alice, bob, CapSet(READ));
    let mut fence = FenceState::new();
    let member: Vec<u8> = Vec::new();
    assert(member@ =~= Seq::<u8>::empty());
    let mut target: Vec<u8> = Vec::new();
    target.push(35);
    assert(target@ =~= seq![35u8]);
    let mut rules: Vec<PolicyRule> = Vec::new();
    rules.push(allow_read(alice));
    proof {
        reveal_with_fuel(delegation_hops_spec, 3);
        assert(1u32 & 1u32 == 1u32) by (bit_vector);
        assert(hops@.drop_last() =~= Seq::<DelegationHop>::empty());
        assert(hops@.last() == hops@[0]);
        assert(!is_self_hop_spec(hops@[0]));
        assert(delegation_hops_spec(hops@) == 1);
        assert(root.scope@[0].covers_spec(hops@[0].scope@[0]));
        assert(pattern_covered_spec(root.scope@, hops@[0].scope@[0]));
        assert(scope_within_spec(hops@[0].scope@, root.scope@));
        assert(hop_attenuates_spec(root, hops@, 0));
        assert(chain_valid_spec(root, hops@, fence, 100));
        assert(hops@[0].scope@[0].matches_spec(target@));
        assert(scope_admits_spec(hops@[0].scope@, target@));
        assert(!stays_with_root_spec(root, hops@));
        assert(allowed_member_spec(root, hops@, member@) =~= Seq::<u8>::empty());
        lemma_one_rule_allows_read(rules@, alice, target@);
        assert forall|count: int| 0 <= count <= hops@.len() implies !(
        #[trigger] participant_denied_spec(
            rules@,
            root,
            hops@,
            count,
            member@,
            target@,
            CapSet(READ),
        )) by {};
    }
    let used = authorize_request(
        rules.as_slice(),
        &root,
        hops.as_slice(),
        &fence,
        100,
        Access {
            member: member.as_slice(),
            target: target.as_slice(),
            requested: CapSet(READ),
            task: None,
        },
    );

    let greedy = pass_on(alice, bob, CapSet(READ | WRITE));
    proof {
        reveal_with_fuel(delegation_hops_spec, 3);
        assert(greedy@.drop_last() =~= Seq::<DelegationHop>::empty());
        assert(greedy@.last() == greedy@[0]);
        assert(!is_self_hop_spec(greedy@[0]));
        assert(delegation_hops_spec(greedy@) == 1);
        assert((1u32 | 2u32) & 1u32 != (1u32 | 2u32)) by (bit_vector);
        assert(root.scope@[0].covers_spec(greedy@[0].scope@[0]));
        assert(pattern_covered_spec(root.scope@, greedy@[0].scope@[0]));
        assert(scope_within_spec(greedy@[0].scope@, root.scope@));
        assert(!hop_attenuates_spec(root, greedy@, 0));
    }
    let escalated = evaluate_chain(&root, greedy.as_slice(), &fence, 100);

    fence.revoke_forever(bob);
    assert(fenced_spec(fence.fences@, hops@[0].delegate, root.revocation_epoch));
    let revoked = evaluate_chain(&root, hops.as_slice(), &fence, 100);
    (used, escalated, revoked)
}

/// A credential with a recorded delegator can still be used when a deny rule targets another
/// member, and is refused once a deny rule targets the recorded delegator.
pub fn verified_trace_delegator_deny() -> (res: (
    Result<EffectiveGrant, MeshKernelError>,
    Result<EffectiveGrant, MeshKernelError>,
))
    ensures
        res.0 matches Ok(grant) && grant.caps == CapSet(READ) && grant.not_after_ms == 500
            && grant.hops == 1,
        res.1 is Err,
{
    let alice = PrincipalId::from_fill(1);
    let bob = PrincipalId::from_fill(2);
    assert(alice.0@[0] != bob.0@[0]);
    let root = root_for(alice);
    let mut exact: Vec<u8> = Vec::new();
    exact.push(35);
    assert(exact@ =~= seq![35u8]);
    let mut scope: Vec<Pattern> = Vec::new();
    scope.push(Pattern::Exact(exact));
    let mut delegator: Vec<u8> = Vec::new();
    delegator.push(97);
    assert(delegator@ =~= seq![97u8]);
    let mut delegators: Vec<Vec<u8>> = Vec::new();
    delegators.push(delegator);
    let mut hops: Vec<DelegationHop> = Vec::new();
    hops.push(
        DelegationHop {
            signer: alice,
            delegate: bob,
            agent: None,
            delegators,
            caps: CapSet(READ),
            scope,
            not_after_ms: 500,
            task: None,
        },
    );
    let fence = FenceState::new();
    let member: Vec<u8> = Vec::new();
    assert(member@ =~= Seq::<u8>::empty());
    let mut target: Vec<u8> = Vec::new();
    target.push(35);
    assert(target@ =~= seq![35u8]);
    let mut other_member: Vec<u8> = Vec::new();
    other_member.push(98);
    assert(other_member@ =~= seq![98u8]);
    let mut rules: Vec<PolicyRule> = Vec::new();
    rules.push(allow_read(alice));
    rules.push(
        PolicyRule {
            effect: RuleEffect::Deny,
            subject: SubjectPattern::Member { principal: alice, member: other_member },
            target: Pattern::Any,
            caps: CapSet(READ),
        },
    );
    proof {
        reveal_with_fuel(delegation_hops_spec, 3);
        assert(1u32 & 1u32 == 1u32) by (bit_vector);
        assert(hops@.drop_last() =~= Seq::<DelegationHop>::empty());
        assert(hops@.last() == hops@[0]);
        assert(!is_self_hop_spec(hops@[0]));
        assert(delegation_hops_spec(hops@) == 1);
        assert(root.scope@[0].covers_spec(hops@[0].scope@[0]));
        assert(pattern_covered_spec(root.scope@, hops@[0].scope@[0]));
        assert(scope_within_spec(hops@[0].scope@, root.scope@));
        assert(hop_attenuates_spec(root, hops@, 0));
        assert(chain_valid_spec(root, hops@, fence, 100));
        assert(hops@[0].scope@[0].matches_spec(target@));
        assert(scope_admits_spec(hops@[0].scope@, target@));
        assert(!stays_with_root_spec(root, hops@));
        assert(allowed_member_spec(root, hops@, member@) =~= Seq::<u8>::empty());
        assert(rules@.drop_last().len() == 1);
        assert(rules@.drop_last()[0] == rules@[0]);
        lemma_one_rule_allows_read(rules@.drop_last(), alice, target@);
        reveal_with_fuel(allowed_caps_spec, 2);
        assert(rules@.last() == rules@[1]);
        assert(CapSet(READ).subset_of_spec(allowed_caps_spec(rules@, alice, Seq::empty(), target@)));
        assert(member@.len() == 0);
        assert(!rules@[1].denies_spec(alice, member@, target@, CapSet(READ)));
        assert(!rules@[1].denies_spec(bob, member@, target@, CapSet(READ)));
        assert(hops@[0].delegators@[0]@[0] != 98u8);
        assert(hops@[0].delegators@[0]@ != seq![98u8]);
        assert(!rules@[1].denies_spec(alice, hops@[0].delegators@[0]@, target@, CapSet(READ)));
        assert(!denied_spec(rules@, alice, member@, target@, CapSet(READ)));
        assert(!denied_spec(rules@, bob, member@, target@, CapSet(READ)));
        assert(!denied_spec(rules@, alice, hops@[0].delegators@[0]@, target@, CapSet(READ)));
        assert forall|count: int| 0 <= count <= hops@.len() implies !(
        #[trigger] participant_denied_spec(
            rules@,
            root,
            hops@,
            count,
            member@,
            target@,
            CapSet(READ),
        )) by {};
        assert(!delegator_denied_spec(rules@, hops@[0], target@, CapSet(READ)));
    }
    let allowed = authorize_request(
        rules.as_slice(),
        &root,
        hops.as_slice(),
        &fence,
        100,
        Access {
            member: member.as_slice(),
            target: target.as_slice(),
            requested: CapSet(READ),
            task: None,
        },
    );

    let mut denied_delegator: Vec<u8> = Vec::new();
    denied_delegator.push(97);
    assert(denied_delegator@ =~= seq![97u8]);
    rules.push(
        PolicyRule {
            effect: RuleEffect::Deny,
            subject: SubjectPattern::Member { principal: alice, member: denied_delegator },
            target: Pattern::Any,
            caps: CapSet(READ),
        },
    );
    proof {
        assert(1u32 & 1u32 != 0u32) by (bit_vector);
        assert(rules@[2].denies_spec(
            hops@[0].signer,
            hops@[0].delegators@[0]@,
            target@,
            CapSet(READ),
        ));
        assert(denied_spec(rules@, hops@[0].signer, hops@[0].delegators@[0]@, target@, CapSet(READ)));
        assert(delegator_denied_spec(rules@, hops@[0], target@, CapSet(READ)));
    }
    let denied = authorize_request(
        rules.as_slice(),
        &root,
        hops.as_slice(),
        &fence,
        100,
        Access {
            member: member.as_slice(),
            target: target.as_slice(),
            requested: CapSet(READ),
            task: None,
        },
    );
    (allowed, denied)
}

/// The first wait is admitted. The wait in the other direction would close a cycle.
pub fn verified_trace_wait_cycle() -> (res: (
    Result<(), MeshKernelError>,
    Result<(), MeshKernelError>,
))
    ensures
        res.0 == Ok::<(), MeshKernelError>(()),
        res.1 == Err::<(), MeshKernelError>(MeshKernelError::WaitCycle),
{
    let mut edges: Vec<WaitEdge> = Vec::new();
    proof {
        assert(!reaches_spec(edges@, 1, 0)) by {
            if reaches_spec(edges@, 1, 0) {
                let path = choose|path: Seq<int>| #[trigger]
                    wait_path_spec(edges@, path) && path[0] == 1 && path.last() == 0;
                assert(path.len() >= 2);
                assert(path_step_spec(edges@, path, 0));
            }
        };
    }
    let first = check_wait_edge_acyclic(2, edges.as_slice(), 0, 1);
    edges.push(WaitEdge { waiter: 0, target: 1 });
    proof {
        let path = seq![0int, 1int];
        assert(edges@[0].waiter == 0 && edges@[0].target == 1);
        assert(has_edge_spec(edges@, 0, 1));
        assert(path_step_spec(edges@, path, 0));
        assert(wait_path_spec(edges@, path));
        assert(path[0] == 0 && path.last() == 1);
        assert(reaches_spec(edges@, 0, 1));
    }
    let second = check_wait_edge_acyclic(2, edges.as_slice(), 1, 0);
    (first, second)
}

/// One of two running members may wait for any message. The other one then has to keep running, and
/// if it stops nevertheless, the wait is reported as hanging.
pub fn verified_trace_last_runner() -> (res: (
    Result<(), MeshKernelError>,
    Result<(), MeshKernelError>,
    Option<usize>,
))
    ensures
        res.0 is Ok,
        res.1 is Err,
        res.2 is Some,
{
    let mut activities: Vec<MemberActivity> = Vec::new();
    activities.push(MemberActivity::Runnable);
    activities.push(MemberActivity::Runnable);
    assert(activities@[1] is Runnable);
    assert(wait_edges_in_range_spec(activities@));
    let first = check_wait_admission(activities.as_slice(), 0, WaitSource::Anyone);
    activities.set(0, MemberActivity::WaitingForAnyone);
    assert(wait_edges_in_range_spec(activities@));
    let second = check_wait_admission(activities.as_slice(), 1, WaitSource::Anyone);
    activities.set(1, MemberActivity::Inactive);
    assert(activities@[0] is WaitingForAnyone);
    assert(!wait_state_live_spec(activities@));
    let hanging = find_hanging_wait(activities.as_slice());
    (first, second, hanging)
}

/// A question to an idle member is answered automatically, once.
pub fn verified_trace_wake_reply() -> (res: (bool, bool))
    ensures
        res.0,
        !res.1,
{
    let question = FrameFlags { broadcast: false, wake_relay: false, progress: false };
    match automatic_reply(question, true) {
        Some(answer) => (true, automatic_reply(answer, true).is_some()),
        None => (false, false),
    }
}

/// A mailbox takes messages up to its limit, and again after one was read. A message number passes
/// the gate once, and a new session starts over.
pub fn verified_trace_mailbox() -> (res: bool)
    ensures
        res,
{
    let mut mailbox: BoundedMailbox<u8> = BoundedMailbox::new(1);
    let first = mailbox.push(7);
    let refused = mailbox.push(8);
    let taken = mailbox.remove_at(0);
    let second = mailbox.push(9);
    let mut gate = SequenceGate::new();
    let accepted = gate.accept(1, 5);
    let replayed = gate.accept(1, 5);
    let restarted = gate.accept(2, 1);
    let first_ok = match first {
        Ok(seq) => seq == 1,
        Err(_) => false,
    };
    let second_ok = match second {
        Ok(seq) => seq == 2,
        Err(_) => false,
    };
    first_ok && refused.is_err() && taken.is_some() && second_ok && accepted.is_ok()
        && replayed.is_err() && restarted.is_ok()
}

} // verus!
