//! Runs the verified code as an ordinary program: the traces, and the limits of each rule.
#![forbid(unsafe_code)]

use oms_mesh_kernel::{
    Access, BoundedMailbox, CapSet, DelegationHop, FenceState, FrameFlags, MemberActivity,
    MeshKernelError, Pattern, PolicyDecision, PolicyRule, PrincipalId, RevocationFence, RootGrant,
    RuleEffect, SequenceGate, SubjectPattern, WaitEdge, WaitSource, authorize, authorize_request,
    automatic_reply, check_wait_admission, check_wait_edge_acyclic, evaluate_chain,
    find_hanging_wait, next_sequence,
    proof::traces::{
        READ, WRITE, verified_trace_delegation, verified_trace_delegator_deny,
        verified_trace_last_runner, verified_trace_mailbox, verified_trace_policy,
        verified_trace_wait_cycle, verified_trace_wake_reply,
    },
    scope_admits, scope_within, should_trigger_wake_reply,
};

const ALICE: PrincipalId = PrincipalId::new([1; 32]);
const BOB: PrincipalId = PrincipalId::new([2; 32]);
const CAROL: PrincipalId = PrincipalId::new([3; 32]);
const NOW: u64 = 100;

fn prefix(text: &str) -> Pattern {
    Pattern::Prefix(text.as_bytes().to_vec())
}

fn exact(text: &str) -> Pattern {
    Pattern::Exact(text.as_bytes().to_vec())
}

fn rule(effect: RuleEffect, subject: SubjectPattern, target: Pattern, caps: u32) -> PolicyRule {
    PolicyRule {
        effect,
        subject,
        target,
        caps: CapSet(caps),
    }
}

fn root() -> RootGrant {
    RootGrant {
        subject: ALICE,
        caps: CapSet(READ | WRITE),
        scope: vec![prefix("agent://")],
        not_before_ms: 10,
        not_after_ms: 1_000,
        policy_epoch: 1,
        revocation_epoch: 1,
        max_hops: 2,
    }
}

fn hop(signer: PrincipalId, delegate: PrincipalId) -> DelegationHop {
    DelegationHop {
        signer,
        delegate,
        agent: None,
        delegators: Vec::new(),
        caps: CapSet(READ),
        scope: vec![prefix("agent://laptop/")],
        not_after_ms: 500,
        task: None,
    }
}

fn error_of(hops: &[DelegationHop]) -> Option<MeshKernelError> {
    evaluate_chain(&root(), hops, &FenceState::new(), NOW).err()
}

#[test]
fn the_traces_reach_what_they_promise() {
    let (nothing, allowed, denied) = verified_trace_policy();
    assert!(matches!(
        nothing,
        PolicyDecision::Deny {
            reason: MeshKernelError::NoMatchingAllow
        }
    ));
    assert!(matches!(
        allowed,
        PolicyDecision::Allow {
            granted: CapSet(READ)
        }
    ));
    assert!(matches!(
        denied,
        PolicyDecision::Deny {
            reason: MeshKernelError::ExplicitDeny
        }
    ));
    let (used, escalated, revoked) = verified_trace_delegation();
    assert!(used.is_ok_and(|grant| grant.holder == BOB && grant.hops == 1));
    assert_eq!(
        escalated.err(),
        Some(MeshKernelError::CapabilityEscalation { hop: 0 })
    );
    assert_eq!(revoked.err(), Some(MeshKernelError::Revoked));
    let (delegator_allowed, delegator_denied) = verified_trace_delegator_deny();
    assert!(delegator_allowed.is_ok_and(|grant| grant.holder == BOB && grant.hops == 1));
    assert_eq!(delegator_denied.err(), Some(MeshKernelError::ExplicitDeny));
    assert_eq!(
        verified_trace_wait_cycle(),
        (Ok(()), Err(MeshKernelError::WaitCycle))
    );
    assert_eq!(
        verified_trace_last_runner(),
        (Ok(()), Err(MeshKernelError::NoRunnablePeer), Some(0))
    );
    assert_eq!(verified_trace_wake_reply(), (true, false));
    assert!(verified_trace_mailbox());
}

#[test]
fn several_rules_can_allow_a_request_together_and_one_can_deny_all_of_it() {
    let mut rules = vec![
        rule(
            RuleEffect::Allow,
            SubjectPattern::Principal(ALICE),
            prefix("#"),
            READ,
        ),
        rule(
            RuleEffect::Allow,
            SubjectPattern::AnyAuthenticated,
            exact("#ops"),
            WRITE,
        ),
    ];
    let decide = |rules: &[PolicyRule], who: PrincipalId, target: &str, caps: u32| match authorize(
        rules,
        &who,
        b"Scout",
        target.as_bytes(),
        CapSet(caps),
    ) {
        PolicyDecision::Allow { granted } => Ok(granted.bits()),
        PolicyDecision::Deny { reason } => Err(reason),
    };
    assert_eq!(
        decide(&rules, ALICE, "#ops", READ | WRITE),
        Ok(READ | WRITE)
    );
    let missing = Err(MeshKernelError::NoMatchingAllow);
    assert_eq!(decide(&rules, ALICE, "#dev", READ | WRITE), missing);
    assert_eq!(decide(&rules, BOB, "#ops", READ), missing);
    assert_eq!(
        decide(&rules, ALICE, "#ops", 0),
        Err(MeshKernelError::EmptyRequest)
    );

    // Only this member of Alice loses the right to write, wherever the rule stands.
    let member = SubjectPattern::Member {
        principal: ALICE,
        member: b"Scout".to_vec(),
    };
    rules.insert(0, rule(RuleEffect::Deny, member, Pattern::Any, WRITE));
    let denied = Err(MeshKernelError::ExplicitDeny);
    assert_eq!(decide(&rules, ALICE, "#ops", READ | WRITE), denied);
    assert_eq!(decide(&rules, ALICE, "#ops", READ), Ok(READ));
    assert_eq!(decide(&rules, BOB, "#ops", WRITE), Ok(WRITE));
}

#[test]
fn a_scope_covers_only_what_begins_with_its_prefix() {
    let parent = [prefix("agent://laptop/"), exact("#ops")];
    assert!(scope_admits(&parent, b"agent://laptop/Scout"));
    assert!(!scope_admits(&parent, b"agent://laptop"));
    assert!(!scope_admits(&parent, b"#ops2"));
    assert!(!scope_admits(&[], b"#ops"));
    assert!(scope_within(
        &[exact("agent://laptop/Scout"), exact("#ops")],
        &parent
    ));
    assert!(scope_within(&[], &parent));
    for wider in [
        Pattern::Any,
        prefix("agent://"),
        prefix("#ops"),
        exact("#dev"),
    ] {
        assert!(!scope_within(&[wider], &parent));
    }
}

#[test]
fn a_chain_is_valid_only_while_every_hop_narrows_the_one_before() {
    let grant = evaluate_chain(
        &root(),
        &[hop(ALICE, BOB), hop(BOB, CAROL)],
        &FenceState::new(),
        NOW,
    );
    assert!(grant.is_ok_and(|grant| {
        grant.holder == CAROL && grant.caps.bits() == READ && grant.not_after_ms == 500
    }));
    assert_eq!(
        error_of(&[hop(ALICE, BOB), hop(BOB, CAROL), hop(CAROL, ALICE)]),
        Some(MeshKernelError::TooManyHops)
    );
    assert_eq!(
        error_of(&[hop(ALICE, BOB), hop(ALICE, CAROL)]),
        Some(MeshKernelError::WrongSigner { hop: 1 })
    );
    let widened = |change: fn(&mut DelegationHop)| {
        let mut second = hop(BOB, CAROL);
        change(&mut second);
        error_of(&[hop(ALICE, BOB), second])
    };
    // Alice could have passed this capability on, but Bob does not have it.
    assert_eq!(
        widened(|hop| hop.caps = CapSet(READ | WRITE)),
        Some(MeshKernelError::CapabilityEscalation { hop: 1 })
    );
    assert_eq!(
        widened(|hop| hop.not_after_ms = 501),
        Some(MeshKernelError::ExpiryExtended { hop: 1 })
    );
    assert_eq!(
        widened(|hop| hop.scope = vec![prefix("agent://")]),
        Some(MeshKernelError::ScopeWidened { hop: 1 })
    );
}

#[test]
fn a_task_stays_bound_once_a_hop_names_it() {
    let bound = |task: Option<&str>| DelegationHop {
        task: task.map(|text| text.as_bytes().to_vec()),
        ..hop(BOB, CAROL)
    };
    let first = DelegationHop {
        task: Some(b"t-1".to_vec()),
        ..hop(ALICE, BOB)
    };
    let chain = [first, bound(Some("t-1"))];
    let rules = [rule(
        RuleEffect::Allow,
        SubjectPattern::Principal(ALICE),
        Pattern::Any,
        READ,
    )];
    let request = |task: Option<&'static [u8]>| {
        let access = Access {
            member: b"",
            target: b"agent://laptop/Scout",
            requested: CapSet(READ),
            task,
        };
        let fence = FenceState::new();
        authorize_request(&rules, &root(), &chain, &fence, NOW, access).err()
    };
    assert_eq!(request(Some(b"t-1")), None);
    assert_eq!(request(Some(b"t-2")), Some(MeshKernelError::OtherTask));
    assert_eq!(request(None), Some(MeshKernelError::OtherTask));
    let [first, _] = chain;
    for other in [None, Some("t-2")] {
        let changed = [
            DelegationHop {
                task: first.task.clone(),
                ..hop(ALICE, BOB)
            },
            bound(other),
        ];
        assert_eq!(
            error_of(&changed),
            Some(MeshKernelError::TaskChanged { hop: 1 })
        );
    }
}

/// The policy speaks about everybody in the chain, and not only about its origin.
#[test]
fn a_rule_against_a_participant_ends_requests_with_the_whole_chain() {
    let allow = rule(
        RuleEffect::Allow,
        SubjectPattern::Principal(ALICE),
        Pattern::Any,
        READ,
    );
    let access = Access {
        member: b"",
        target: b"agent://laptop/Scout",
        requested: CapSet(READ),
        task: None,
    };
    let chain = [hop(ALICE, BOB)];
    let fence = FenceState::new();
    let decide = |rules: &[PolicyRule], access: Access<'_>| {
        authorize_request(rules, &root(), &chain, &fence, NOW, access).err()
    };
    assert_eq!(decide(std::slice::from_ref(&allow), access), None);
    let outside = Access {
        target: b"agent://server/Scout",
        ..access
    };
    assert_eq!(
        decide(std::slice::from_ref(&allow), outside),
        Some(MeshKernelError::OutOfScope)
    );
    let more = Access {
        requested: CapSet(WRITE),
        ..access
    };
    assert_eq!(
        decide(std::slice::from_ref(&allow), more),
        Some(MeshKernelError::CapabilityNotGranted)
    );
    let against_bob = rule(
        RuleEffect::Deny,
        SubjectPattern::Principal(BOB),
        Pattern::Any,
        READ,
    );
    assert_eq!(
        decide(&[allow, against_bob], access),
        Some(MeshKernelError::ExplicitDeny)
    );
}

/// A member that must not do something cannot start another one to do it.
#[test]
fn a_rule_against_a_member_with_its_own_key_also_binds_whom_it_starts() {
    // Alice gives her member Courier a key, and Courier passes its rights on to Runner, which has no
    // key and uses that of Alice.
    let (alice, courier_key) = (ALICE, BOB);
    let chain = |agent: Option<&str>| {
        [
            DelegationHop {
                agent: agent.map(|name| name.as_bytes().to_vec()),
                ..hop(alice, courier_key)
            },
            hop(courier_key, alice),
        ]
    };
    let against = |principal: PrincipalId, name: &str| {
        let member = SubjectPattern::Member {
            principal,
            member: name.as_bytes().to_vec(),
        };
        [
            rule(
                RuleEffect::Allow,
                SubjectPattern::Principal(ALICE),
                Pattern::Any,
                READ,
            ),
            rule(RuleEffect::Deny, member, prefix("agent://laptop/"), READ),
        ]
    };
    let decide = |rules: &[PolicyRule], hops: &[DelegationHop]| {
        let access = Access {
            member: b"runner",
            target: b"agent://laptop/Scout",
            requested: CapSet(READ),
            task: None,
        };
        authorize_request(rules, &root(), hops, &FenceState::new(), NOW, access).err()
    };
    let courier = chain(Some("courier"));
    let denied = Some(MeshKernelError::ExplicitDeny);
    assert_eq!(decide(&against(ALICE, "courier"), &courier), denied);
    assert_eq!(decide(&against(ALICE, "runner"), &courier), denied);
    // The rule is about this one member of this one node.
    assert_eq!(decide(&against(ALICE, "other"), &courier), None);
    assert_eq!(decide(&against(CAROL, "courier"), &courier), None);
    assert_eq!(decide(&against(ALICE, "courier"), &chain(None)), None);

    // A normal node member that delegates without an agent key is still bound by deny rules.
    let delegated_by_muted = [
        DelegationHop {
            delegators: vec![b"muted".to_vec()],
            ..hop(ALICE, BOB)
        },
        hop(BOB, CAROL),
    ];
    assert_eq!(
        decide(&against(ALICE, "muted"), &delegated_by_muted),
        denied
    );
    assert_eq!(decide(&against(BOB, "muted"), &delegated_by_muted), None);
    assert_eq!(decide(&against(ALICE, "other"), &delegated_by_muted), None);
}

#[test]
fn pure_self_hops_preserve_root_member_allows_and_do_not_consume_max_hops() {
    let deployer_allow = || {
        rule(
            RuleEffect::Allow,
            SubjectPattern::Member {
                principal: ALICE,
                member: b"deployer".to_vec(),
            },
            prefix("agent://laptop/"),
            READ,
        )
    };
    let access = Access {
        member: b"deployer",
        target: b"agent://laptop/Scout",
        requested: CapSet(READ),
        task: None,
    };
    let fence = FenceState::new();

    // Pure same-principal hop on ALICE keeps ALICE/deployer's allow rule and counts as 0 hops.
    let self_hop = [DelegationHop {
        delegators: vec![b"main".to_vec()],
        ..hop(ALICE, ALICE)
    }];
    let granted =
        authorize_request(&[deployer_allow()], &root(), &self_hop, &fence, NOW, access).unwrap();
    assert_eq!(granted.hops, 0);

    // Delegator deny on the same-principal hop still overrides the per-member allow rule.
    let deny_main = rule(
        RuleEffect::Deny,
        SubjectPattern::Member {
            principal: ALICE,
            member: b"main".to_vec(),
        },
        prefix("agent://laptop/"),
        READ,
    );
    assert_eq!(
        authorize_request(
            &[deployer_allow(), deny_main],
            &root(),
            &self_hop,
            &fence,
            NOW,
            access,
        )
        .err(),
        Some(MeshKernelError::ExplicitDeny)
    );

    // Cross-principal round-trip (ALICE -> BOB -> ALICE) and agent-bound self-hop both drop
    // per-member allow rules and consume max_hops.
    let round_trip = [hop(ALICE, BOB), hop(BOB, ALICE)];
    assert_eq!(
        authorize_request(
            &[deployer_allow()],
            &root(),
            &round_trip,
            &fence,
            NOW,
            access,
        )
        .err(),
        Some(MeshKernelError::NoMatchingAllow)
    );
    let agent_bound = [DelegationHop {
        agent: Some(b"deployer".to_vec()),
        ..hop(ALICE, ALICE)
    }];
    assert_eq!(
        authorize_request(
            &[deployer_allow()],
            &root(),
            &agent_bound,
            &fence,
            NOW,
            access,
        )
        .err(),
        Some(MeshKernelError::NoMatchingAllow)
    );
    assert_eq!(
        evaluate_chain(&root(), &agent_bound, &fence, NOW)
            .unwrap()
            .hops,
        1
    );

    // A chain already at max_hops (2) still accepts a same-principal local ancestry hop on CAROL,
    // while refusing a further cross-principal delegation.
    let at_max_plus_self = [
        hop(ALICE, BOB),
        hop(BOB, CAROL),
        DelegationHop {
            delegators: vec![b"visitor".to_vec()],
            ..hop(CAROL, CAROL)
        },
    ];
    let grant = evaluate_chain(&root(), &at_max_plus_self, &fence, NOW).unwrap();
    assert_eq!(grant.holder, CAROL);
    assert_eq!(grant.hops, 2);

    let allow_alice = rule(
        RuleEffect::Allow,
        SubjectPattern::Principal(ALICE),
        Pattern::Any,
        READ,
    );
    let deny_visitor = rule(
        RuleEffect::Deny,
        SubjectPattern::Member {
            principal: CAROL,
            member: b"visitor".to_vec(),
        },
        prefix("agent://laptop/"),
        READ,
    );
    assert!(
        authorize_request(
            std::slice::from_ref(&allow_alice),
            &root(),
            &at_max_plus_self,
            &fence,
            NOW,
            access,
        )
        .is_ok()
    );
    assert_eq!(
        authorize_request(
            &[allow_alice, deny_visitor],
            &root(),
            &at_max_plus_self,
            &fence,
            NOW,
            access,
        )
        .err(),
        Some(MeshKernelError::ExplicitDeny)
    );
    let over_max = [hop(ALICE, BOB), hop(BOB, CAROL), hop(CAROL, ALICE)];
    assert_eq!(
        evaluate_chain(&root(), &over_max, &fence, NOW).err(),
        Some(MeshKernelError::TooManyHops)
    );
}

/// A holder can renew a credential that is out of date, but not one that is revoked.
#[test]
fn a_revocation_is_the_reason_also_if_the_credential_is_out_of_date() {
    let revoked = Some(MeshKernelError::Revoked);
    for (gone, hops) in [
        (ALICE, vec![]),
        (ALICE, vec![hop(ALICE, BOB)]),
        (BOB, vec![hop(ALICE, BOB)]),
    ] {
        let mut fence = FenceState::new();
        assert_eq!(fence.raise_policy_epoch(), Ok(2));
        let reason = |fence: &FenceState| evaluate_chain(&root(), &hops, fence, NOW).err();
        assert_eq!(reason(&fence), Some(MeshKernelError::StalePolicyEpoch));
        fence.revoke_forever(gone);
        assert_eq!(reason(&fence), revoked);
    }
}

#[test]
fn time_and_epochs_end_a_credential_exactly_at_their_limit() {
    let at = |now: u64, fence: &FenceState| evaluate_chain(&root(), &[], fence, now).err();
    let fence = FenceState::new();
    assert_eq!(at(9, &fence), Some(MeshKernelError::NotYetValid));
    assert_eq!(at(10, &fence), None);
    assert_eq!(at(999, &fence), None);
    assert_eq!(at(1_000, &fence), Some(MeshKernelError::Expired));

    let mut raised = FenceState::new();
    assert_eq!(raised.raise_policy_epoch(), Ok(2));
    assert_eq!(at(NOW, &raised), Some(MeshKernelError::StalePolicyEpoch));

    // A credential that is issued after the revocation is good again.
    let mut revoked = FenceState::new();
    assert_eq!(revoked.revoke_issued(ALICE), Ok(()));
    assert_eq!(at(NOW, &revoked), Some(MeshKernelError::Revoked));
    let newer = RootGrant {
        revocation_epoch: revoked.issue_epoch,
        ..root()
    };
    assert!(evaluate_chain(&newer, &[], &revoked, NOW).is_ok());
    revoked.revoke_forever(ALICE);
    assert_eq!(
        evaluate_chain(&newer, &[], &revoked, NOW).err(),
        Some(MeshKernelError::Revoked)
    );

    let mut last = FenceState {
        policy_epoch: u64::MAX,
        issue_epoch: u64::MAX,
        fences: Vec::new(),
    };
    let exhausted = MeshKernelError::EpochExhausted;
    assert_eq!(last.raise_policy_epoch(), Err(exhausted));
    assert_eq!(last.revoke_issued(ALICE), Err(exhausted));
}

#[test]
fn an_update_of_the_revocations_cannot_forget_one() {
    let state = |policy_epoch, issue_epoch, through: Option<u64>| FenceState {
        policy_epoch,
        issue_epoch,
        fences: through
            .map(|revoked_through| RevocationFence {
                principal: BOB,
                revoked_through,
            })
            .into_iter()
            .collect(),
    };
    let mut current = state(3, 5, Some(4));
    let rollback = Err(MeshKernelError::FenceRollback);
    for older in [
        state(2, 5, Some(4)),
        state(3, 4, Some(4)),
        state(3, 5, Some(3)),
        state(9, 9, None),
    ] {
        assert_eq!(current.adopt(older), rollback);
        assert!(current.is_fenced(&BOB, 4));
    }
    assert_eq!(current.adopt(state(3, 5, Some(4))), Ok(()));
    assert_eq!(current.adopt(state(4, 6, Some(5))), Ok(()));
    assert!(current.is_fenced(&BOB, 5) && !current.is_fenced(&BOB, 6));
}

#[test]
fn a_wait_is_refused_exactly_if_it_closes_a_cycle_of_any_length() {
    // 0 waits for 1, 1 for 2, and so on up to the last one.
    let members = 64;
    let chain: Vec<_> = (0..members - 1)
        .map(|waiter| WaitEdge {
            waiter,
            target: waiter + 1,
        })
        .collect();
    let last = members - 1;
    let cycle = Err(MeshKernelError::WaitCycle);
    for target in 0..last {
        assert_eq!(
            check_wait_edge_acyclic(members, &chain, last, target),
            cycle
        );
    }
    assert_eq!(check_wait_edge_acyclic(members, &chain, 5, 5), cycle);
    assert_eq!(check_wait_edge_acyclic(members, &chain, 0, 40), Ok(()));
    let unknown = Err(MeshKernelError::UnknownMember);
    assert_eq!(
        check_wait_edge_acyclic(members, &chain, 0, members),
        unknown
    );
    assert_eq!(check_wait_edge_acyclic(3, &chain, 0, 1), unknown);
}

#[test]
fn a_member_may_wait_only_for_somebody_who_can_still_answer() {
    let runs = MemberActivity::Runnable;
    let waits_for = |target| MemberActivity::WaitingFor { target };
    let ask = |members: &[MemberActivity], source| check_wait_admission(members, 0, source);
    let idle = MemberActivity::Inactive;
    assert_eq!(ask(&[runs, runs], WaitSource::Member(1)), Ok(()));
    assert_eq!(
        ask(&[runs, waits_for(2), runs], WaitSource::Member(1)),
        Ok(())
    );
    assert_eq!(
        ask(&[runs, idle, runs], WaitSource::Member(1)),
        Err(MeshKernelError::TargetInactive)
    );
    assert_eq!(
        ask(&[runs, waits_for(2), waits_for(0)], WaitSource::Member(1)),
        Err(MeshKernelError::WaitCycle)
    );
    assert_eq!(
        ask(&[runs, idle], WaitSource::Anyone),
        Err(MeshKernelError::NoRunnablePeer)
    );
    for member in [idle, waits_for(1), MemberActivity::WaitingForAnyone] {
        assert_eq!(
            ask(&[member, runs], WaitSource::Anyone),
            Err(MeshKernelError::WaiterNotRunnable)
        );
    }
    assert_eq!(
        ask(&[runs], WaitSource::Member(1)),
        Err(MeshKernelError::UnknownMember)
    );
}

#[test]
fn a_wait_hangs_as_soon_as_its_last_way_out_is_gone() {
    let runs = MemberActivity::Runnable;
    let idle = MemberActivity::Inactive;
    let anyone = MemberActivity::WaitingForAnyone;
    let waits_for = |target| MemberActivity::WaitingFor { target };
    assert_eq!(find_hanging_wait(&[]), None);
    assert_eq!(find_hanging_wait(&[idle, idle]), None);
    assert_eq!(find_hanging_wait(&[waits_for(1), anyone, runs]), None);
    assert_eq!(find_hanging_wait(&[runs, waits_for(2), idle]), Some(1));
    assert_eq!(find_hanging_wait(&[idle, anyone]), Some(1));
    assert!(find_hanging_wait(&[runs, waits_for(2), waits_for(1)]).is_some());
}

/// A node can claim any waits for its members, and a router judges all of them every second. Its
/// work must not grow with the length of the chains.
#[test]
fn long_chains_of_waits_are_judged_in_one_pass() {
    const MEMBERS: usize = 200_000;
    let runs = MemberActivity::Runnable;
    let waits_for = |target| MemberActivity::WaitingFor { target };
    // Each member waits for the one before it.
    let mut members: Vec<_> = (0..MEMBERS)
        .map(|member| waits_for(member.saturating_sub(1)))
        .collect();
    members[0] = runs;
    assert_eq!(find_hanging_wait(&members), None);
    members[0] = waits_for(MEMBERS - 1);
    members.push(runs);
    assert!(find_hanging_wait(&members).is_some());
}

/// Two agents that answer each other must not go on for ever.
#[test]
fn an_automatic_answer_gets_no_automatic_answer() {
    let question = FrameFlags {
        broadcast: false,
        wake_relay: false,
        progress: false,
    };
    let answer = automatic_reply(question, true).unwrap();
    assert!(answer.wake_relay);
    assert!(automatic_reply(answer, true).is_none());
    assert!(
        !should_trigger_wake_reply(question, false),
        "it runs and can answer itself"
    );
    for quiet in [
        FrameFlags {
            broadcast: true,
            ..question
        },
        FrameFlags {
            progress: true,
            ..question
        },
    ] {
        assert!(!should_trigger_wake_reply(quiet, true));
    }
}

#[test]
fn a_mailbox_keeps_its_order_and_its_limit() {
    let mut mailbox = BoundedMailbox::new(3);
    for (item, seq) in [("a", 1), ("b", 2), ("c", 3)] {
        assert_eq!(mailbox.push(item), Ok(seq));
    }
    assert_eq!(mailbox.push("d"), Err(MeshKernelError::MailboxFull));
    assert_eq!(mailbox.remove_at(1).map(|entry| entry.item), Some("b"));
    assert!(mailbox.remove_at(2).is_none());
    // The number of the refused message is still free.
    assert_eq!(mailbox.push("e"), Ok(4));
    let items: Vec<_> = mailbox
        .take_all()
        .into_iter()
        .map(|entry| entry.item)
        .collect();
    assert_eq!(items, ["a", "c", "e"]);
    assert!(mailbox.is_empty());
    let mut closed = BoundedMailbox::new(0);
    assert_eq!(closed.push("a"), Err(MeshKernelError::MailboxFull));
}

#[test]
fn a_number_passes_once_and_an_older_run_never_again() {
    let mut gate = SequenceGate::new();
    let stale = Err(MeshKernelError::StaleSequence);
    assert_eq!(gate.accept(7, 3), Ok(()));
    assert_eq!(gate.accept(7, 3), stale);
    assert_eq!(gate.accept(7, 2), stale);
    assert_eq!(gate.accept(7, 9), Ok(()), "gaps are fine");
    assert_eq!(gate.accept(8, 1), Ok(()));
    assert_eq!(gate.accept(7, 10), stale);
    assert_eq!(next_sequence(u64::MAX - 1), Ok(u64::MAX));
    assert_eq!(
        next_sequence(u64::MAX),
        Err(MeshKernelError::SequenceExhausted)
    );
}
