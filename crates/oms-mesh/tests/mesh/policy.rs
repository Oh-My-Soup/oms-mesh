//! What the policy allows, refuses and takes back.

use std::{sync::Arc, time::Duration};

use oms_mesh::{
    address::{ChannelName, MemberAddress, NodeRef},
    caps::MeshCap,
    channels::{DeliveryOutcome, RemoteDelivery, TurnOutcome, WaitRequest},
    error::MeshError,
    joined::{JoinConfig, JoinedMesh},
    one::{MeshOne, MeshOneConfig},
    roster::MemberState,
};
use oms_sdk::FixedClock;

use crate::support::{
    PausedClock, QUIET, Reports, SOON, agent, allow, bodies, control_plane, deny, home, home_with,
    invite, join, join_as_peer, join_config, join_with, knows_channel, next_turn, refusal, sees,
    send_when_allowed, soon, state_of, stays_quiet, to, to_member, until,
};

/// Turns that the members of one node can start on another one, as the README says.
const WAKE_BUDGET: usize = 20;

#[tokio::test]
async fn a_node_without_a_rule_sees_nobody_and_reaches_nobody() {
    let home = home().await;
    let guest = join(&home, "guest", &[]).await;
    let peer = join_as_peer(&home, "peer").await;
    let (visitor, scout) = (agent(guest.bus(), "Visitor"), agent(peer.bus(), "Scout"));
    // The mesh knows both, so it is the policy that keeps them apart.
    for member in [&visitor, &scout] {
        sees(home.bus(), member.address()).await;
    }
    sees(peer.bus(), visitor.address()).await;
    assert_eq!(guest.bus().nodes().len(), 0);
    assert_eq!(guest.bus().members().len(), 1);

    let receipt = visitor
        .send(to_member(scout.address(), "hi"))
        .await
        .unwrap();
    let reason = receipt.undelivered().unwrap();
    assert!(reason.contains("no policy rule allows it"), "{reason}");
    let receipt = visitor.send(to("#main", "@Scout hi")).await.unwrap();
    assert!(
        matches!(&receipt.remote, RemoteDelivery::Failed { reason } if reason.contains("no policy")),
        "{receipt:?}"
    );
    stays_quiet(&scout).await;

    // Exactly what a rule names becomes possible.
    let target = format!("agent://{}/Scout", peer.node().node().to_hex());
    allow(&home, Some(&guest), &target, MeshCap::SEND_A2A).await;
    send_when_allowed(&visitor, to_member(scout.address(), "hi again")).await;
    next_turn(&scout).await;
    let other = agent(peer.bus(), "Other");
    let receipt = visitor
        .send(to_member(other.address(), "hi"))
        .await
        .unwrap();
    assert!(receipt.undelivered().is_some());
    assert!(guest.bus().nodes().is_empty(), "it can write, but not look");
}

#[tokio::test]
async fn a_rule_that_denies_wins_over_all_that_allow_until_it_is_removed() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    let message = || to_member(scout.address(), "hello");
    scout.begin_turn().unwrap();
    send_when_allowed(&lead, message()).await;

    let rule = deny(&home, Some(&laptop), "agent://*", MeshCap::SEND_A2A).await;
    allow(&home, Some(&laptop), "*", MeshCap::ALL).await;
    let reason = refusal(&lead, message()).await;
    assert!(reason.contains("denies"), "{reason}");
    // Channels are not part of the rule.
    let receipt = lead.send(to("#main", "still here")).await.unwrap();
    assert_eq!(receipt.remote, RemoteDelivery::Relayed);

    control_plane(&home).remove_rule(rule).await.unwrap();
    send_when_allowed(&lead, message()).await;
}

#[tokio::test]
async fn a_rule_can_be_about_one_member_of_a_node() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (muted, lead) = (agent(laptop.bus(), "Muted"), agent(laptop.bus(), "Lead"));
    let scout = agent(server.bus(), "Scout");
    scout.begin_turn().unwrap();
    // A rule must not miss its target because of a capital letter.
    let rule = "policy deny laptop/muted send-a2a agent://server/scout";
    let operator = home
        .bus()
        .register(oms_mesh::channels::MemberSpec::operator())
        .unwrap();
    home.node()
        .execute(
            operator.id(),
            oms_mesh::command::MeshCommand::parse(rule).unwrap(),
        )
        .await
        .unwrap();
    refusal(&muted, to_member(scout.address(), "hello")).await;
    let receipt = lead
        .send(to_member(scout.address(), "hello"))
        .await
        .unwrap();
    assert!(receipt.undelivered().is_none(), "{receipt:?}");
}

#[tokio::test]
async fn a_revoked_node_is_cut_off_at_once_and_never_comes_back() {
    let home = home().await;
    let reports = Reports::default();
    let grants = [("*", MeshCap::worker())];
    let laptop = join_with(JoinConfig {
        report: reports.receiver(),
        ..join_config(&home, invite(&home, "laptop", &grants).await)
    })
    .await;
    let server = join_as_peer(&home, "server").await;
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    sees(server.bus(), lead.address()).await;
    let receipt = lead.send(to_member(scout.address(), "hi")).await.unwrap();
    assert!(receipt.undelivered().is_none());
    next_turn(&scout).await;
    scout.finish_turn(TurnOutcome::Finished("hi".into())).await;

    control_plane(&home)
        .revoke_node(NodeRef::Name("laptop".parse().unwrap()))
        .await
        .unwrap();
    until("the end of the connection", || {
        laptop.node().status().router.is_none()
    })
    .await;
    until("the roster", || {
        state_of(server.bus(), lead.address()).is_none()
    })
    .await;
    let receipt = lead
        .send(to_member(scout.address(), "me again"))
        .await
        .unwrap();
    assert!(receipt.undelivered().is_some());
    reports.mention("revoked").await;
    assert!(laptop.node().connected(QUIET).await.is_err());
    stays_quiet(&scout).await;
}

/// Everybody needs a new credential in the middle of a conversation.
#[tokio::test]
async fn a_new_policy_epoch_interrupts_nobody_and_loses_no_message() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    sees(laptop.bus(), scout.address()).await;
    scout.begin_turn().unwrap();
    let mut expected = Vec::new();
    for number in 0..12 {
        if number % 4 == 1 {
            control_plane(&home).bump_policy_epoch().await.unwrap();
        }
        let text = format!("message {number}");
        let message = if number % 2 == 0 {
            to_member(scout.address(), &text)
        } else {
            to("#main", &text)
        };
        let receipt = lead.send(message).await.unwrap();
        assert_eq!(receipt.undelivered(), None, "{text}");
        expected.push(text);
    }
    let mut received = Vec::new();
    until("all messages", || {
        server.bus().unread_count(scout.id()) >= 12
    })
    .await;
    for message in scout.take_unread().unwrap().messages {
        received.push(message.body.to_string());
    }
    received.sort_by_key(|text| text.rsplit(' ').next().unwrap().parse::<u32>().unwrap());
    assert_eq!(received, expected);
    let epoch = control_plane(&home).status().policy.policy_epoch;
    until("the new epoch", || {
        [&laptop, &server]
            .iter()
            .all(|node| node.node().status().policy_epoch == epoch)
    })
    .await;
}

#[tokio::test]
async fn an_expired_credential_is_renewed_when_it_is_needed() {
    let clock = Arc::new(FixedClock::new(1_800_000_000_000));
    let home = home_with(MeshOneConfig {
        clock: Arc::<FixedClock>::clone(&clock),
        ..MeshOneConfig::in_memory()
    })
    .await;
    let mut nodes = Vec::new();
    for name in ["laptop", "server"] {
        let invitation = invite(&home, name, &[("*", MeshCap::worker())]).await;
        let config = JoinConfig {
            clock: Arc::<FixedClock>::clone(&clock),
            ..join_config(&home, invitation)
        };
        nodes.push(join_with(config).await);
    }
    let (lead, scout) = (
        agent(nodes[0].bus(), "Lead"),
        agent(nodes[1].bus(), "Scout"),
    );
    scout.begin_turn().unwrap();
    let before = nodes[0].node().status().credential_expires_at_ms;
    clock.advance_ms(2 * 60 * 60 * 1000);
    let receipt = lead.send(to_member(scout.address(), "late")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
    assert!(nodes[0].node().status().credential_expires_at_ms > before);
}

/// Nothing here uses a socket, so the time can be paused.
#[tokio::test(start_paused = true)]
async fn credentials_are_renewed_in_time_so_the_connection_stays() {
    let reports = Reports::default();
    let home = MeshOne::start(MeshOneConfig {
        credential_lifetime: Duration::from_mins(4),
        clock: Arc::new(PausedClock::start()),
        report: reports.receiver(),
        ..MeshOneConfig::in_memory()
    })
    .await
    .unwrap();
    let first = home.node().status().credential_expires_at_ms;
    tokio::time::sleep(Duration::from_mins(20)).await;
    let status = home.node().status();
    // It would have been out of date four times by now.
    assert!(status.credential_expires_at_ms >= first + 16 * 60 * 1_000);
    assert_eq!(status.router, Some(home.server().node()));
    assert!(!reports.contain("no connection to the mesh"));
}

/// Members that cannot see each other can still write to each other. Only the router knows that
/// both of them wait.
#[tokio::test]
async fn the_router_ends_a_cycle_that_no_node_can_see() {
    let home = home().await;
    let grants = [("*", MeshCap::SEND_A2A)];
    let (one, two) = (
        join(&home, "one", &grants).await,
        join(&home, "two", &grants).await,
    );
    let (first, second) = (agent(one.bus(), "First"), agent(two.bus(), "Second"));
    for member in [&first, &second] {
        member.begin_turn().unwrap();
        sees(home.bus(), member.address()).await;
    }
    assert!(one.bus().nodes().is_empty() && two.bus().nodes().is_empty());
    let wait = |target: &MemberAddress| WaitRequest::for_member(target.clone(), SOON);
    let (left, right) = tokio::join!(first.wait(wait(second.address())), async {
        until("the first wait", || {
            state_of(home.bus(), first.address()) == Some(MemberState::Waiting)
        })
        .await;
        let refused = second.wait(wait(first.address())).await;
        // Whoever is refused can still end the wait of the other one.
        let _sent = second.send(to_member(first.address(), "go on")).await;
        refused
    });
    let results = [left, right];
    assert!(
        results
            .iter()
            .any(|result| matches!(result, Err(MeshError::WaitCycle(_)))),
        "{results:?}"
    );
}

/// The record of a visible member can name channels and members that its reader must not know.
#[tokio::test]
async fn a_record_does_not_betray_what_the_policy_hides() {
    let home = home().await;
    let server = join_as_peer(&home, "server").await;
    let laptop = join(&home, "laptop", &[("#main", MeshCap::SEND_A2A)]).await;
    let visible = format!("agent://{}/Scout", server.node().node().to_hex());
    allow(&home, Some(&laptop), &visible, MeshCap::DISCOVER).await;
    let (scout, secret) = (agent(server.bus(), "Scout"), agent(server.bus(), "Secret"));
    server
        .bus()
        .create_channel(
            scout.id(),
            "#plans".parse().unwrap(),
            "for spring".parse().unwrap(),
        )
        .await
        .unwrap();
    for member in [&scout, &secret] {
        member.begin_turn().unwrap();
    }
    let request = WaitRequest::for_member(secret.address().clone(), SOON);
    let (ended, record) = tokio::join!(scout.wait(request), async {
        until("the wait", || {
            state_of(laptop.bus(), scout.address()) == Some(MemberState::Waiting)
        })
        .await;
        secret
            .send(to_member(scout.address(), "go on"))
            .await
            .unwrap();
        let known = laptop.bus().members();
        assert_eq!(known.len(), 1);
        known.into_iter().next().unwrap()
    });
    assert_eq!(ended.unwrap().unwrap().body.as_str(), "go on");
    assert_eq!(record.channels, [ChannelName::main()].into());
    assert!(
        !format!("{record:?}").contains("Secret"),
        "the waiting member names whom it waits for: {record:?}"
    );
}

/// A node that has joined without the right to a channel does not have to connect again for it.
#[tokio::test]
async fn a_channel_appears_as_soon_as_the_policy_opens_it() {
    let home = home().await;
    let laptop = join(&home, "laptop", &[]).await;
    let (local, lead) = (agent(home.bus(), "Local"), agent(laptop.bus(), "Lead"));
    let (ops, own): (ChannelName, ChannelName) = ("#ops".parse().unwrap(), "#own".parse().unwrap());
    let topic = || "".parse().unwrap();
    let created = home.bus().create_channel(local.id(), ops.clone(), topic());
    assert_eq!(created.await.unwrap().remote, RemoteDelivery::Relayed);
    let created = laptop.bus().create_channel(lead.id(), own.clone(), topic());
    assert!(matches!(
        created.await.unwrap().remote,
        RemoteDelivery::Failed { .. }
    ));
    assert!(!knows_channel(laptop.bus(), &ops));
    assert!(!knows_channel(home.bus(), &own));

    allow(&home, Some(&laptop), "#o*", MeshCap::SEND_A2A).await;
    until("the channel of the other node", || {
        knows_channel(laptop.bus(), &ops) && knows_channel(home.bus(), &own)
    })
    .await;
    laptop.bus().join(lead.id(), &ops).unwrap();
    let receipt = lead.send(to("#ops", "I am in")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
    until("the message", || home.bus().unread_count(local.id()) == 1).await;
}

/// A busy node must not be able to keep members of another one awake for ever.
#[tokio::test]
async fn a_node_can_start_only_so_many_turns_elsewhere_until_a_person_is_there() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (eager, scout) = (agent(laptop.bus(), "Eager"), agent(server.bus(), "Scout"));
    sees(laptop.bus(), scout.address()).await;
    eager.begin_turn().unwrap();
    let mut turns = 0;
    let reason = loop {
        let receipt = eager.send(to_member(scout.address(), "hey")).await.unwrap();
        if let Some(reason) = receipt.undelivered() {
            break reason;
        }
        next_turn(&scout).await;
        scout
            .finish_turn(TurnOutcome::Finished("yes?".into()))
            .await;
        turns += 1;
        assert!(turns <= WAKE_BUDGET, "there is no limit");
    };
    assert!(reason.contains("too many turns"), "{reason}");
    assert_eq!(turns, WAKE_BUDGET);
    server.bus().operator_active();
    let receipt = eager.send(to_member(scout.address(), "hey")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
    soon("a turn", next_turn(&scout)).await;
}

/// A remote message that arrives during a turn must spend the budget when it starts the next turn.
#[tokio::test]
async fn queued_remote_messages_also_spend_the_wake_budget() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (eager, scout) = (agent(laptop.bus(), "Eager"), agent(server.bus(), "Scout"));
    sees(laptop.bus(), scout.address()).await;
    eager.begin_turn().unwrap();
    eager
        .send(to_member(scout.address(), "first"))
        .await
        .unwrap();
    next_turn(&scout).await;

    // The end of a turn starts the next one at once, or leaves the member idle.
    for turn in 1..=WAKE_BUDGET {
        let receipt = eager
            .send(to_member(scout.address(), "while you work"))
            .await
            .unwrap();
        assert_eq!(receipt.undelivered(), None);
        scout
            .finish_turn(TurnOutcome::Finished("done".into()))
            .await;
        if turn < WAKE_BUDGET {
            next_turn(&scout).await;
        }
    }
    assert_eq!(
        state_of(server.bus(), scout.address()),
        Some(MemberState::Idle),
        "queued messages bypassed the wake budget"
    );
    assert_eq!(server.bus().unread_count(scout.id()), 1);

    // Others can still start turns, and the message of the first node comes along.
    let desk = join_as_peer(&home, "desk").await;
    sees(desk.bus(), scout.address()).await;
    let others = [agent(server.bus(), "Local"), agent(desk.bus(), "Remote")];
    for other in &others {
        let receipt = other
            .send(to_member(scout.address(), "and now?"))
            .await
            .unwrap();
        assert_eq!(receipt.deliveries[0].outcome, DeliveryOutcome::Woken);
        let turn = next_turn(&scout).await;
        assert_eq!(bodies(&turn), ["while you work", "and now?"]);
        eager
            .send(to_member(scout.address(), "while you work"))
            .await
            .unwrap();
        scout
            .finish_turn(TurnOutcome::Finished("done".into()))
            .await;
        assert_eq!(
            state_of(server.bus(), scout.address()),
            Some(MemberState::Idle)
        );
    }
}

/// Asks for something that only a node with the right to it may do.
#[tokio::test]
async fn a_node_changes_the_policy_only_if_the_policy_allows_it() {
    let home = home().await;
    let laptop = join_as_peer(&home, "laptop").await;
    let lead = agent(laptop.bus(), "Lead");
    let run = |text: &str| {
        let command = oms_mesh::command::MeshCommand::parse(text).unwrap();
        laptop.node().execute(lead.id(), command)
    };
    let refused = run("policy allow laptop all *").await;
    assert!(refused.unwrap_err().to_string().contains("no policy rule"));
    let refused = run("token invite").await;
    assert!(refused.unwrap_err().to_string().contains("no policy rule"));

    allow(&home, Some(&laptop), "mesh://policy", MeshCap::ADMIN_POLICY).await;
    run("policy deny * invoke-tool svc://danger").await.unwrap();
    let shown = run("policy show").await.unwrap();
    assert!(shown.text.contains("deny * invoke-tool svc://danger"));
    let invitation = run("token invite --name desk --caps discover")
        .await
        .unwrap();
    let text = invitation.text.lines().last().unwrap();
    let desk = JoinedMesh::start(join_config(&home, text.parse().unwrap()))
        .await
        .unwrap();
    assert_eq!(desk.node().status().name.as_str(), "desk");
}

/// A local worker spawned by `main` or another member must keep per-member `allow` rules
/// (`SubjectPattern::Member`) for both messaging and admin calls, while still respecting explicit
/// deny rules on its local ancestors.
#[tokio::test]
async fn a_spawned_local_worker_keeps_its_per_member_allow_rules_for_messaging_and_admin() {
    use async_trait::async_trait;
    use oms_mesh::{
        channels::{MemberHandle, MemberSpec, WorkerHost},
        command::MeshCommand,
        error::ErrorCode,
        policy::{PolicyRule, SubjectPattern, Target, TargetPattern},
    };
    use tokio::sync::mpsc;

    #[derive(Clone)]
    struct Stage(mpsc::UnboundedSender<MemberHandle>);

    #[async_trait]
    impl WorkerHost for Stage {
        async fn start(&self, worker: MemberHandle) -> Result<(), MeshError> {
            self.0.send(worker).map_err(|_| MeshError::Closed)
        }
    }

    let home = home().await;
    let (sender, mut workers) = mpsc::unbounded_channel();
    // Laptop joins with NO node-wide allow rules at all.
    let laptop = join_with(JoinConfig {
        host: Some(Arc::new(Stage(sender))),
        ..join_config(&home, invite(&home, "laptop", &[]).await)
    })
    .await;
    let server = join_as_peer(&home, "server").await;
    let scout = agent(server.bus(), "Scout");
    scout.begin_turn().unwrap();
    let release: ChannelName = "#release".parse().unwrap();

    let laptop_id = laptop.node().node();
    let deployer_addr = MemberAddress::new(laptop_id, "Deployer".parse().unwrap());
    let admin_addr = MemberAddress::new(laptop_id, "Admin".parse().unwrap());
    for rule in [
        PolicyRule::allow(
            SubjectPattern::Member(deployer_addr.clone()),
            TargetPattern::Exact(Target::Channel(release.clone())),
            MeshCap::SEND_A2A,
        ),
        PolicyRule::allow(
            SubjectPattern::Member(deployer_addr),
            TargetPattern::Exact(Target::Member(scout.address().clone())),
            MeshCap::SEND_A2A,
        ),
        PolicyRule::allow(
            SubjectPattern::Member(admin_addr),
            TargetPattern::Exact(Target::Policy),
            MeshCap::ADMIN_POLICY,
        ),
    ] {
        control_plane(&home).add_rule(rule).await.unwrap();
    }
    let rev = control_plane(&home).status().policy.revision;
    until("policy sync", || {
        laptop.node().status().policy_revision == rev
            && server.node().status().policy_revision == rev
    })
    .await;

    let main_agent = laptop.bus().register(MemberSpec::main()).unwrap();
    laptop
        .node()
        .execute(
            main_agent.id(),
            MeshCommand::parse("add Deployer --caps all deploy").unwrap(),
        )
        .await
        .unwrap();
    let deployer = soon("deployer", workers.recv()).await.unwrap();
    next_turn(&deployer).await;

    laptop
        .node()
        .execute(
            main_agent.id(),
            MeshCommand::parse("add Admin --caps all govern").unwrap(),
        )
        .await
        .unwrap();
    let admin = soon("admin", workers.recv()).await.unwrap();
    next_turn(&admin).await;

    // Both per-member allow rules must work for the spawned local workers.
    let direct = deployer
        .send(to_member(scout.address(), "shipping now"))
        .await
        .unwrap();
    assert_eq!(direct.undelivered(), None, "{direct:?}");
    let created = laptop
        .bus()
        .create_channel(deployer.id(), release.clone(), "".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(created.remote, RemoteDelivery::Relayed);
    let channel_post = deployer.send(to("#release", "v1.0")).await.unwrap();
    assert_eq!(channel_post.remote, RemoteDelivery::Relayed);
    laptop
        .node()
        .execute(admin.id(), MeshCommand::parse("policy bump").unwrap())
        .await
        .unwrap();

    // Explicit deny on `main` (the spawner) still blocks both local workers.
    for (target, cap) in [
        (
            TargetPattern::Exact(Target::Channel(release)),
            MeshCap::SEND_A2A,
        ),
        (TargetPattern::Exact(Target::Policy), MeshCap::ADMIN_POLICY),
    ] {
        control_plane(&home)
            .add_rule(PolicyRule::deny(
                SubjectPattern::Member(main_agent.address().clone()),
                target,
                cap,
            ))
            .await
            .unwrap();
    }
    let rev = control_plane(&home).status().policy.revision;
    until("deny sync", || {
        laptop.node().status().policy_revision == rev
    })
    .await;
    let denied_post = deployer.send(to("#release", "blocked")).await.unwrap_err();
    assert_eq!(denied_post.code(), ErrorCode::Denied, "{denied_post}");
    let denied_admin = laptop
        .node()
        .execute(admin.id(), MeshCommand::parse("policy bump").unwrap())
        .await
        .unwrap_err();
    assert_eq!(denied_admin.code(), ErrorCode::Denied, "{denied_admin}");
}

/// Remote workers carry a delegated credential rooted at their initiator, so each enrolled host
/// running those workers must pay from its own wake budget rather than sharing the initiator's.
#[tokio::test]
async fn remote_workers_across_enrolled_nodes_each_use_their_hosts_wake_budget() {
    use std::collections::BTreeSet;

    use async_trait::async_trait;
    use oms_mesh::{
        channels::{MemberHandle, MemberSpec, SpawnRequest, WorkerHost},
        roster::MemberState,
    };
    use tokio::sync::mpsc;

    #[derive(Clone)]
    struct Stage(mpsc::UnboundedSender<MemberHandle>);

    #[async_trait]
    impl WorkerHost for Stage {
        async fn start(&self, worker: MemberHandle) -> Result<(), MeshError> {
            self.0.send(worker).map_err(|_| MeshError::Closed)
        }
    }

    let home = home().await;
    let (sender, mut workers_rx) = mpsc::unbounded_channel();
    let stage = Stage(sender);
    let mut hosts = Vec::new();
    for name in ["alpha", "beta", "gamma"] {
        let host = join_with(JoinConfig {
            host: Some(Arc::new(stage.clone())),
            ..join_config(&home, invite(&home, name, &[("*", MeshCap::ALL)]).await)
        })
        .await;
        hosts.push(host);
    }

    let lead = home
        .bus()
        .register(MemberSpec {
            answers_automatically: false,
            capabilities: MeshCap::ALL,
            ..MemberSpec::worker("Lead".parse().unwrap(), "lead".parse().unwrap())
        })
        .unwrap();
    // Register one anchor member per host so rosters sync to home before spawning.
    let anchors: Vec<_> = hosts
        .iter()
        .map(|host| agent(host.bus(), "Anchor"))
        .collect();
    for anchor in &anchors {
        sees(home.bus(), anchor.address()).await;
    }

    // Start 24 remote workers (8 on each of the 3 enrolled hosts).
    let mut remote_workers = Vec::with_capacity(24);
    for (host_index, host) in hosts.iter().enumerate() {
        for worker_index in 0..8 {
            let member = MemberAddress::new(
                host.node().node(),
                format!("Worker{host_index}_{worker_index}")
                    .parse()
                    .unwrap(),
            );
            let request = SpawnRequest {
                member: member.into(),
                role: "worker".parse().unwrap(),
                model: None,
                task: format!("job {host_index}-{worker_index}").parse().unwrap(),
                channels: BTreeSet::new(),
                capabilities: MeshCap::worker(),
            };
            home.bus().spawn(lead.id(), request).await.unwrap();
            let handle = soon("remote worker", workers_rx.recv()).await.unwrap();
            next_turn(&handle).await;
            remote_workers.push(handle);
        }
    }
    assert_eq!(remote_workers.len(), 24);
    assert_eq!(
        state_of(home.bus(), lead.address()),
        Some(MemberState::Idle),
        "lead should be idle before remote workers report back"
    );

    // Every one of the 24 remote workers reports back and must wake the idle lead.
    for (index, worker) in remote_workers.iter().enumerate() {
        worker
            .finish_turn(TurnOutcome::Finished(format!("result {index}")))
            .await;
        let turn = next_turn(&lead).await;
        assert_eq!(
            bodies(&turn),
            [format!("result {index}")],
            "idle lead missed result {index}"
        );
        lead.finish_turn(TurnOutcome::Finished("noted".into()))
            .await;
    }

    // Control: a single enrolled host (alpha, which already spent 8 wakes) still hits WAKE_BUDGET
    // after 12 more wakes (20 total) and cannot start a 21st turn.
    let alpha_anchor = &anchors[0];
    alpha_anchor.begin_turn().unwrap();
    for extra in 8..WAKE_BUDGET {
        let receipt = alpha_anchor
            .send(to_member(lead.address(), &format!("extra {extra}")))
            .await
            .unwrap();
        assert_eq!(receipt.undelivered(), None, "extra {extra}");
        next_turn(&lead).await;
        lead.finish_turn(TurnOutcome::Finished("noted".into()))
            .await;
    }
    let throttled = alpha_anchor
        .send(to_member(lead.address(), "one too many"))
        .await
        .unwrap();
    let reason = throttled.undelivered().unwrap();
    assert!(reason.contains("too many turns"), "{reason}");
    assert_eq!(
        state_of(home.bus(), lead.address()),
        Some(MemberState::Idle)
    );
}
