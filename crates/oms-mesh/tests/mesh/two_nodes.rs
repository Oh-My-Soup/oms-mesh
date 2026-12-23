//! Two nodes that only know a router talk to each other as if they were one swarm.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use oms_mesh::{
    address::{MemberAddress, MemberId, MemberRef},
    caps::MeshCap,
    channels::{
        ChannelBus, DeliveryOutcome, MemberSpec, RemoteDelivery, SpawnRequest, TurnOutcome,
        WaitRequest,
    },
    error::MeshError,
    joined::{JoinConfig, JoinedMesh},
    one::MeshOne,
    roster::MemberState,
};

use crate::support::{
    agent, allow, bodies, home, invite, join_as_peer, join_config, join_with, next_turn, sees,
    shout, soon, state_of, stays_quiet, to, to_member, until,
};

const WAIT: Duration = Duration::from_secs(5);

/// A node with the name `server` that runs workers.
async fn join_as_server(home: &MeshOne) -> JoinedMesh {
    let grants = [("*", MeshCap::worker())];
    join_with(JoinConfig {
        host: Some(shout()),
        ..join_config(home, invite(home, "server", &grants).await)
    })
    .await
}

fn scout_on_the_server() -> SpawnRequest {
    SpawnRequest {
        member: "server/Scout".parse().unwrap(),
        role: "scout".parse().unwrap(),
        model: None,
        task: "measure".parse().unwrap(),
        channels: BTreeSet::new(),
        capabilities: MeshCap::worker(),
    }
}

/// Starts a worker as soon as the policy that every node has received allows it.
async fn spawn_when_allowed(bus: &ChannelBus, by: &MemberId) -> MemberAddress {
    let spawned = soon("the new rule", async {
        loop {
            match bus.spawn(by, scout_on_the_server()).await {
                Err(MeshError::Remote { .. }) => tokio::time::sleep(Duration::from_millis(5)).await,
                other => return other,
            }
        }
    });
    spawned.await.unwrap()
}

/// Both nodes connect to the router and accept no connections themselves, as behind a NAT.
#[tokio::test]
async fn a_direct_message_goes_through_the_router_and_the_answer_comes_back() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    sees(laptop.bus(), scout.address()).await;

    // By the name of the node, and as people write a name.
    let receipt = lead
        .send(to("agent://server/scout", "what is the load?"))
        .await
        .unwrap();
    assert_eq!(receipt.deliveries[0].to, *scout.address());
    assert_eq!(receipt.deliveries[0].outcome, DeliveryOutcome::Woken);
    let turn = next_turn(&scout).await;
    assert_eq!(bodies(&turn), ["what is the load?"]);
    assert_eq!(turn.messages[0].from, *lead.address());

    scout.finish_turn(TurnOutcome::Finished("0.3".into())).await;
    let turn = next_turn(&lead).await;
    assert_eq!(bodies(&turn), ["0.3"]);
    assert_eq!(turn.messages[0].reply_to, Some(receipt.message));
    lead.finish_turn(TurnOutcome::Finished("thanks".into()))
        .await;
    stays_quiet(&scout).await;
}

#[tokio::test]
async fn a_name_means_this_node_and_never_somebody_elsewhere() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    sees(laptop.bus(), scout.address()).await;
    let error = lead.send(to("Scout", "hello")).await.unwrap_err();
    assert!(error.to_string().contains("server/Scout"), "{error}");
    stays_quiet(&scout).await;
}

#[tokio::test]
async fn a_channel_spans_both_nodes_and_a_mention_wakes_a_member_of_the_other() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout, other) = (
        agent(laptop.bus(), "Lead"),
        agent(server.bus(), "Scout"),
        agent(server.bus(), "Other"),
    );
    let ops = "#ops".parse().unwrap();
    let change = laptop
        .bus()
        .create_channel(
            lead.id(),
            "#ops".parse().unwrap(),
            "deploys".parse().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(change.remote, RemoteDelivery::Relayed);
    until("the channel", || {
        server
            .bus()
            .channels()
            .iter()
            .any(|channel| channel.name == ops && channel.topic.as_str() == "deploys")
    })
    .await;
    for member in [&scout, &other] {
        server.bus().join(member.id(), &ops).unwrap();
    }
    until("the subscription", || {
        laptop
            .bus()
            .members()
            .iter()
            .filter(|record| record.channels.contains(&ops))
            .count()
            == 3
    })
    .await;

    let receipt = lead
        .send(to(
            "#ops",
            "@Scout is it up? @other is not asked by @server/Other",
        ))
        .await
        .unwrap();
    assert_eq!(receipt.remote, RemoteDelivery::Relayed);
    let turn = next_turn(&scout).await;
    assert_eq!(turn.messages[0].channel(), Some(&ops));
    scout.finish_turn(TurnOutcome::Finished("yes".into())).await;
    let turn = next_turn(&lead).await;
    assert_eq!(bodies(&turn), ["yes"]);
    assert_eq!(turn.messages[0].from, *scout.address());

    for bus in [laptop.bus(), server.bus()] {
        let page = bus.read(&ops, None, 10).await.unwrap();
        assert_eq!(page.messages.len(), 2);
    }

    let archived = laptop.bus().archive_channel(lead.id(), &ops).await.unwrap();
    assert_eq!(archived.remote, RemoteDelivery::Relayed);
    until("the archive", || {
        server
            .bus()
            .channels()
            .iter()
            .any(|channel| channel.name == ops && channel.archived)
    })
    .await;
    assert!(matches!(
        scout.send(to("#ops", "late")).await,
        Err(MeshError::Archived(_))
    ));
}

#[tokio::test]
async fn both_nodes_show_the_same_roster_and_follow_its_changes() {
    let home = home().await;
    let laptop = join_as_peer(&home, "laptop").await;
    let server = join_as_peer(&home, "server").await;
    let scout = agent(server.bus(), "Scout");
    sees(laptop.bus(), scout.address()).await;
    let record = laptop
        .bus()
        .members()
        .into_iter()
        .find(|record| record.address() == *scout.address())
        .unwrap();
    assert_eq!(record, server.bus().member(scout.id()).unwrap());

    scout.begin_turn().unwrap();
    let is = |state| state_of(laptop.bus(), scout.address()) == Some(state);
    until("the turn", || is(MemberState::Working)).await;
    let address = scout.address().clone();
    drop(scout);
    until("the end", || {
        state_of(laptop.bus(), &address) == Some(MemberState::Stopped)
    })
    .await;
    drop(server);
    until("the node to leave", || {
        state_of(laptop.bus(), &address).is_none()
    })
    .await;
}

#[tokio::test]
async fn a_member_waits_for_an_answer_from_another_node() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    sees(laptop.bus(), scout.address()).await;
    lead.begin_turn().unwrap();
    for round in ["one", "two", "three"] {
        lead.send(to_member(scout.address(), round)).await.unwrap();
        let request = WaitRequest::for_member(scout.address().clone(), WAIT);
        let (answer, ()) = tokio::join!(lead.wait(request), async {
            next_turn(&scout).await;
            scout
                .finish_turn(TurnOutcome::Finished(format!("done with {round}")))
                .await;
        });
        let answer = answer.unwrap().unwrap();
        assert_eq!(answer.body.as_str(), format!("done with {round}"));
    }
}

#[tokio::test]
async fn members_of_different_nodes_cannot_wait_for_each_other() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (
        Arc::new(agent(laptop.bus(), "Lead")),
        Arc::new(agent(server.bus(), "Scout")),
    );
    for member in [&lead, &scout] {
        member.begin_turn().unwrap();
    }
    for (bus, other) in [(laptop.bus(), &scout), (server.bus(), &lead)] {
        until("the roster", || {
            state_of(bus, other.address()) == Some(MemberState::Working)
        })
        .await;
    }
    // Both start at the same time, so neither node can know about the wait of the other one.
    let start = |waiter: &Arc<_>, target: &oms_mesh::channels::MemberHandle| {
        let waiter: Arc<oms_mesh::channels::MemberHandle> = Arc::clone(waiter);
        let request = WaitRequest::for_member(target.address().clone(), WAIT);
        tokio::spawn(async move { waiter.wait(request).await })
    };
    let (mut first, mut second) = (start(&lead, &scout), start(&scout, &lead));
    let (refused, (refused_member, waiting_member), waiting) = tokio::select! {
        ended = &mut first => (ended.unwrap(), (&lead, &scout), second),
        ended = &mut second => (ended.unwrap(), (&scout, &lead), first),
    };
    match refused {
        Err(MeshError::WaitCycle(error)) => assert_eq!(error.cycle.len(), 3, "{error}"),
        other => panic!("expected a refused cycle, got {other:?}"),
    }
    // The other wait goes on, and the refused member can end it.
    refused_member
        .send(to_member(waiting_member.address(), "after you"))
        .await
        .unwrap();
    let ended = soon("the other wait", waiting).await.unwrap();
    assert_eq!(ended.unwrap().unwrap().body.as_str(), "after you");
}

/// A node can leave at any time. Nobody has to wait for its members until the timeout then.
#[tokio::test]
async fn a_wait_ends_when_the_node_of_the_awaited_member_leaves() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    for member in [&lead, &scout] {
        member.begin_turn().unwrap();
    }
    until("the roster", || {
        state_of(laptop.bus(), scout.address()) == Some(MemberState::Working)
    })
    .await;
    let request = WaitRequest::for_member(scout.address().clone(), WaitRequest::MAX_TIMEOUT);
    let (ended, ()) = tokio::join!(soon("the end of the wait", lead.wait(request)), async {
        until("the wait", || {
            state_of(home.bus(), lead.address()) == Some(MemberState::Waiting)
        })
        .await;
        drop(server);
    });
    assert!(matches!(ended, Err(MeshError::NotRunning(_))), "{ended:?}");
}

/// The user of a node can stop what an agent there has started elsewhere, also after its end.
#[tokio::test]
async fn an_operator_controls_the_workers_of_the_own_node_on_another_one() {
    let home = home().await;
    let (laptop, desk) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "desk").await,
    );
    let server = join_as_server(&home).await;
    let anchor = agent(server.bus(), "Anchor");
    let everybody = format!("agent://{}/*", server.node().node().to_hex());
    for node in [&desk, &laptop] {
        sees(node.bus(), anchor.address()).await;
        allow(&home, Some(node), &everybody, MeshCap::SPAWN_WORKER).await;
    }
    let operator = |bus: &ChannelBus| bus.register(MemberSpec::operator()).unwrap();
    let (user, stranger) = (operator(laptop.bus()), operator(desk.bus()));
    let (lead, other) = (agent(laptop.bus(), "Lead"), agent(laptop.bus(), "Other"));
    let spawned = spawn_when_allowed(laptop.bus(), lead.id()).await;
    next_turn(&lead).await;
    drop(lead);

    let target: MemberRef = spawned.clone().into();
    for (bus, by) in [(laptop.bus(), &other), (desk.bus(), &stranger)] {
        let refused = soon("the new rule", async {
            loop {
                let killed = bus.kill(by.id(), &target, "mine now".parse().unwrap());
                let error = killed.await.unwrap_err().to_string();
                if !error.contains("no policy rule") {
                    return error;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let error = refused.await;
        assert!(error.contains("may not control"), "{error}");
    }

    let bus = laptop.bus();
    bus.steer(user.id(), &target, "measure again".parse().unwrap())
        .await
        .unwrap();
    bus.kill(user.id(), &target, "enough".parse().unwrap())
        .await
        .unwrap();
    until("the end of the worker", || {
        state_of(server.bus(), &spawned) == Some(MemberState::Killed)
    })
    .await;
}

#[tokio::test]
async fn a_worker_on_another_node_reports_to_whoever_started_it() {
    let home = home().await;
    let laptop = join_as_peer(&home, "laptop").await;
    let server = join_as_server(&home).await;
    let anchor = agent(server.bus(), "Anchor");
    sees(laptop.bus(), anchor.address()).await;
    let lead = agent(laptop.bus(), "Lead");

    let refused = laptop.bus().spawn(lead.id(), scout_on_the_server()).await;
    assert!(refused.unwrap_err().to_string().contains("no policy rule"));

    let everybody = format!("agent://{}/*", server.node().node().to_hex());
    allow(&home, Some(&laptop), &everybody, MeshCap::SPAWN_WORKER).await;
    let spawned = spawn_when_allowed(laptop.bus(), lead.id()).await;
    assert_eq!(spawned.node, server.node().node());
    let turn = next_turn(&lead).await;
    assert_eq!(bodies(&turn), ["MEASURE"]);
    assert_eq!(turn.messages[0].from, spawned);

    let target = spawned.clone().into();
    laptop
        .bus()
        .kill(lead.id(), &target, "finished".parse().unwrap())
        .await
        .unwrap();
    until("the end of the worker", || {
        state_of(laptop.bus(), &spawned) == Some(MemberState::Killed)
    })
    .await;
}
