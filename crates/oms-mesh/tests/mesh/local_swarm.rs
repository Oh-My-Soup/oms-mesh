//! A swarm within one process, without any other program, file or socket.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use oms_mesh::{
    address::{ChannelName, MemberRef, Recipient},
    caps::MeshCap,
    channels::{
        DeliveryOutcome, MemberEvent, MemberSpec, OutgoingMessage, RemoteDelivery, SpawnRequest,
        TurnOutcome, WaitRequest,
    },
    error::MeshError,
    one::{MeshOne, MeshOneConfig},
    roster::{MAX_CHANNELS, MAX_CHANNELS_PER_MEMBER, MemberState},
};

use crate::support::{
    Scripted, agent, bodies, id, knows_channel, next_turn, shout, soon, state_of, stays_quiet, to,
    to_member, until,
};

const WAIT: Duration = Duration::from_secs(5);

async fn swarm() -> MeshOne {
    let config = MeshOneConfig {
        host: Some(shout()),
        ..MeshOneConfig::in_memory()
    };
    MeshOne::start(config).await.unwrap()
}

fn worker(name: &str, task: &str) -> SpawnRequest {
    SpawnRequest {
        member: name.parse().unwrap(),
        role: "worker".parse().unwrap(),
        model: None,
        task: task.parse().unwrap(),
        channels: BTreeSet::new(),
        capabilities: MeshCap::worker(),
    }
}

#[tokio::test]
async fn a_worker_gets_a_task_and_its_result_comes_back_and_wakes_the_main_agent() {
    let mesh = swarm().await;
    assert!(mesh.endpoints().is_empty(), "nothing listens");
    let main = mesh.bus().register(MemberSpec::main()).unwrap();
    let scout = mesh
        .bus()
        .spawn(main.id(), worker("Scout", "find it"))
        .await
        .unwrap();
    let turn = next_turn(&main).await;
    assert_eq!(bodies(&turn), ["FIND IT"]);
    assert_eq!(turn.messages[0].from, scout);
    assert!(turn.messages[0].flags.wake_relay);
    until("the worker to be idle", || {
        state_of(mesh.bus(), &scout) == Some(MemberState::Idle)
    })
    .await;
}

#[tokio::test]
async fn a_failed_turn_is_reported_and_an_empty_one_is_not_silent() {
    let script = Scripted(|text| match text {
        "fail" => TurnOutcome::Failed("no network".into()),
        _ => TurnOutcome::Finished(String::new()),
    });
    let mesh = MeshOne::start(MeshOneConfig {
        host: Some(Arc::new(script)),
        ..MeshOneConfig::in_memory()
    })
    .await
    .unwrap();
    let main = mesh.bus().register(MemberSpec::main()).unwrap();
    for (name, task, expected) in [("A", "fail", "no network"), ("B", "x", "without an answer")] {
        mesh.bus()
            .spawn(main.id(), worker(name, task))
            .await
            .unwrap();
        let turn = next_turn(&main).await;
        assert!(bodies(&turn)[0].contains(expected), "{turn:?}");
        main.finish_turn(TurnOutcome::Finished(String::new())).await;
    }
}

#[tokio::test]
async fn a_busy_member_is_not_interrupted_and_sees_the_message_at_its_next_step() {
    let mesh = swarm().await;
    let (scout, reviewer) = (agent(mesh.bus(), "Scout"), agent(mesh.bus(), "Reviewer"));
    scout.begin_turn().unwrap();
    let receipt = reviewer.send(to("scout", "look here too")).await.unwrap();
    assert_eq!(receipt.deliveries[0].outcome, DeliveryOutcome::Injected);
    stays_quiet(&scout).await;
    let unread = scout.take_unread().unwrap();
    assert_eq!(unread.messages[0].body.as_str(), "look here too");
    assert_eq!(scout.take_unread().unwrap().messages.len(), 0);

    // It was seen during the turn, so its end sends no automatic answer.
    scout
        .finish_turn(TurnOutcome::Finished("other work".into()))
        .await;
    stays_quiet(&reviewer).await;
}

#[tokio::test]
async fn a_question_that_a_busy_member_has_not_seen_starts_its_next_turn() {
    let mesh = swarm().await;
    let (scout, reviewer) = (agent(mesh.bus(), "Scout"), agent(mesh.bus(), "Reviewer"));
    scout.begin_turn().unwrap();
    reviewer.send(to("Scout", "are you done?")).await.unwrap();
    scout
        .finish_turn(TurnOutcome::Finished(String::new()))
        .await;
    assert_eq!(bodies(&next_turn(&scout).await), ["are you done?"]);
    scout.finish_turn(TurnOutcome::Finished("yes".into())).await;
    assert_eq!(bodies(&next_turn(&reviewer).await), ["yes"]);
}

#[tokio::test]
async fn channels_reach_their_members_and_mentions_wake_them() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let (scout, reviewer, outsider) = (
        agent(bus, "Scout"),
        agent(bus, "Reviewer"),
        agent(bus, "Outsider"),
    );
    let ops = "#ops".parse().unwrap();
    bus.create_channel(
        scout.id(),
        "#ops".parse().unwrap(),
        "deploys".parse().unwrap(),
    )
    .await
    .unwrap();
    assert!(bus.join(reviewer.id(), &ops).unwrap());

    let receipt = scout.send(to("#ops", "just so you know")).await.unwrap();
    assert_eq!(receipt.deliveries.len(), 1);
    assert_eq!(receipt.deliveries[0].outcome, DeliveryOutcome::Queued);
    stays_quiet(&reviewer).await;

    let receipt = scout
        .send(to("#ops", "@reviewer please check, @Nobody too"))
        .await
        .unwrap();
    assert_eq!(receipt.deliveries[0].outcome, DeliveryOutcome::Woken);
    assert_eq!(receipt.unreached, ["agent://Nobody"]);
    let turn = next_turn(&reviewer).await;
    assert_eq!(
        bodies(&turn),
        ["just so you know", "@reviewer please check, @Nobody too"]
    );
    assert_eq!(outsider.take_unread().unwrap().messages.len(), 0);

    // The answer goes to the channel, and wakes the one who asked.
    reviewer
        .finish_turn(TurnOutcome::Finished("looks good".into()))
        .await;
    let turn = next_turn(&scout).await;
    assert_eq!(bodies(&turn), ["looks good"]);
    assert_eq!(turn.messages[0].channel(), Some(&ops));

    let page = bus.read(&ops, None, 10).await.unwrap();
    assert_eq!(page.messages.len(), 3);
    assert_eq!(page.last_seq, 3);
    let newer = bus.read(&ops, Some(2), 10).await.unwrap();
    assert_eq!(newer.messages.len(), 1);

    bus.part(reviewer.id(), &ops).unwrap();
    bus.archive_channel(scout.id(), &ops).await.unwrap();
    assert!(matches!(
        scout.send(to("#ops", "late")).await,
        Err(MeshError::Archived(_))
    ));
    assert_eq!(bus.read(&ops, None, 10).await.unwrap().messages.len(), 3);
}

/// Two members that answer each other would otherwise never stop.
#[tokio::test]
async fn an_automatic_answer_wakes_but_is_never_answered_automatically() {
    let mesh = swarm().await;
    let (one, two) = (agent(mesh.bus(), "One"), agent(mesh.bus(), "Two"));
    one.send(to("Two", "ping")).await.unwrap();
    next_turn(&two).await;
    two.finish_turn(TurnOutcome::Finished("pong".into())).await;

    let turn = next_turn(&one).await;
    assert_eq!(bodies(&turn), ["pong"]);
    one.finish_turn(TurnOutcome::Finished("thanks".into()))
        .await;
    stays_quiet(&two).await;
    stays_quiet(&one).await;
}

#[tokio::test]
async fn a_broadcast_wakes_everybody_and_nobody_answers_it_automatically() {
    let mesh = swarm().await;
    let (one, two, three) = (
        agent(mesh.bus(), "One"),
        agent(mesh.bus(), "Two"),
        agent(mesh.bus(), "Three"),
    );
    one.send(to("all", "stand-up in five minutes"))
        .await
        .unwrap();
    for member in [&two, &three] {
        next_turn(member).await;
        member.finish_turn(TurnOutcome::Finished("ok".into())).await;
    }
    stays_quiet(&one).await;
}

#[tokio::test]
async fn an_explicit_answer_replaces_the_automatic_one_and_a_progress_note_does_not() {
    let mesh = swarm().await;
    let (asker, scout) = (agent(mesh.bus(), "Asker"), agent(mesh.bus(), "Scout"));
    let main_turn = asker.begin_turn();
    main_turn.unwrap();

    asker.send(to("Scout", "first question")).await.unwrap();
    next_turn(&scout).await;
    scout.send(to("Asker", "the answer")).await.unwrap();
    scout
        .finish_turn(TurnOutcome::Finished("internal notes".into()))
        .await;
    let unread = asker.take_unread().unwrap().messages;
    assert_eq!(unread.len(), 1, "{unread:?}");

    asker.send(to("Scout", "second question")).await.unwrap();
    next_turn(&scout).await;
    let note = OutgoingMessage {
        progress: true,
        ..to("Asker", "this takes a while")
    };
    scout.send(note).await.unwrap();
    scout
        .finish_turn(TurnOutcome::Finished("the result".into()))
        .await;
    let unread = asker.take_unread().unwrap().messages;
    let texts: Vec<_> = unread.iter().map(|message| message.body.as_str()).collect();
    assert_eq!(texts, ["this takes a while", "the result"]);
}

#[tokio::test]
async fn a_wait_ends_with_the_message_that_it_is_for() {
    let mesh = swarm().await;
    let (main, scout) = (agent(mesh.bus(), "Lead"), agent(mesh.bus(), "Scout"));
    main.begin_turn().unwrap();
    main.send(to("Scout", "report")).await.unwrap();
    next_turn(&scout).await;
    let wait = WaitRequest::for_member(scout.address().clone(), WAIT);
    let (waited, ()) = tokio::join!(main.wait(wait), async {
        until("the wait", || {
            state_of(mesh.bus(), main.address()) == Some(MemberState::Waiting)
        })
        .await;
        scout
            .finish_turn(TurnOutcome::Finished("all good".into()))
            .await;
    });
    assert_eq!(waited.unwrap().unwrap().body.as_str(), "all good");
    assert_eq!(main.take_unread().unwrap().messages.len(), 0);
    assert_eq!(
        state_of(mesh.bus(), main.address()),
        Some(MemberState::Working)
    );

    // A message that is there already ends the next wait at once.
    scout.send(to("Lead", "one more thing")).await.unwrap();
    let message = main.wait(WaitRequest::for_anyone(WAIT)).await.unwrap();
    assert_eq!(message.unwrap().body.as_str(), "one more thing");
}

#[tokio::test]
async fn members_cannot_wait_for_each_other() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let members = ["A", "B", "C"].map(|name| Arc::new(agent(bus, name)));
    for member in &members {
        member.begin_turn().unwrap();
    }
    let [first, second, third] = &members;
    let mut waits = Vec::new();
    for (waiter, target) in [(first, second), (second, third)] {
        let request = WaitRequest::for_member(target.address().clone(), WAIT);
        let member = Arc::clone(waiter);
        waits.push(tokio::spawn(async move { member.wait(request).await }));
        until("the wait", || {
            state_of(bus, waiter.address()) == Some(MemberState::Waiting)
        })
        .await;
    }
    let closing = WaitRequest::for_member(first.address().clone(), WAIT);
    match third.wait(closing).await {
        Err(MeshError::WaitCycle(error)) => {
            assert_eq!(error.cycle.len(), 4, "{error}");
            assert_eq!(error.cycle.first(), error.cycle.last());
        }
        other => panic!("expected a refused cycle, got {other:?}"),
    }
    // The refused member still runs, so it can end the other waits.
    third.send(to("B", "for b")).await.unwrap();
    let ended = soon("the second wait", waits.pop().unwrap()).await.unwrap();
    assert_eq!(ended.unwrap().unwrap().body.as_str(), "for b");
    second.send(to("A", "for a")).await.unwrap();
    let ended = soon("the first wait", waits.pop().unwrap()).await.unwrap();
    assert_eq!(ended.unwrap().unwrap().body.as_str(), "for a");
}

#[tokio::test]
async fn a_wait_fails_as_soon_as_nobody_can_end_it() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let (lead, scout) = (Arc::new(agent(bus, "Lead")), agent(bus, "Scout"));
    lead.begin_turn().unwrap();
    for request in [
        WaitRequest::for_anyone(WAIT),
        WaitRequest::for_member(scout.address().clone(), WAIT),
    ] {
        let refused = lead.wait(request).await;
        assert!(
            matches!(
                refused,
                Err(MeshError::NoRunnablePeer | MeshError::NotRunning(_))
            ),
            "{refused:?}"
        );
    }

    scout.begin_turn().unwrap();
    let request = WaitRequest::for_member(scout.address().clone(), WAIT);
    let waiting = {
        let lead = Arc::clone(&lead);
        tokio::spawn(async move { lead.wait(request).await })
    };
    until("the wait", || {
        state_of(bus, lead.address()) == Some(MemberState::Waiting)
    })
    .await;
    // The scout ends its turn, and it owed no answer.
    scout
        .finish_turn(TurnOutcome::Finished("done".into()))
        .await;
    let ended = soon("the wait", waiting).await.unwrap();
    assert!(matches!(ended, Err(MeshError::NotRunning(_))), "{ended:?}");

    let timed = WaitRequest {
        independent: true,
        ..WaitRequest::for_anyone(Duration::from_millis(20))
    };
    assert!(lead.wait(timed).await.unwrap().is_none());
}

#[tokio::test]
async fn a_wait_for_a_channel_needs_a_place_in_it_and_ends_with_the_channel() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let (lead, scout) = (agent(bus, "Lead"), agent(bus, "Scout"));
    for member in [&lead, &scout] {
        member.begin_turn().unwrap();
    }
    let ops: ChannelName = "#ops".parse().unwrap();
    bus.create_channel(scout.id(), ops.clone(), "".parse().unwrap())
        .await
        .unwrap();
    let wait = || {
        lead.wait(WaitRequest {
            channel: Some(ops.clone()),
            ..WaitRequest::for_anyone(WAIT)
        })
    };
    let refused = wait().await.unwrap_err();
    assert!(refused.to_string().contains("has not joined"), "{refused}");

    bus.join(lead.id(), &ops).unwrap();
    let (ended, ()) = tokio::join!(wait(), async {
        until("the wait", || {
            state_of(bus, lead.address()) == Some(MemberState::Waiting)
        })
        .await;
        bus.archive_channel(scout.id(), &ops).await.unwrap();
    });
    assert!(matches!(ended, Err(MeshError::Archived(_))), "{ended:?}");
}

#[tokio::test]
async fn a_message_for_a_wait_that_was_given_up_is_not_lost() {
    let mesh = swarm().await;
    let (lead, scout) = (agent(mesh.bus(), "Lead"), agent(mesh.bus(), "Scout"));
    lead.begin_turn().unwrap();
    scout.begin_turn().unwrap();
    {
        let mut wait = std::pin::pin!(lead.wait(WaitRequest::for_anyone(WAIT)));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut wait)
                .await
                .is_err()
        );
        // The message ends the wait, but its result is never taken.
        scout.send(to("Lead", "hello")).await.unwrap();
    }
    let unread = lead.take_unread().unwrap().messages;
    assert_eq!(unread[0].body.as_str(), "hello");
}

#[tokio::test]
async fn a_worker_can_be_steered_and_ended_by_whoever_started_it_and_by_nobody_else() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let main = bus.register(MemberSpec::main()).unwrap();
    let stranger = agent(bus, "Stranger");
    let scout = bus
        .register(MemberSpec {
            spawned_by: Some(main.address().clone()),
            ..MemberSpec::worker(id("Scout"), "scout".parse().unwrap())
        })
        .unwrap();
    main.send(to("Scout", "count the files")).await.unwrap();
    next_turn(&scout).await;

    let target: MemberRef = "Scout".parse().unwrap();
    let steered = bus
        .steer(stranger.id(), &target, "stop that".parse().unwrap())
        .await;
    assert!(matches!(steered, Err(MeshError::NotItsWorker { .. })));
    bus.steer(main.id(), &target, "only the large ones".parse().unwrap())
        .await
        .unwrap();
    match soon("the instruction", scout.next_event()).await {
        Some(MemberEvent::Steer(note)) => assert_eq!(note.note.as_str(), "only the large ones"),
        other => panic!("expected an instruction, got {other:?}"),
    }

    let killed = bus
        .kill(stranger.id(), &target, "in the way".parse().unwrap())
        .await;
    assert!(matches!(killed, Err(MeshError::NotItsWorker { .. })));
    bus.kill(main.id(), &target, "too slow".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(scout.killed().await.as_str(), "too slow");
    assert!(scout.next_event().await.is_none());
    assert_eq!(state_of(bus, scout.address()), Some(MemberState::Killed));
    // The main agent still waits for its answer, and learns that there will be none.
    assert!(bodies(&next_turn(&main).await)[0].contains("too slow"));

    let late = main
        .send(to_member(scout.address(), "hello?"))
        .await
        .unwrap();
    assert!(late.undelivered().is_some());
}

/// A turn can be over although nobody who steers it can know that yet.
#[tokio::test]
async fn an_instruction_that_is_too_late_for_a_turn_gets_one_of_its_own() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let main = bus.register(MemberSpec::main()).unwrap();
    let (asker, scout) = (agent(bus, "Asker"), agent(bus, "Scout"));
    asker.send(to("Scout", "the first question")).await.unwrap();
    next_turn(&scout).await;
    let target: MemberRef = "Scout".parse().unwrap();
    bus.steer(main.id(), &target, "look again".parse().unwrap())
        .await
        .unwrap();
    scout.finish_turn(TurnOutcome::Finished("one".into())).await;
    assert_eq!(bodies(&next_turn(&asker).await), ["one"]);
    let is_working = || state_of(bus, scout.address()) == Some(MemberState::Working);
    assert!(is_working(), "the instruction waits for its host");

    let event = soon("the instruction", scout.next_event()).await;
    assert!(matches!(event, Some(MemberEvent::Steer(_))), "{event:?}");
    // A question in this turn does not get the output that belongs to the instruction.
    let receipt = asker
        .send(to("Scout", "the second question"))
        .await
        .unwrap();
    assert_eq!(receipt.deliveries[0].outcome, DeliveryOutcome::Injected);
    stays_quiet(&scout).await;
    scout
        .finish_turn(TurnOutcome::Finished("looked again".into()))
        .await;
    assert_eq!(asker.take_unread().unwrap().messages.len(), 0);
    assert_eq!(bodies(&next_turn(&scout).await), ["the second question"]);
    scout.finish_turn(TurnOutcome::Finished("two".into())).await;
    let unread = asker.take_unread().unwrap().messages;
    assert_eq!(unread[0].body.as_str(), "two");
    assert!(!is_working());
}

/// The program of a member can need a moment to notice its end, and its name is free before that.
#[tokio::test]
async fn an_old_wait_does_not_end_the_turn_of_a_new_member_with_the_same_name() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let main = bus.register(MemberSpec::main()).unwrap();
    let (asker, old) = (agent(bus, "Asker"), agent(bus, "Scout"));
    let request = WaitRequest {
        independent: true,
        ..WaitRequest::for_anyone(WAIT)
    };
    let mut wait = Box::pin(old.wait(request));
    tokio::select! {
        biased;
        ended = &mut wait => panic!("nobody has written: {ended:?}"),
        () = std::future::ready(()) => {}
    }
    let target: MemberRef = "Scout".parse().unwrap();
    bus.kill(main.id(), &target, "a new one comes".parse().unwrap())
        .await
        .unwrap();
    let new = agent(bus, "Scout");
    asker.send(to("Scout", "are you new?")).await.unwrap();
    next_turn(&new).await;
    drop(wait);
    assert!(matches!(old.begin_turn(), Err(MeshError::NotRunning(_))));
    assert_eq!(
        state_of(bus, new.address()),
        Some(MemberState::Working),
        "the old member has ended the turn of the new one"
    );
    new.finish_turn(TurnOutcome::Finished("yes".into())).await;
    assert_eq!(bodies(&next_turn(&asker).await), ["yes"]);
}

#[tokio::test]
async fn a_member_can_only_do_what_it_was_given_and_pass_on_only_that() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let limited = bus
        .register(MemberSpec {
            capabilities: MeshCap::DISCOVER | MeshCap::SPAWN_WORKER,
            ..MemberSpec::worker(id("Limited"), "limited".parse().unwrap())
        })
        .unwrap();
    let main = agent(bus, "Lead");
    let refused = limited.send(to_member(main.address(), "hi")).await;
    assert!(matches!(refused, Err(MeshError::MissingCapability { .. })));
    // Its worker would be able to send messages, which it cannot do itself.
    let escalated = bus.spawn(limited.id(), worker("Helper", "send this")).await;
    assert!(
        matches!(&escalated, Err(MeshError::MissingCapability { capability, .. })
            if capability.contains("send-a2a")),
        "{escalated:?}"
    );
    main.send(to_member(limited.address(), "hi")).await.unwrap();
    next_turn(&limited).await;
}

#[tokio::test]
async fn a_worker_cannot_have_a_name_that_means_somebody_else() {
    let mesh = swarm().await;
    let lead = agent(mesh.bus(), "Lead");
    // Neither of them is there, but what they may do depends on their names.
    for name in ["Main", "operator"] {
        let refused = mesh.bus().spawn(lead.id(), worker(name, "lead us")).await;
        assert!(
            refused
                .unwrap_err()
                .to_string()
                .contains("cannot have the name"),
            "{name}"
        );
    }
    let refused = mesh.bus().spawn(lead.id(), worker("lead", "me too")).await;
    assert!(matches!(refused, Err(MeshError::AlreadyExists { .. })));
}

/// A person has no turns, but whoever asks them something can wait for the answer.
#[tokio::test]
async fn a_person_reads_and_answers_when_they_want_to() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let operator = bus.register(MemberSpec::operator()).unwrap();
    let scout = agent(bus, "Scout");
    scout.begin_turn().unwrap();
    let receipt = scout.send(to("operator", "which one?")).await.unwrap();
    assert_eq!(receipt.deliveries[0].outcome, DeliveryOutcome::Queued);
    stays_quiet(&operator).await;
    assert_eq!(operator.take_unread().unwrap().messages.len(), 1);

    let request = WaitRequest::for_member(operator.address().clone(), WAIT);
    let (answer, ()) = tokio::join!(scout.wait(request), async {
        until("the wait", || {
            state_of(bus, scout.address()) == Some(MemberState::Waiting)
        })
        .await;
        operator.send(to("Scout", "the small one")).await.unwrap();
    });
    assert_eq!(answer.unwrap().unwrap().body.as_str(), "the small one");
}

/// A swarm that opens a channel for each task would otherwise come to an end some day.
#[tokio::test]
async fn archived_channels_make_room_for_new_ones_and_open_ones_do_not() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let lead = agent(bus, "Lead");
    let name = |number: usize| format!("#task-{number}").parse().unwrap();
    for number in 0..MAX_CHANNELS + 5 {
        let created = bus.create_channel(lead.id(), name(number), "".parse().unwrap());
        assert_eq!(created.await.unwrap().remote, RemoteDelivery::Relayed);
        bus.archive_channel(lead.id(), &name(number)).await.unwrap();
    }
    assert_eq!(bus.channels().len(), MAX_CHANNELS);
    assert!(!knows_channel(bus, &name(0)), "it was the first one");
    assert!(knows_channel(bus, &name(MAX_CHANNELS + 4)));

    let mut open = 1;
    let refused = loop {
        let next = name(MAX_CHANNELS * 2 + open);
        let created = bus.create_channel(lead.id(), next.clone(), "".parse().unwrap());
        if let Err(error) = created.await {
            break error;
        }
        bus.part(lead.id(), &next).unwrap();
        open += 1;
    };
    assert!(matches!(refused, MeshError::LimitReached { .. }));
    assert_eq!(open, MAX_CHANNELS);
}

#[tokio::test]
async fn a_member_that_can_join_no_more_channels_creates_none() {
    let mesh = swarm().await;
    let bus = mesh.bus();
    let lead = agent(bus, "Lead");
    let name = |number: usize| format!("#task-{number}").parse().unwrap();
    let create = |number| bus.create_channel(lead.id(), name(number), "".parse().unwrap());
    // It is in `#main` already.
    for number in 1..MAX_CHANNELS_PER_MEMBER {
        create(number).await.unwrap();
    }
    let refused = create(MAX_CHANNELS_PER_MEMBER).await;
    assert!(matches!(refused, Err(MeshError::LimitReached { .. })));
    assert!(!knows_channel(bus, &name(MAX_CHANNELS_PER_MEMBER)));
    bus.archive_channel(lead.id(), &name(1)).await.unwrap();
    create(MAX_CHANNELS_PER_MEMBER).await.unwrap();
}

#[tokio::test]
async fn a_full_mailbox_refuses_messages_and_says_how_many_are_missing() {
    let mesh = swarm().await;
    let (scout, flood) = (agent(mesh.bus(), "Scout"), agent(mesh.bus(), "Flood"));
    scout.begin_turn().unwrap();
    for number in 0..oms_mesh::channels::MAILBOX_CAPACITY {
        let receipt = flood.send(to("#main", &format!("{number}"))).await.unwrap();
        assert_eq!(receipt.deliveries[0].outcome, DeliveryOutcome::Injected);
    }
    let receipt = flood.send(to("Scout", "one too many")).await.unwrap();
    assert!(receipt.undelivered().unwrap().contains("full"));
    let unread = scout.take_unread().unwrap();
    assert_eq!(unread.messages.len(), oms_mesh::channels::MAILBOX_CAPACITY);
    assert_eq!(unread.missed, 1);
    let recipient = Recipient::Member(MemberRef::local(id("Scout")));
    let again = OutgoingMessage::new(recipient, "now".parse().unwrap());
    assert!(flood.send(again).await.unwrap().undelivered().is_none());
}
