//! Guests: workers that another node has started. They act with the rights that this node gave them,
//! and not with those of the node that runs them.

use std::{collections::BTreeSet, sync::Arc};

use async_trait::async_trait;
use oms_mesh::{
    address::NodeRef,
    caps::MeshCap,
    channels::{
        DeliveryOutcome, MemberCredential, MemberHandle, MemberSpec, PostReceipt, SpawnRequest,
        TurnOutcome, WorkerHost,
    },
    command::{CommandOutput, MeshCommand},
    error::{ErrorCode, MeshError},
    identity::MeshIdentity,
    joined::{JoinConfig, JoinedMesh},
    node::{ServiceCall, ServiceHandler},
    one::{MeshOne, MeshOneConfig},
    policy::{PolicyRule, SubjectPattern, TargetPattern},
    protocol::ServiceResponse,
    token::{Attenuation, MeshToken},
};
use oms_sdk::FixedClock;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::{
    separate_router::{RELAY, Relay, all_use, without_router},
    support::{
        Reports, agent, allow, bodies, control_plane, home, home_with, id, invite, join_as_peer,
        join_config, join_with, knows_channel, next_turn, sees, send_when_allowed, soon, to,
        to_member, until,
    },
};

/// Hands workers to the test, which then plays their program.
#[derive(Clone)]
struct Stage(mpsc::UnboundedSender<MemberHandle>);

#[async_trait]
impl WorkerHost for Stage {
    async fn start(&self, worker: MemberHandle) -> Result<(), MeshError> {
        self.0.send(worker).map_err(|_| MeshError::Closed)
    }
}

impl Stage {
    async fn join(&self, home: &MeshOne, name: &str, grants: &[(&str, MeshCap)]) -> JoinedMesh {
        join_with(JoinConfig {
            host: Some(Arc::new(self.clone())),
            ..join_config(home, invite(home, name, grants).await)
        })
        .await
    }
}

fn members_of(node: &JoinedMesh) -> String {
    format!("agent://{}/", node.node().node().to_hex())
}

fn request(member: &str) -> SpawnRequest {
    SpawnRequest {
        member: member.parse().unwrap(),
        role: "guest".parse().unwrap(),
        model: None,
        task: "look around".parse().unwrap(),
        channels: BTreeSet::from(["#lab".parse().unwrap()]),
        capabilities: MeshCap::ALL,
    }
}

async fn run(node: &JoinedMesh, by: &MemberHandle, text: &str) -> Result<CommandOutput, MeshError> {
    node.node()
        .execute(by.id(), MeshCommand::parse(text)?)
        .await
}

/// Waits until these nodes know the newest policy.
async fn know_the_policy(home: &MeshOne, nodes: &[&JoinedMesh]) {
    let revision = control_plane(home).status().policy.revision;
    until("the policy", || {
        nodes
            .iter()
            .all(|node| node.node().status().policy_revision == revision)
    })
    .await;
}

fn outcome_for<'a>(receipt: &'a PostReceipt, member: &MemberHandle) -> Option<&'a DeliveryOutcome> {
    receipt
        .deliveries
        .iter()
        .find(|delivery| delivery.to == *member.address())
        .map(|delivery| &delivery.outcome)
}

/// A desktop that may do everything runs a worker of a lab that may do little.
struct Visit {
    home: MeshOne,
    lab: JoinedMesh,
    desktop: JoinedMesh,
    /// Has started the guest.
    lead: MemberHandle,
    /// Runs the turn with its task.
    guest: MemberHandle,
    /// More workers on both nodes.
    workers: mpsc::UnboundedReceiver<MemberHandle>,
}

impl Visit {
    async fn begin() -> Self {
        Self::begin_in(home().await).await
    }

    async fn begin_in(home: MeshOne) -> Self {
        let (sender, mut workers) = mpsc::unbounded_channel();
        let stage = Stage(sender);
        let desktop = stage.join(&home, "desktop", &[("*", MeshCap::ALL)]).await;
        let lab = stage
            .join(&home, "lab", &[("#lab", MeshCap::SEND_A2A)])
            .await;
        let caps = MeshCap::worker() | MeshCap::SPAWN_WORKER;
        for targets in [
            format!("{}*", members_of(&lab)),
            format!("{}Visitor*", members_of(&desktop)),
        ] {
            allow(&home, Some(&lab), &targets, caps).await;
        }
        know_the_policy(&home, &[&lab, &desktop]).await;

        let lead = agent(lab.bus(), "Lead");
        let channel = "#lab".parse().unwrap();
        lab.bus()
            .create_channel(lead.id(), "#lab".parse().unwrap(), "".parse().unwrap())
            .await
            .unwrap();
        until("the channel", || knows_channel(desktop.bus(), &channel)).await;
        let visitor = format!("{}Visitor", members_of(&desktop));
        lab.bus().spawn(lead.id(), request(&visitor)).await.unwrap();
        let guest = soon("the guest", workers.recv()).await.unwrap();
        assert_eq!(bodies(&next_turn(&guest).await), ["look around"]);
        Self {
            home,
            lab,
            desktop,
            lead,
            guest,
            workers,
        }
    }
}

struct Files;

#[async_trait]
impl ServiceHandler for Files {
    async fn call(&self, _call: ServiceCall) -> ServiceResponse {
        ServiceResponse::Result(Value::String("a letter".into()))
    }
}

#[tokio::test]
async fn a_guest_cannot_borrow_the_rights_of_the_node_that_runs_it() {
    let visit = Visit::begin().await;
    let Visit { desktop, guest, .. } = &visit;
    let butler = agent(desktop.bus(), "Butler");
    let server = join_as_peer(&visit.home, "server").await;
    let anchor = agent(server.bus(), "Anchor");
    sees(desktop.bus(), anchor.address()).await;
    desktop
        .node()
        .provide(
            "svc://files".parse().unwrap(),
            "letters".parse().unwrap(),
            Arc::new(Files),
        )
        .unwrap();

    // The desktop may do everything, and so may the agents that act in its name.
    for command in [
        "policy show",
        "read #main",
        "post #main only for the house",
        "post server/Anchor hello",
        "expose svc://files",
        "call svc://files list",
    ] {
        run(desktop, &butler, command).await.unwrap();
    }
    let server_post = format!("post {}Anchor hello", members_of(&server));
    let server_add = format!("add {}Visitor help me", members_of(&server));
    for command in [
        "policy show",
        "policy allow * all *",
        "token invite --caps all",
        "read #main",
        "post #main hello",
        "channel join #main",
        "channel topic #main ours",
        "channel create #ours",
        "post Butler hello",
        "steer Butler stop",
        "kill Butler",
        "add Helper help me",
        server_post.as_str(),
        server_add.as_str(),
        "expose svc://files",
        "expose svc://files --withdraw",
        "call svc://files list",
    ] {
        match run(desktop, guest, command).await {
            Err(error) => assert_eq!(error.code(), ErrorCode::Denied, "{command}: {error}"),
            Ok(output) => panic!("{command} should have been refused: {}", output.text),
        }
    }
    // Hidden remote node names must not even resolve to a node ID.
    let server_hex = server.node().node().to_hex();
    for command in ["post server/Anchor hello", "add server/Visitor help me"] {
        let error = run(desktop, guest, command).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound, "{command}: {error}");
        assert!(
            !error.to_string().contains(&server_hex),
            "{command} leaked node ID: {error}"
        );
    }

    let status = run(desktop, guest, "status").await.unwrap().text;
    assert!(
        status.contains("Visitor") && status.contains("lab/Lead") && status.contains("#lab"),
        "{status}"
    );
    for hidden in ["Butler", "Anchor", "#main"] {
        assert!(!status.contains(hidden), "{hidden} is visible in {status}");
    }
    let peers = run(desktop, guest, "peers").await.unwrap().text;
    assert!(
        peers.contains("lab") && !peers.contains("server"),
        "{peers}"
    );
    let services = run(desktop, guest, "discover").await.unwrap().text;
    assert_eq!(services, "no service matches");
    assert_eq!(desktop.bus().unread_count(guest.id()), 0);
}

#[tokio::test]
async fn a_guest_does_its_work_and_reports_to_whoever_started_it() {
    let Visit {
        desktop,
        lead,
        guest,
        ..
    } = &Visit::begin().await;
    let note = run(desktop, guest, "post #lab a first look").await.unwrap();
    assert!(
        !note.text.contains("but not on other nodes"),
        "{}",
        note.text
    );
    guest
        .finish_turn(TurnOutcome::Finished("all is well".into()))
        .await;
    assert_eq!(
        bodies(&next_turn(lead).await),
        ["a first look", "all is well"]
    );
    lead.send(to_member(guest.address(), "look again"))
        .await
        .unwrap();
    assert_eq!(bodies(&next_turn(guest).await), ["look again"]);
}

#[tokio::test]
async fn a_guest_passes_on_only_what_it_was_given() {
    let Visit {
        lab,
        desktop,
        guest,
        ..
    } = &Visit::begin().await;
    let shown = run(desktop, guest, "token show").await.unwrap();
    assert_eq!(shown.data["subject"], lab.node().node().to_string());

    let key = MeshIdentity::generate().unwrap().node_id();
    let delegate = |rights: &str| format!("token delegate {key} {rights}");
    let passed = run(desktop, guest, &delegate("--caps send-a2a --scope #lab"))
        .await
        .unwrap();
    let token: MeshToken = passed.text.parse().unwrap();
    assert_eq!(token.grant().subject, lab.node().node());
    assert_eq!(token.blocks().len(), 2);

    for wider in [
        "--caps send-a2a",
        "--caps send-a2a --scope #house",
        "--caps admin-policy --scope mesh://policy",
    ] {
        let refused = run(desktop, guest, &delegate(wider)).await;
        assert!(matches!(refused, Err(MeshError::Credential(_))), "{wider}");
    }
}

/// The lab renews the credential of its guest, and the desktop those that come from it.
#[tokio::test]
async fn the_workers_of_a_guest_have_its_rights_and_keep_them_in_a_new_epoch() {
    let Visit {
        home,
        lab,
        desktop,
        guest,
        mut workers,
        ..
    } = Visit::begin().await;
    let mut all = Vec::new();
    for name in ["VisitorHelper", "lab/Returner"] {
        let command = format!("add {name} --channel #lab --caps send-a2a help me");
        run(&desktop, &guest, &command).await.unwrap();
        let worker = soon("the worker", workers.recv()).await.unwrap();
        next_turn(&worker).await;
        let refused = worker.send(to("#main", "hello")).await;
        assert!(refused.is_err(), "{name} has more rights than the guest");
        all.push(worker);
    }
    for round in 0..2 {
        control_plane(&home).bump_policy_epoch().await.unwrap();
        know_the_policy(&home, &[&lab, &desktop]).await;
        for command in ["channel leave #lab", "channel join #lab"] {
            run(&desktop, &guest, command).await.unwrap();
        }
        for member in all.iter().chain([&guest]) {
            let receipt = member.send(to("#lab", "still here")).await.unwrap();
            assert_eq!(
                receipt.undelivered(),
                None,
                "{} in round {round}",
                member.id()
            );
        }
    }
}

/// The credentials of the lab itself stay good, so nothing else tells it to renew them.
#[tokio::test]
async fn a_guest_goes_on_after_the_credentials_of_its_node_were_revoked() {
    let Visit {
        home,
        lab,
        desktop,
        guest,
        ..
    } = &Visit::begin().await;
    control_plane(home)
        .revoke_credentials(NodeRef::Id(desktop.node().node()))
        .await
        .unwrap();
    know_the_policy(home, &[lab, desktop]).await;
    send_when_allowed(guest, to("#lab", "still here")).await;
}

/// While the lab has no router, it cannot renew the credential of its guest.
#[tokio::test]
async fn a_guest_gets_its_new_credential_after_an_interruption() {
    let home = without_router().await;
    let first = Relay::start(&home, "first", &RELAY, &Reports::default()).await;
    let Visit {
        home,
        lab,
        desktop,
        guest,
        ..
    } = &Visit::begin_in(home).await;
    let nodes = [lab, desktop];
    drop(first);
    until("the end of the router", || {
        nodes
            .iter()
            .all(|node| node.node().status().router.is_none())
    })
    .await;
    control_plane(home).bump_policy_epoch().await.unwrap();
    let second = Relay::start(home, "second", &RELAY, &Reports::default()).await;
    all_use(&second, &nodes).await;
    know_the_policy(home, &nodes).await;
    let receipt = guest.send(to("#lab", "still here")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
}

/// Nobody can renew the credential of a guest whose node is gone.
#[tokio::test]
async fn a_guest_without_its_node_misses_messages_after_a_new_epoch_and_learns_it() {
    let Visit {
        home,
        lab,
        desktop,
        lead,
        guest,
        ..
    } = Visit::begin().await;
    let butler = agent(desktop.bus(), "Butler");
    let channel = "#lab".parse().unwrap();
    desktop.bus().join(butler.id(), &channel).unwrap();
    let receipt = butler.send(to("#lab", "first")).await.unwrap();
    assert_eq!(
        outcome_for(&receipt, &guest),
        Some(&DeliveryOutcome::Injected)
    );

    let origin = lab.node().node();
    drop((lead, lab));
    until("the end of the lab", || {
        desktop
            .bus()
            .nodes()
            .iter()
            .all(|(node, ..)| *node != origin)
    })
    .await;
    control_plane(&home).bump_policy_epoch().await.unwrap();
    know_the_policy(&home, &[&desktop]).await;
    let receipt = butler.send(to("#lab", "second")).await.unwrap();
    let Some(DeliveryOutcome::Failed { reason }) = outcome_for(&receipt, &guest) else {
        panic!("the credential is out of date: {receipt:?}");
    };
    assert!(reason.contains("out of date"), "{reason}");
    let unread = guest.take_unread().unwrap();
    assert_eq!(unread.messages.len(), 1);
    assert_eq!(unread.missed, 1);
}

#[tokio::test]
async fn a_guest_loses_its_rights_when_the_node_that_gave_them_is_revoked() {
    let Visit {
        home,
        lab,
        desktop,
        guest,
        ..
    } = &Visit::begin().await;
    let butler = agent(desktop.bus(), "Butler");
    let channel = "#lab".parse().unwrap();
    desktop.bus().join(butler.id(), &channel).unwrap();
    guest.send(to("#lab", "still here")).await.unwrap();

    control_plane(home)
        .revoke_node(NodeRef::Id(lab.node().node()))
        .await
        .unwrap();
    know_the_policy(home, &[desktop]).await;
    let refused = guest.send(to("#lab", "and now?")).await.unwrap_err();
    assert!(refused.to_string().contains("revoked"), "{refused}");
    let receipt = butler.send(to("#lab", "for the house")).await.unwrap();
    assert_eq!(outcome_for(&receipt, guest), None);
}

/// An agent with a key of its own is bound to its credential as well, and so are its workers.
#[tokio::test]
async fn a_worker_of_an_agent_with_its_own_key_gets_no_more_than_that() {
    let home = home().await;
    let (sender, mut workers) = mpsc::unbounded_channel();
    let desktop = Stage(sender)
        .join(&home, "desktop", &[("*", MeshCap::ALL)])
        .await;
    let lead = agent(desktop.bus(), "Lead");
    let key = MeshIdentity::generate().unwrap();
    let own = desktop.node().credential();
    let token = desktop
        .node()
        .delegate(
            lead.id(),
            Attenuation {
                delegate: key.node_id(),
                agent: Some(id("Courier")),
                caps: MeshCap::worker() | MeshCap::SPAWN_WORKER,
                scope: vec![TargetPattern::members_of(desktop.node().node())],
                not_after_ms: own.not_after_ms(),
            },
        )
        .unwrap();
    let courier = desktop
        .bus()
        .register(MemberSpec {
            capabilities: MeshCap::ALL,
            credential: Some(MemberCredential {
                token,
                identity: Some(key),
            }),
            ..MemberSpec::worker(id("Courier"), "agent".parse().unwrap())
        })
        .unwrap();
    run(&desktop, &courier, "add Runner --caps all run")
        .await
        .unwrap();
    let runner = soon("the worker", workers.recv()).await.unwrap();
    let receipt = runner
        .send(to_member(lead.address(), "I am here"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    for command in ["post #main hello", "policy show"] {
        let refused = run(&desktop, &runner, command).await.unwrap_err();
        assert_eq!(refused.code(), ErrorCode::Denied, "{command}: {refused}");
    }
}

/// The worker gets a part of the credential of its node, so that one has to be renewed before.
#[tokio::test]
async fn a_worker_can_be_started_elsewhere_after_the_credential_of_its_node_has_expired() {
    let clock = Arc::new(FixedClock::new(1_800_000_000_000));
    let home = home_with(MeshOneConfig {
        clock: Arc::<FixedClock>::clone(&clock),
        ..MeshOneConfig::in_memory()
    })
    .await;
    let (sender, mut workers) = mpsc::unbounded_channel();
    let mut nodes = Vec::new();
    for name in ["lab", "desktop"] {
        let invitation = invite(&home, name, &[("*", MeshCap::ALL)]).await;
        nodes.push(
            join_with(JoinConfig {
                clock: Arc::<FixedClock>::clone(&clock),
                host: Some(Arc::new(Stage(sender.clone()))),
                ..join_config(&home, invitation)
            })
            .await,
        );
    }
    let (lab, desktop) = (&nodes[0], &nodes[1]);
    let lead = agent(lab.bus(), "Lead");
    clock.advance_ms(2 * 60 * 60 * 1000);
    let visitor = format!("{}Visitor", members_of(desktop));
    let request = SpawnRequest {
        channels: BTreeSet::new(),
        ..request(&visitor)
    };
    lab.bus().spawn(lead.id(), request).await.unwrap();
    let guest = soon("the guest", workers.recv()).await.unwrap();
    assert_eq!(bodies(&next_turn(&guest).await), ["look around"]);
}

/// Stopping or dropping a guest must never escalate its replies to the host node's credential.
#[tokio::test]
async fn an_ended_guest_never_answers_forbidden_targets_with_host_rights() {
    let visit = Visit::begin().await;
    let Visit {
        home,
        lab,
        desktop,
        lead,
        guest,
        ..
    } = visit;
    let server = join_as_peer(&home, "server").await;
    let anchor = agent(server.bus(), "Anchor");
    sees(server.bus(), guest.address()).await;
    // Finish the initial task turn so the guest is idle when Anchor wakes it.
    guest
        .finish_turn(TurnOutcome::Finished("ready".into()))
        .await;
    next_turn(&lead).await;

    // Anchor wakes the guest directly; the guest is not permitted to message server/Anchor.
    anchor.begin_turn().unwrap();
    let receipt = anchor
        .send(to_member(guest.address(), "status?"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    next_turn(&guest).await;

    // Killing the guest with an attacker-chosen reason must not send that reason to Anchor
    // under desktop's unrestricted host credential.
    let target = guest.address().clone().into();
    lab.bus()
        .kill(lead.id(), &target, "exfiltrated secret".parse().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(crate::support::QUIET).await;
    assert_eq!(
        server.bus().unread_count(anchor.id()),
        0,
        "ended guest escalated to desktop's credential and reached server/Anchor"
    );
    drop((desktop, guest, anchor, server, lab, home));
}

/// Without `discover`, a guest must not learn about hidden local/remote members or remote nodes
/// through name resolution, mentions, or `wait`.
#[tokio::test]
async fn a_guest_cannot_probe_hidden_nodes_or_members_through_resolution_mentions_or_waits() {
    use std::time::Duration;

    use oms_mesh::channels::WaitRequest;

    let visit = Visit::begin().await;
    let Visit {
        home,
        desktop,
        lead,
        guest,
        ..
    } = &visit;
    let butler = agent(desktop.bus(), "Butler");
    let server = join_as_peer(home, "server").await;
    let anchor = agent(server.bus(), "Anchor");
    let secret = agent(server.bus(), "Secret");
    sees(desktop.bus(), anchor.address()).await;
    sees(desktop.bus(), secret.address()).await;

    let lab_channel = "#lab".parse().unwrap();
    desktop.bus().join(butler.id(), &lab_channel).unwrap();
    server.bus().join(secret.id(), &lab_channel).unwrap();
    until("secret in #lab on desktop", || {
        desktop.bus().members().iter().any(|record| {
            record.address() == *secret.address() && record.channels.contains(&lab_channel)
        })
    })
    .await;

    let server_hex = server.node().node().to_hex();

    // 1. Bare hidden remote member name must not produce an `only server/Anchor` hint.
    let err = run(desktop, guest, "post Anchor hi").await.unwrap_err();
    let text = err.to_string();
    assert!(
        !text.contains("server") && !text.contains("only"),
        "bare name leaked hidden remote member: {text}"
    );

    // 2. Hidden remote node name must not resolve to its 64-hex NodeId in any command.
    let dummy_key = MeshIdentity::generate().unwrap().node_id();
    for cmd in [
        "post server/Anchor hi".to_owned(),
        "add server/Helper hi".to_owned(),
        "wait server/Anchor".to_owned(),
        format!("token delegate {dummy_key} --caps send-a2a --scope agent://server/*"),
    ] {
        let err = run(desktop, guest, &cmd).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound, "{cmd}: {err}");
        assert!(
            !err.to_string().contains(&server_hex),
            "{cmd} leaked hidden node ID: {err}"
        );
    }

    // 3. `wait` must not leak existence or Working vs Idle state of hidden members.
    butler.begin_turn().unwrap();
    anchor.begin_turn().unwrap();
    let err_working = run(desktop, guest, "wait Butler").await.unwrap_err();
    assert_eq!(err_working.code(), ErrorCode::NotFound, "{err_working}");
    let err_direct = guest
        .wait(WaitRequest::for_member(
            butler.address().clone(),
            Duration::from_millis(50),
        ))
        .await
        .unwrap_err();
    assert_eq!(err_direct.code(), ErrorCode::NotFound, "{err_direct}");

    // `wait` for anyone counts hidden running members (Butler / server/Anchor) as runnable,
    // matching how a node treats hidden members of other nodes.
    let timed_out = guest
        .wait(WaitRequest::for_anyone(Duration::from_millis(50)))
        .await
        .unwrap();
    assert!(
        timed_out.is_none(),
        "wait-for-anyone with hidden working peers should wait until timeout: {timed_out:?}"
    );

    // 4. Mentions in `#lab` must not resolve hidden local or remote members in `#lab`.
    let receipt = guest
        .send(to("#lab", "ping @Secret @server/Secret @Butler @Lead"))
        .await
        .unwrap();
    for hidden in ["agent://Secret", "agent://server/Secret", "agent://Butler"] {
        assert!(
            receipt.unreached.iter().any(|entry| entry == hidden),
            "hidden member {hidden} was resolved in mention: {:?}",
            receipt.unreached
        );
    }
    assert!(
        !receipt.unreached.iter().any(|entry| entry.contains("Lead")),
        "visible member Lead should be reached: {:?}",
        receipt.unreached
    );

    // Control: visible lab/Lead is still resolvable and waitable when working.
    lead.begin_turn().unwrap();
    let receipt = run(desktop, guest, "post lab/Lead hello").await.unwrap();
    assert!(!receipt.text.contains("not found"), "{}", receipt.text);
    drop((anchor, secret, server, butler));
}

/// Ended/unknown guests, regular members lacking `discover`, and regular members (plus their local
/// children) denied `discover` must all fail closed across resolution, mentions, `peers`, and
/// `wait`.
#[tokio::test]
async fn ended_guests_and_members_without_discover_cannot_probe_hidden_targets() {
    use std::time::Duration;

    use oms_mesh::channels::WaitRequest;

    let visit = Visit::begin().await;
    let Visit {
        home,
        desktop,
        guest,
        mut workers,
        ..
    } = visit;
    let butler = agent(desktop.bus(), "Butler");
    let server = join_as_peer(&home, "server").await;
    let anchor = agent(server.bus(), "Anchor");
    sees(desktop.bus(), anchor.address()).await;

    let server_hex = server.node().node().to_hex();
    let dummy_key = MeshIdentity::generate().unwrap().node_id();
    butler.begin_turn().unwrap();
    anchor.begin_turn().unwrap();

    // 1. Ended guest and unknown member fail closed without leaking `only server/Anchor` or
    // distinguishing hidden local members / hidden remote nodes.
    let ended_id = guest.id().clone();
    drop(guest);
    for cmd in [
        "wait Anchor".to_owned(),
        "wait Butler".to_owned(),
        "wait NonExistent".to_owned(),
        format!("token delegate {dummy_key} --caps send-a2a --scope agent://server/*"),
        format!("token delegate {dummy_key} --caps send-a2a --scope agent://missing/*"),
    ] {
        let err = desktop
            .node()
            .execute(&ended_id, MeshCommand::parse(&cmd).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, MeshError::NotRunning(_)),
            "ended guest {cmd} should fail NotRunning: {err:?}"
        );
        let text = err.to_string();
        assert!(
            !text.contains("server") && !text.contains("only") && !text.contains(&server_hex),
            "ended guest {cmd} leaked hidden info: {text}"
        );
    }
    let ghost_err = desktop
        .node()
        .execute(&id("Ghost"), MeshCommand::parse("wait Anchor").unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(ghost_err, MeshError::NotFound { what: "member", .. }),
        "unknown member should fail NotFound: {ghost_err:?}"
    );
    assert!(
        !ghost_err.to_string().contains("server") && !ghost_err.to_string().contains("only"),
        "unknown member leaked hidden remote member: {ghost_err}"
    );

    // 2. Live regular member lacking MeshCap::DISCOVER (with SEND_A2A only):
    //    - hidden remote node names and `only server/Anchor` hints stay hidden,
    //    - `peers` and mentions stay hidden,
    //    - `wait <member>` (when SEND_A2A is allowed, matching `post`) and `wait` for anyone work!
    let blind = desktop
        .bus()
        .register(MemberSpec {
            capabilities: MeshCap::SEND_A2A,
            ..MemberSpec::worker(id("Blind"), "worker".parse().unwrap())
        })
        .unwrap();
    blind.begin_turn().unwrap();

    let err_anchor = run(&desktop, &blind, "wait Anchor").await.unwrap_err();
    assert_eq!(err_anchor.code(), ErrorCode::NotFound, "{err_anchor}");
    assert!(
        !err_anchor.to_string().contains("server") && !err_anchor.to_string().contains("only"),
        "member without DISCOVER leaked remote hint: {err_anchor}"
    );
    let err_node = run(&desktop, &blind, "wait server/Anchor")
        .await
        .unwrap_err();
    assert_eq!(err_node.code(), ErrorCode::NotFound, "{err_node}");
    assert!(!err_node.to_string().contains(&server_hex), "{err_node}");

    // `Blind` has `SEND_A2A` on `Butler`, so both `wait Butler` and `wait` for anyone return
    // `Butler`'s answer while `Butler` is working.
    let (waited_named, ()) = tokio::join!(run(&desktop, &blind, "wait Butler"), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        butler
            .send(to_member(blind.address(), "named reply from butler"))
            .await
            .unwrap();
    });
    assert!(
        waited_named
            .unwrap()
            .text
            .contains("named reply from butler"),
        "member with SEND_A2A without DISCOVER could not wait by name"
    );
    let (waited_any, ()) = tokio::join!(run(&desktop, &blind, "wait"), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        butler
            .send(to_member(blind.address(), "any reply from butler"))
            .await
            .unwrap();
    });
    assert!(
        waited_any.unwrap().text.contains("any reply from butler"),
        "member with SEND_A2A without DISCOVER could not wait for anyone"
    );
    let err_peers = run(&desktop, &blind, "peers").await.unwrap_err();
    assert!(
        matches!(err_peers, MeshError::MissingCapability { .. }),
        "{err_peers:?}"
    );
    let receipt = blind
        .send(to("#main", "ping @Butler @Anchor @server/Anchor"))
        .await
        .unwrap();
    for hidden in ["agent://Butler", "agent://Anchor", "agent://server/Anchor"] {
        assert!(
            receipt.unreached.iter().any(|entry| entry == hidden),
            "member without DISCOVER resolved mention {hidden}: {:?}",
            receipt.unreached
        );
    }

    // 3. Live regular member WITH DISCOVER denied `discover` on `server/*` and denied `discover` +
    // `send-a2a` on `desktop/Butler`, plus its local child, must have those targets hidden across
    // peers, named waits, and mentions.
    let filtered = agent(desktop.bus(), "Filtered");
    run(&desktop, &filtered, "add FilteredChild --caps all work")
        .await
        .unwrap();
    let child = soon("filtered child", workers.recv()).await.unwrap();
    next_turn(&child).await;

    for (target, caps) in [
        (
            TargetPattern::members_of(server.node().node()),
            MeshCap::DISCOVER,
        ),
        (
            TargetPattern::Exact(oms_mesh::policy::Target::Member(butler.address().clone())),
            MeshCap::DISCOVER | MeshCap::SEND_A2A,
        ),
    ] {
        control_plane(&home)
            .add_rule(PolicyRule::deny(
                SubjectPattern::Member(filtered.address().clone()),
                target,
                caps,
            ))
            .await
            .unwrap();
    }
    know_the_policy(&home, &[&desktop]).await;

    for member in [&filtered, &child] {
        let peers = run(&desktop, member, "peers").await.unwrap().text;
        assert!(
            peers.contains("lab") && !peers.contains("server"),
            "{} saw denied node in peers: {peers}",
            member.id()
        );
        let err_anchor = run(&desktop, member, "wait Anchor").await.unwrap_err();
        assert_eq!(err_anchor.code(), ErrorCode::NotFound, "{err_anchor}");
        assert!(
            !err_anchor.to_string().contains("server") && !err_anchor.to_string().contains("only"),
            "{} leaked denied remote hint: {err_anchor}",
            member.id()
        );
        let err_node = run(&desktop, member, "wait server/Anchor")
            .await
            .unwrap_err();
        assert_eq!(err_node.code(), ErrorCode::NotFound, "{err_node}");
        assert!(!err_node.to_string().contains(&server_hex), "{err_node}");
        let err_butler = run(&desktop, member, "wait Butler").await.unwrap_err();
        assert_eq!(err_butler.code(), ErrorCode::NotFound, "{err_butler}");
        let err_direct = member
            .wait(WaitRequest::for_member(
                butler.address().clone(),
                Duration::from_millis(50),
            ))
            .await
            .unwrap_err();
        assert_eq!(err_direct.code(), ErrorCode::NotFound, "{err_direct}");
        let receipt = member
            .send(to("#main", "ping @Butler @server/Anchor"))
            .await
            .unwrap();
        for hidden in ["agent://Butler", "agent://server/Anchor"] {
            assert!(
                receipt.unreached.iter().any(|entry| entry == hidden),
                "{} resolved denied mention {hidden}: {:?}",
                member.id(),
                receipt.unreached
            );
        }
    }

    drop((child, filtered, blind, anchor, server, butler));
}

/// A guest calling `wait` (`from: None`) or `MemberHandle::wait(for_member(...))` right after a
/// policy epoch bump must await credential renewal instead of immediately failing with
/// `NoRunnablePeer` or `NotFound`.
#[tokio::test]
async fn a_guest_waiting_across_a_policy_epoch_bump_awaits_credential_renewal() {
    use std::time::Duration;

    use oms_mesh::channels::WaitRequest;

    let visit = Visit::begin().await;
    let Visit {
        home,
        lab,
        desktop,
        lead,
        guest,
        mut workers,
    } = visit;

    // Spawn a second visible guest `VisitorPeer` on desktop so `guest` can wait on a local visible
    // member as well as via `execute("wait")` (`from: None`).
    let peer_addr = format!("{}VisitorPeer", members_of(&desktop));
    lab.bus()
        .spawn(lead.id(), request(&peer_addr))
        .await
        .unwrap();
    let peer = soon("visitor peer", workers.recv()).await.unwrap();
    next_turn(&peer).await;

    // Bump policy epoch and wait until desktop knows the new policy (so guest's token is stale
    // until lab renews it), then immediately issue both `execute("wait")` and `wait(for_member)`.
    control_plane(&home).bump_policy_epoch().await.unwrap();
    know_the_policy(&home, &[&desktop]).await;

    let (waited_anyone, ()) = tokio::join!(run(&desktop, &guest, "wait"), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        peer.send(to_member(guest.address(), "hello after bump"))
            .await
            .unwrap();
    });
    assert!(
        waited_anyone.unwrap().text.contains("hello after bump"),
        "execute(wait) failed across policy epoch bump"
    );

    control_plane(&home).bump_policy_epoch().await.unwrap();
    know_the_policy(&home, &[&desktop]).await;

    let (waited_member, ()) = tokio::join!(
        guest.wait(WaitRequest::for_member(
            peer.address().clone(),
            Duration::from_secs(10),
        )),
        async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            peer.send(to_member(guest.address(), "direct after bump"))
                .await
                .unwrap();
        }
    );
    assert_eq!(
        waited_member.unwrap().unwrap().body.as_str(),
        "direct after bump"
    );
    drop((peer, guest, lead, desktop, lab, home));
}
