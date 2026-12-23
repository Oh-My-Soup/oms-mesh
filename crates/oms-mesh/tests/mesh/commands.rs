//! The commands that `/swarm`, `/mesh` and the tool of a model share.

use oms_mesh::{
    caps::MeshCap,
    channels::{MemberHandle, MemberSpec, TurnOutcome},
    command::{CommandOutput, MeshCommand},
    error::MeshError,
    joined::JoinConfig,
    node::MeshNode,
    one::{MeshOne, MeshOneConfig},
    roster::MemberState,
};
use serde_json::json;

use crate::support::{
    agent, bodies, home, invite, join_config, join_with, next_turn, sees, shout, state_of, until,
};

async fn run(node: &MeshNode, by: &MemberHandle, text: &str) -> Result<CommandOutput, MeshError> {
    node.execute(by.id(), MeshCommand::parse(text)?).await
}

async fn text(node: &MeshNode, by: &MemberHandle, command: &str) -> String {
    run(node, by, command)
        .await
        .unwrap_or_else(|error| panic!("{command:?}: {error}"))
        .text
}

/// The whole life of a swarm in one process, only with commands.
#[tokio::test]
async fn a_local_swarm_is_run_with_commands() {
    let mesh = MeshOne::start(MeshOneConfig {
        host: Some(shout()),
        ..MeshOneConfig::in_memory()
    })
    .await
    .unwrap();
    let node = mesh.node();
    let main = mesh.bus().register(MemberSpec::main()).unwrap();

    let status = text(node, &main, "status").await;
    assert!(status.contains("node home (node:"), "{status}");
    assert!(status.contains("connected to the router"), "{status}");
    assert!(
        status.contains("main") && status.contains("#main"),
        "{status}"
    );

    text(node, &main, "channel create #build how it compiles").await;
    let started = text(
        node,
        &main,
        "add Builder --role \"compiles things\" --channel #build compile it",
    )
    .await;
    assert_eq!(started, "Builder has started");
    assert_eq!(bodies(&next_turn(&main).await), ["COMPILE IT"]);
    main.finish_turn(TurnOutcome::Finished(String::new())).await;
    let status = text(node, &main, "").await;
    let line = status
        .lines()
        .find(|line| line.contains("Builder"))
        .unwrap();
    assert!(
        line.contains("compiles things") && line.contains("#build"),
        "{line}"
    );

    let sent = text(node, &main, "post #build @Builder and test it").await;
    assert!(sent.contains("Builder: woken"), "{sent}");
    next_turn(&main).await;
    let page = text(node, &main, "read #build").await;
    assert!(page.contains("    @Builder and test it"), "{page}");
    assert!(page.contains("    @BUILDER AND TEST IT"), "{page}");
    let newer = text(node, &main, "read #build --since 1").await;
    assert!(!newer.contains("and test it"), "{newer}");
    assert_eq!(text(node, &main, "read").await, "nothing new");

    text(node, &main, "steer Builder stop after this").await;
    text(node, &main, "kill Builder all done").await;
    until("the end", || {
        mesh.bus()
            .members()
            .iter()
            .any(|record| record.state == MemberState::Killed)
    })
    .await;
    let refused = run(node, &main, "steer Builder hello?").await.unwrap_err();
    assert!(refused.to_string().contains("not running"), "{refused}");

    text(node, &main, "channel archive #build").await;
    let list = text(node, &main, "channel list").await;
    let line = list.lines().find(|line| line.contains("#build")).unwrap();
    assert!(line.contains("archived") && line.contains("how it compiles"));
    assert_eq!(text(node, &main, "peers").await, "no other node is visible");
    assert!(
        text(node, &main, "help")
            .await
            .contains("channel create <channel> [topic…]")
    );
}

/// The same commands do the same things if a member is on another machine.
#[tokio::test]
async fn the_same_commands_work_across_nodes() {
    let home = home().await;
    let all = [("*", MeshCap::ALL)];
    let laptop = join_with(join_config(&home, invite(&home, "laptop", &all).await)).await;
    let server = join_with(JoinConfig {
        host: Some(shout()),
        ..join_config(&home, invite(&home, "server", &all).await)
    })
    .await;
    let main = laptop.bus().register(MemberSpec::main()).unwrap();
    let anchor = agent(server.bus(), "Anchor");
    sees(laptop.bus(), anchor.address()).await;
    let node = laptop.node();

    let peers = text(node, &main, "peers").await;
    assert!(peers.contains("server"), "{peers}");
    let started = text(node, &main, "add server/Builder compile it").await;
    assert_eq!(started, "server/Builder has started");
    let turn = next_turn(&main).await;
    assert_eq!(bodies(&turn), ["COMPILE IT"]);
    let builder = turn.messages[0].from.clone();
    main.finish_turn(TurnOutcome::Finished(String::new())).await;

    let posted = node
        .execute(
            main.id(),
            MeshCommand::from_tool(&json!({
                "op": "post", "to": "server/Builder", "text": "and test it",
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        posted.text.contains("server/Builder: woken"),
        "{}",
        posted.text
    );
    next_turn(&main).await;
    let waited = run(node, &main, "wait server/Builder --seconds 1").await;
    assert!(waited.unwrap_err().to_string().contains("not running"));
    main.finish_turn(TurnOutcome::Finished(String::new())).await;

    text(node, &main, "steer server/Builder stop after this").await;
    text(node, &main, "kill agent://server/Builder").await;
    until("the end", || {
        state_of(laptop.bus(), &builder) == Some(MemberState::Killed)
    })
    .await;

    let rule = text(node, &main, "policy deny server send-a2a agent://laptop/*").await;
    assert!(rule.contains("is in force"), "{rule}");
    let policy = text(node, &main, "policy show").await;
    let expected = format!(
        "deny {} send-a2a agent://{}/*",
        server.node().node(),
        laptop.node().node().to_hex()
    );
    assert!(policy.contains(&expected), "{policy}");
    text(node, &main, "policy revoke server").await;
    until("the end of the node", || {
        server.node().status().router.is_none()
    })
    .await;
}

#[tokio::test]
async fn a_delegated_credential_can_be_shown_and_explained() {
    let home = home().await;
    let main = home.bus().register(MemberSpec::main()).unwrap();
    let node = home.node();
    let delegate = home.server().node();
    let command = format!(
        "token delegate {delegate} --caps send-a2a --scope #ops --scope agent://home/* \
         --for-task t-1 --minutes 5"
    );
    let token = text(node, &main, &command).await;
    let shown = text(node, &main, &format!("token inspect {token}")).await;
    assert!(
        shown.contains("the signatures are valid in this mesh"),
        "{shown}"
    );
    assert!(shown.contains("only for task t-1"), "{shown}");
    let scope = format!("send-a2a on #ops agent://{}/*", node.node().to_hex());
    assert!(shown.contains(&scope), "{shown}");

    let stranger = MeshOne::start(MeshOneConfig::in_memory()).await.unwrap();
    let other = stranger.bus().register(MemberSpec::main()).unwrap();
    let shown = text(stranger.node(), &other, &format!("token inspect {token}")).await;
    assert!(shown.contains("this mesh refuses it"), "{shown}");
}
