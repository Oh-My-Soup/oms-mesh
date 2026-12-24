//! What is still there after a program was stopped and started again.

use std::path::Path;

use oms_mesh::{
    access::MeshAccess,
    address::NodeRef,
    caps::MeshCap,
    channels::{MAX_PAGE, SCROLLBACK_CAPACITY},
    error::MeshError,
    joined::{JoinConfig, JoinedMesh},
    one::{MeshOne, MeshOneConfig},
    roster::MemberState,
};
use tempfile::TempDir;

use crate::support::{
    SOON, agent, control_plane, home_with, invite, join_config, join_with, next_turn, sees, soon,
    state_of, to, to_member, until,
};

fn kept_in(dir: &Path) -> MeshOneConfig {
    MeshOneConfig {
        data_dir: Some(dir.join("home")),
        ..MeshOneConfig::in_memory()
    }
}

#[tokio::test]
async fn channels_and_policy_survive_and_a_second_program_is_kept_out() {
    let dir = TempDir::new().unwrap();
    let count = u64::try_from(SCROLLBACK_CAPACITY).unwrap() + 20;
    let (node, rule) = {
        let mesh = MeshOne::start(kept_in(dir.path())).await.unwrap();
        assert!(matches!(
            MeshOne::start(kept_in(dir.path())).await,
            Err(MeshError::Busy(_))
        ));
        let lead = agent(mesh.bus(), "Lead");
        mesh.bus()
            .create_channel(
                lead.id(),
                "#ops".parse().unwrap(),
                "deploys".parse().unwrap(),
            )
            .await
            .unwrap();
        for number in 1..=count {
            lead.send(to("#ops", &format!("entry {number}")))
                .await
                .unwrap();
        }
        let rule = control_plane(&mesh).status().policy.rules[0].clone();
        (mesh.node().node(), rule)
    };
    let mesh = MeshOne::start(kept_in(dir.path())).await.unwrap();
    assert_eq!(mesh.node().node(), node);
    assert_eq!(control_plane(&mesh).status().policy.rules, [rule]);
    let ops = "#ops".parse().unwrap();
    let latest = mesh.bus().read(&ops, None, 1).await.unwrap();
    assert_eq!(latest.channel.topic.as_str(), "deploys");
    assert_eq!(latest.last_seq, count);
    // The first ones are older than what stays in memory.
    let mut since = 0;
    let mut read = Vec::new();
    while since < count {
        let page = mesh.bus().read(&ops, Some(since), MAX_PAGE).await.unwrap();
        since = page.messages.last().unwrap().channel_seq.unwrap();
        read.extend(page.messages.iter().map(|message| message.body.to_string()));
    }
    let expected: Vec<_> = (1..=count)
        .map(|number| format!("entry {number}"))
        .collect();
    assert_eq!(read, expected);

    let lead = agent(mesh.bus(), "Lead");
    lead.send(to("#ops", "after the restart")).await.unwrap();
    let latest = mesh.bus().read(&ops, None, 1).await.unwrap();
    assert_eq!(latest.last_seq, count + 1);
}

/// Whoever runs a member may still have its handle when the node has ended.
#[tokio::test]
async fn an_old_handle_ends_with_its_node_and_does_not_disturb_the_next_run() {
    let dir = TempDir::new().unwrap();
    let home = home_with(MeshOneConfig::in_memory()).await;
    let grants = [("*", MeshCap::worker())];
    let mut config = join_config(&home, invite(&home, "laptop", &grants).await);
    config.mesh.data_dir = Some(dir.path().join("laptop"));
    let laptop = join_with(config).await;
    let old = agent(laptop.bus(), "Lead");
    old.send(to("#main", "before")).await.unwrap();

    drop(laptop);
    assert!(
        soon("the end of the handle", old.next_event())
            .await
            .is_none()
    );
    let laptop = join_with(JoinConfig::new(MeshAccess {
        data_dir: Some(dir.path().join("laptop")),
        ..MeshAccess::default()
    }))
    .await;
    assert!(old.send(to("#main", "late")).await.is_err());

    let lead = agent(laptop.bus(), "Lead");
    let receipt = lead.send(to("#main", "after")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
    let main = "#main".parse().unwrap();
    let page = laptop.bus().read(&main, None, 10).await.unwrap();
    let texts: Vec<_> = page
        .messages
        .iter()
        .map(|message| message.body.as_str())
        .collect();
    assert_eq!(texts, ["before", "after"]);
}

/// Everything restarts: first a node, then the control plane with its router.
#[tokio::test]
async fn nodes_find_back_to_their_mesh_without_a_new_invitation() {
    let dir = TempDir::new().unwrap();
    let home = home_with(kept_in(dir.path())).await;
    let address = home.endpoints()[0].clone();
    let grants = [("*", MeshCap::worker())];
    let mut config = join_config(&home, invite(&home, "laptop", &grants).await);
    config.mesh.data_dir = Some(dir.path().join("laptop"));
    let laptop = join_with(config).await;
    let id = laptop.node().node();
    drop(laptop);

    let again = || {
        JoinConfig::new(MeshAccess {
            data_dir: Some(dir.path().join("laptop")),
            ..MeshAccess::default()
        })
    };
    let laptop = join_with(again()).await;
    assert_eq!(laptop.node().node(), id);
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(home.bus(), "Scout"));
    sees(laptop.bus(), scout.address()).await;
    let receipt = lead.send(to_member(scout.address(), "back")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
    next_turn(&scout).await;

    let gone = scout.address().clone();
    drop((scout, home));
    until("the lost connection", || {
        laptop.node().status().router.is_none()
    })
    .await;
    assert!(state_of(laptop.bus(), &gone).is_none());
    let home = MeshOne::start(MeshOneConfig {
        listen: vec![address],
        ..kept_in(dir.path())
    })
    .await
    .unwrap();
    laptop.node().connected(SOON).await.unwrap();
    let scout = agent(home.bus(), "Scout");
    until("the roster", || {
        state_of(laptop.bus(), scout.address()) == Some(MemberState::Idle)
    })
    .await;
    // The new run of the other node has a new session, which this one has to learn.
    let receipt = lead
        .send(to_member(scout.address(), "welcome"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    next_turn(&scout).await;

    control_plane(&home)
        .revoke_node(NodeRef::Id(id))
        .await
        .unwrap();
    drop((laptop, scout, home));
    let home = MeshOne::start(MeshOneConfig {
        listen: vec![again_address(dir.path())],
        ..kept_in(dir.path())
    })
    .await
    .unwrap();
    let error = JoinedMesh::start(again()).await.unwrap_err().to_string();
    assert!(
        error.contains("revoked"),
        "a restart does not help: {error}"
    );
    drop(home);
}

/// The address that the node has noted.
fn again_address(dir: &Path) -> oms_mesh::transport::Endpoint {
    let text = std::fs::read_to_string(dir.join("laptop").join("mesh.json")).unwrap();
    let noted: serde_json::Value = serde_json::from_str(&text).unwrap();
    noted["endpoint"].as_str().unwrap().parse().unwrap()
}
