//! Who gets into a mesh, and who does not.

use std::sync::Arc;

use oms_mesh::{
    access::MeshAccess,
    control_plane::InviteOptions,
    error::MeshError,
    identity::MeshIdentity,
    joined::{JoinConfig, JoinedMesh},
    one::MeshOneConfig,
    protocol::RouterAddress,
};
use oms_sdk::FixedClock;
use tempfile::TempDir;

use crate::support::{
    QUIET, Reports, control_plane, home, home_with, invite, join_config, join_with,
};

#[tokio::test]
async fn an_invitation_is_good_for_one_node() {
    let home = home().await;
    let invitation = invite(&home, "laptop", &[]).await;
    let laptop = join_with(join_config(&home, invitation.clone())).await;
    assert_eq!(laptop.node().status().name.as_str(), "laptop");

    let second = JoinedMesh::start(join_config(&home, invitation)).await;
    let error = second.unwrap_err().to_string();
    assert!(error.contains("used already"), "{error}");
}

#[tokio::test]
async fn an_invitation_expires() {
    let clock = Arc::new(FixedClock::new(1_800_000_000_000));
    let home = home_with(MeshOneConfig {
        clock: Arc::<FixedClock>::clone(&clock),
        ..MeshOneConfig::in_memory()
    })
    .await;
    let join = |invitation| {
        JoinedMesh::start(JoinConfig {
            clock: Arc::<FixedClock>::clone(&clock),
            ..join_config(&home, invitation)
        })
    };
    let (used, expired) = (invite(&home, "a", &[]).await, invite(&home, "b", &[]).await);
    clock.advance_ms(InviteOptions::DEFAULT_LIFETIME_MS - 1);
    join(used).await.unwrap();
    clock.advance_ms(1);
    let error = join(expired).await.unwrap_err().to_string();
    assert!(error.contains("expired"), "{error}");
}

/// The node proves its identity to the control plane, and the other way round.
#[tokio::test]
async fn a_node_reveals_its_invitation_only_to_the_control_plane_that_issued_it() {
    let (home, impostor) = (home().await, home().await);
    let invitation = invite(&home, "laptop", &[]).await;
    let redirected = JoinedMesh::start(join_config(&impostor, invitation.clone())).await;
    match redirected {
        Err(MeshError::WrongPeer { expected, actual }) => {
            assert_eq!(expected, home.server().node());
            assert_eq!(actual, impostor.server().node());
        }
        other => panic!("expected the wrong peer, got {other:?}"),
    }
    // The invitation was not used up, because nobody has seen it.
    join_with(join_config(&home, invitation)).await;
}

#[tokio::test]
async fn a_registered_key_needs_no_invitation_and_an_unknown_one_gets_nothing() {
    let home = home().await;
    let dir = TempDir::new().unwrap();
    let config = |name: &str| {
        let data_dir = dir.path().join(name);
        JoinConfig::new(MeshAccess {
            data_dir: Some(data_dir),
            control_plane: Some(home.endpoints()[0].clone()),
            control_plane_id: Some(home.server().node()),
            ..MeshAccess::default()
        })
    };
    let stranger = JoinedMesh::start(config("stranger")).await;
    let error = stranger.unwrap_err().to_string();
    assert!(error.contains("no invitation"), "{error}");

    // The first attempt has created the key of the node, as `keygen` does.
    let key = MeshIdentity::load(&dir.path().join("stranger").join("node.key")).unwrap();
    control_plane(&home)
        .register_node(key.node_id(), "desk".parse().unwrap())
        .await
        .unwrap();
    let desk = join_with(config("stranger")).await;
    assert_eq!(desk.node().status().name.as_str(), "desk");
    assert_eq!(desk.node().node(), key.node_id());
}

/// The credential of one mesh is worth nothing in another.
#[tokio::test]
async fn a_router_refuses_nodes_of_another_mesh() {
    let (home, other) = (home().await, home().await);
    let reports = Reports::default();
    let config = JoinConfig {
        router: Some(RouterAddress {
            node: other.server().node(),
            endpoint: other.endpoints()[0].clone(),
        }),
        report: reports.receiver(),
        ..join_config(&home, invite(&home, "laptop", &[]).await)
    };
    let laptop = JoinedMesh::start(config).await.unwrap();
    // The node itself is the first to notice, because this router is not part of its mesh.
    reports.mention("no connection to the mesh").await;
    assert!(laptop.node().connected(QUIET).await.is_err());
    assert!(
        !other
            .server()
            .router()
            .unwrap()
            .connected_nodes()
            .contains(&laptop.node().node())
    );
}
