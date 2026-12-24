//! Who may change the policy and the list of nodes, and what stays of it later.

use oms_mesh::{
    address::NodeRef,
    caps::MeshCap,
    channels::{MemberCredential, MemberHandle, MemberSpec},
    command::MeshCommand,
    error::MeshError,
    identity::{MeshIdentity, NodeId},
    joined::JoinedMesh,
    node::MeshNode,
    one::MeshOne,
    policy::{PolicyRule, SubjectPattern},
    token::Attenuation,
};

use crate::support::{
    agent, control_plane, home, id, join, join_config, join_with, pattern, until,
};

const POLICY: &str = "mesh://policy";

/// Carries out a command and returns its text.
async fn run(node: &MeshNode, by: &MemberHandle, text: &str) -> Result<String, MeshError> {
    let output = node.execute(by.id(), MeshCommand::parse(text)?).await?;
    Ok(output.text)
}

/// Adds a node that may change the policy, with an agent on it.
async fn admin_laptop(home: &MeshOne) -> (JoinedMesh, MemberHandle) {
    let laptop = join(home, "laptop", &[(POLICY, MeshCap::ADMIN_POLICY)]).await;
    let lead = agent(laptop.bus(), "Lead");
    (laptop, lead)
}

/// The right of a node to change the policy, and nothing else.
fn admin_rights(from: &JoinedMesh, delegate: NodeId) -> Attenuation {
    Attenuation {
        delegate,
        agent: None,
        caps: MeshCap::ADMIN_POLICY,
        scope: vec![pattern(POLICY)],
        not_after_ms: from.node().credential().not_after_ms(),
    }
}

/// Waits until a node knows the latest policy.
async fn knows_the_policy(home: &MeshOne, node: &JoinedMesh) {
    let latest = control_plane(home).status().policy.revision;
    until("the new policy", || {
        node.node().status().policy_revision == latest
    })
    .await;
}

/// Neither a mistake nor another admin can lock the owner of the mesh out.
#[tokio::test]
async fn the_node_of_the_control_plane_can_always_change_the_policy() {
    let home = home().await;
    let (laptop, lead) = admin_laptop(&home).await;
    let operator = home.bus().register(MemberSpec::operator()).unwrap();
    let before = control_plane(&home).status();
    for text in [
        "policy remove 1",
        "policy deny * admin-policy mesh://policy",
        "policy deny home all *",
        "policy deny home/operator admin-policy mesh://policy",
        "policy revoke home",
    ] {
        for (node, by) in [(home.node(), &operator), (laptop.node(), &lead)] {
            let error = run(node, by, text).await.unwrap_err().to_string();
            assert!(error.contains("could not undo it"), "{text}: {error}");
            assert_eq!(control_plane(&home).status(), before, "{text}");
        }
    }

    // The owner has the last word.
    run(home.node(), &operator, "policy revoke laptop")
        .await
        .unwrap();
    assert!(run(laptop.node(), &lead, "policy bump").await.is_err());
    // Its own node gets a new credential after this, so it is no way to lock it out.
    run(home.node(), &operator, "policy revoke home --credentials")
        .await
        .unwrap();
    run(home.node(), &operator, "policy bump").await.unwrap();
}

/// After the revocation of a node, the owner has to find out what else it has let in.
#[tokio::test]
async fn the_list_of_nodes_says_who_let_each_of_them_in() {
    let home = home().await;
    let (laptop, lead) = admin_laptop(&home).await;
    let key = MeshIdentity::generate().unwrap();
    let register = format!("token register {} second", key.node_id());
    run(laptop.node(), &lead, &register).await.unwrap();
    let invited = run(laptop.node(), &lead, "token invite --name third")
        .await
        .unwrap();
    let invite = invited.lines().last().unwrap().parse().unwrap();
    let _third = join_with(join_config(&home, invite)).await;

    control_plane(&home)
        .revoke_node(NodeRef::Id(laptop.node().node()))
        .await
        .unwrap();
    let nodes = control_plane(&home).status().nodes;
    let let_in_by = |name: &str| {
        let entry = nodes.iter().find(|entry| entry.name.as_str() == name);
        entry.unwrap().registered_by
    };
    assert_eq!(let_in_by("home"), home.server().node());
    assert_eq!(let_in_by("laptop"), home.node().node());
    assert_eq!(let_in_by("second"), laptop.node().node());
    assert_eq!(let_in_by("third"), laptop.node().node());
}

/// A member with rights of the laptop runs on the server, which has none of its own.
#[tokio::test]
async fn an_invitation_ends_with_every_node_whose_rights_it_used() {
    for revoked in ["laptop", "server"] {
        let home = home().await;
        let (laptop, lead) = admin_laptop(&home).await;
        let server = join(&home, "server", &[]).await;
        let rights = admin_rights(&laptop, server.node().node());
        let token = laptop.node().delegate(lead.id(), rights).unwrap();
        let clerk = server
            .bus()
            .register(MemberSpec {
                capabilities: MeshCap::ALL,
                credential: Some(MemberCredential {
                    token,
                    identity: None,
                }),
                ..MemberSpec::worker(id("Clerk"), "agent".parse().unwrap())
            })
            .unwrap();
        let plain = agent(server.bus(), "Plain");
        let refused = run(server.node(), &plain, "token invite").await;
        assert!(refused.unwrap_err().to_string().contains("no policy rule"));

        run(server.node(), &clerk, "token invite").await.unwrap();
        let status = control_plane(&home).status();
        assert_eq!(status.invitations.len(), 1);
        assert_eq!(status.invitations[0].issuer, laptop.node().node());

        control_plane(&home)
            .revoke_node(NodeRef::Name(revoked.parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(control_plane(&home).status().invitations, Vec::new());
        assert!(run(server.node(), &clerk, "token invite").await.is_err());
    }
}

#[tokio::test]
async fn a_rule_against_one_member_keeps_it_from_changing_the_policy() {
    let home = home().await;
    let (laptop, lead) = admin_laptop(&home).await;
    let muted = agent(laptop.bus(), "Muted");
    // This one has a key of its own, with which it reaches the control plane.
    let key = MeshIdentity::generate().unwrap();
    let rights = Attenuation {
        agent: Some(id("Courier")),
        ..admin_rights(&laptop, key.node_id())
    };
    let token = laptop.node().delegate(lead.id(), rights).unwrap();
    let courier = laptop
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
    for member in [&muted, &courier] {
        run(laptop.node(), member, "policy show").await.unwrap();
        let rule = PolicyRule::deny(
            SubjectPattern::Member(member.address().clone()),
            pattern(POLICY),
            MeshCap::ADMIN_POLICY,
        );
        control_plane(&home).add_rule(rule).await.unwrap();
    }
    knows_the_policy(&home, &laptop).await;

    let before = control_plane(&home).status();
    for member in [&muted, &courier] {
        let refused = run(laptop.node(), member, "policy bump").await;
        let error = refused.unwrap_err().to_string();
        assert!(error.contains("denies"), "{}: {error}", member.id());
    }
    assert_eq!(control_plane(&home).status(), before);
    run(laptop.node(), &lead, "policy bump").await.unwrap();
}
