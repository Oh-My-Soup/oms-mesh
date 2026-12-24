//! Who may change the policy and the list of nodes, and what stays of it later.

use oms_mesh::{
    address::NodeRef,
    caps::MeshCap,
    channels::{MemberCredential, MemberHandle, MemberSpec},
    command::MeshCommand,
    error::{ErrorCode, MeshError},
    identity::{MeshIdentity, NodeId},
    joined::JoinedMesh,
    node::MeshNode,
    one::MeshOne,
    policy::{PolicyRule, SubjectPattern, TargetPattern},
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

/// A normal member denied `admin-policy` must not bypass the deny by delegating to another key or
/// spawning a local worker, whether the deny rule is added before or after delegation/spawn.
#[tokio::test]
async fn a_denied_member_cannot_bypass_admin_deny_via_delegation_or_local_spawn() {
    use std::sync::Arc;

    use async_trait::async_trait;
    use oms_mesh::{channels::WorkerHost, joined::JoinConfig};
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
    let invitation = crate::support::invite(
        &home,
        "laptop",
        &[(
            "*",
            MeshCap::worker() | MeshCap::SPAWN_WORKER | MeshCap::ADMIN_POLICY,
        )],
    )
    .await;
    let laptop = join_with(JoinConfig {
        host: Some(Arc::new(Stage(sender))),
        ..join_config(&home, invitation)
    })
    .await;
    let server = join(&home, "server", &[]).await;
    let lead = agent(laptop.bus(), "Lead");
    let muted = agent(laptop.bus(), "Muted");
    let later = agent(laptop.bus(), "Later");

    // 1. Pre-mint delegation and local worker BEFORE adding deny rule for `Later`.
    let token_before = laptop
        .node()
        .delegate(later.id(), admin_rights(&laptop, server.node().node()))
        .unwrap();
    let early_clerk = server
        .bus()
        .register(MemberSpec {
            capabilities: MeshCap::ALL,
            credential: Some(MemberCredential {
                token: token_before,
                identity: None,
            }),
            ..MemberSpec::worker(id("EarlyClerk"), "agent".parse().unwrap())
        })
        .unwrap();
    run(laptop.node(), &later, "add EarlyHelper --caps all help")
        .await
        .unwrap();
    let early_helper = crate::support::soon("early helper", workers.recv())
        .await
        .unwrap();

    // Add explicit deny rules for both `Muted` and `Later`.
    for member in [&muted, &later] {
        control_plane(&home)
            .add_rule(PolicyRule::deny(
                SubjectPattern::Member(member.address().clone()),
                pattern(POLICY),
                MeshCap::ADMIN_POLICY,
            ))
            .await
            .unwrap();
    }
    knows_the_policy(&home, &laptop).await;
    knows_the_policy(&home, &server).await;
    let before = control_plane(&home).status();

    // 2. Delegating exact denied scope after deny must be refused directly as denied.
    let refused = laptop
        .node()
        .delegate(muted.id(), admin_rights(&laptop, server.node().node()))
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::Denied, "{refused}");
    assert!(refused.to_string().contains("denies"), "{refused}");

    // Delegating a wider scope (`*`) still stamps `Muted` on the hop, so the control plane
    // refuses `admin-policy` on `mesh://policy` as denied.
    let wide_token = laptop
        .node()
        .delegate(
            muted.id(),
            Attenuation {
                scope: vec![TargetPattern::Any],
                ..admin_rights(&laptop, server.node().node())
            },
        )
        .unwrap();
    let late_clerk = server
        .bus()
        .register(MemberSpec {
            capabilities: MeshCap::ALL,
            credential: Some(MemberCredential {
                token: wide_token,
                identity: None,
            }),
            ..MemberSpec::worker(id("LateClerk"), "agent".parse().unwrap())
        })
        .unwrap();
    let refused = run(server.node(), &late_clerk, "policy bump")
        .await
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::Denied, "{refused}");
    assert!(refused.to_string().contains("denies"), "{refused}");

    // 3. Presenting the pre-minted token after `Later` is denied must be refused by the kernel.
    let refused = run(server.node(), &early_clerk, "policy bump")
        .await
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::Denied, "{refused}");
    assert!(refused.to_string().contains("denies"), "{refused}");

    // 4. Local worker spawned BEFORE or AFTER the deny must not bypass `deny laptop/<member>`.
    let refused = run(laptop.node(), &early_helper, "policy bump")
        .await
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::Denied, "{refused}");
    assert!(refused.to_string().contains("denies"), "{refused}");

    run(laptop.node(), &muted, "add LateHelper --caps all help")
        .await
        .unwrap();
    let late_helper = crate::support::soon("late helper", workers.recv())
        .await
        .unwrap();
    let refused = run(laptop.node(), &late_helper, "policy bump")
        .await
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::Denied, "{refused}");
    assert!(refused.to_string().contains("denies"), "{refused}");

    assert_eq!(control_plane(&home).status(), before);
    run(laptop.node(), &lead, "policy bump").await.unwrap();
}

/// A local worker calling `admin` immediately after a policy epoch bump must await/refresh the
/// node's credential instead of failing with `StalePolicyEpoch`.
#[tokio::test]
async fn a_local_worker_admin_call_succeeds_immediately_after_policy_epoch_bump() {
    use std::sync::Arc;

    use async_trait::async_trait;
    use oms_mesh::{channels::WorkerHost, joined::JoinConfig};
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
    let invitation = crate::support::invite(
        &home,
        "laptop",
        &[(
            "*",
            MeshCap::worker() | MeshCap::SPAWN_WORKER | MeshCap::ADMIN_POLICY,
        )],
    )
    .await;
    let laptop = join_with(JoinConfig {
        host: Some(Arc::new(Stage(sender))),
        ..join_config(&home, invitation)
    })
    .await;
    let lead = agent(laptop.bus(), "Lead");
    run(laptop.node(), &lead, "add AdminHelper --caps all help")
        .await
        .unwrap();
    let helper = crate::support::soon("admin helper", workers.recv())
        .await
        .unwrap();

    // Immediately after bumping the policy epoch on the control plane (without waiting for
    // background refresh or RevokeEpoch propagation), the local worker's admin call must succeed.
    let epoch_before = control_plane(&home).bump_policy_epoch().await.unwrap();
    run(laptop.node(), &helper, "policy bump").await.unwrap();
    assert!(control_plane(&home).status().policy.policy_epoch > epoch_before);

    // And after a second bump with policy synced, awaiting credential renewal also succeeds.
    control_plane(&home).bump_policy_epoch().await.unwrap();
    knows_the_policy(&home, &laptop).await;
    run(laptop.node(), &helper, "policy show").await.unwrap();
}
