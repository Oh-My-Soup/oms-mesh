//! Credentials that are passed on, and get narrower each time.

use oms_mesh::{
    address::{MemberAddress, NodeRef},
    caps::MeshCap,
    channels::{MemberCredential, MemberHandle, MemberSpec, RemoteDelivery, WaitRequest},
    error::{ErrorCode, MeshError},
    identity::{MeshIdentity, NodeId},
    joined::JoinedMesh,
    policy::{PolicyRule, SubjectPattern, TargetPattern},
    token::{Attenuation, MeshToken},
};
use tempfile::TempDir;

use crate::support::{
    agent, control_plane, home, id, invite, join_as_peer, join_config, join_with, next_turn,
    pattern, refusal, to, to_member, until,
};

fn members_of(node: &JoinedMesh) -> TargetPattern {
    TargetPattern::members_of(node.node().node())
}

fn rights(delegate: NodeId, parent: &MeshToken, scope: Vec<TargetPattern>) -> Attenuation {
    Attenuation {
        delegate,
        agent: None,
        caps: MeshCap::SEND_A2A,
        scope,
        not_after_ms: parent.not_after_ms() - 1_000,
    }
}

fn with_credential(
    node: &JoinedMesh,
    name: &str,
    token: MeshToken,
    identity: MeshIdentity,
) -> Result<MemberHandle, MeshError> {
    node.bus().register(MemberSpec {
        credential: Some(MemberCredential {
            token,
            identity: Some(identity),
        }),
        ..MemberSpec::worker(id(name), "agent".parse().unwrap())
    })
}

#[tokio::test]
async fn an_agent_with_its_own_key_can_do_only_what_its_node_has_passed_on() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    scout.begin_turn().unwrap();
    let key = MeshIdentity::generate().unwrap();
    let own = laptop.node().credential();
    let token = laptop
        .node()
        .delegate(
            lead.id(),
            Attenuation {
                agent: Some(id("Courier")),
                ..rights(key.node_id(), &own, vec![members_of(&server)])
            },
        )
        .unwrap();
    let courier = with_credential(&laptop, "Courier", token.clone(), key.clone()).unwrap();
    let receipt = courier
        .send(to_member(scout.address(), "a parcel"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    until("the parcel", || server.bus().unread_count(scout.id()) == 1).await;

    // The node may write to this channel, the agent may not.
    let refused = courier.send(to("#main", "hello")).await.unwrap_err();
    assert!(
        refused.to_string().contains("does not cover this target"),
        "{refused}"
    );
    let receipt = lead.send(to("#main", "hello")).await.unwrap();
    assert_eq!(receipt.remote, RemoteDelivery::Relayed);

    // The credential names one member, so no other one can use it.
    let refused = with_credential(&laptop, "Thief", token, key).unwrap_err();
    assert!(
        refused.to_string().contains("may not speak for"),
        "{refused}"
    );
}

/// A member that must not write somewhere cannot start another one to do it.
#[tokio::test]
async fn a_rule_against_a_member_also_binds_whom_it_passes_its_rights_on_to() {
    let home = home().await;
    let laptop = join_as_peer(&home, "laptop").await;
    let lead = agent(laptop.bus(), "Lead");
    let key = MeshIdentity::generate().unwrap();
    let scope = vec![pattern("#main"), members_of(&laptop)];
    let own = laptop.node().credential();
    let to_courier = laptop
        .node()
        .delegate(
            lead.id(),
            Attenuation {
                agent: Some(id("Courier")),
                ..rights(key.node_id(), &own, scope.clone())
            },
        )
        .unwrap();
    // What a worker on the same node gets, which uses the key of the node.
    let node = laptop.node().node();
    let to_runner = to_courier
        .attenuate(&key, rights(node, &to_courier, scope))
        .unwrap();
    let runner = laptop
        .bus()
        .register(MemberSpec {
            credential: Some(MemberCredential {
                token: to_runner,
                identity: None,
            }),
            ..MemberSpec::worker(id("Runner"), "agent".parse().unwrap())
        })
        .unwrap();
    runner.send(to("#main", "allowed")).await.unwrap();

    let courier = MemberAddress::new(node, id("Courier"));
    control_plane(&home)
        .add_rule(PolicyRule::deny(
            SubjectPattern::Member(courier),
            pattern("#main"),
            MeshCap::SEND_A2A,
        ))
        .await
        .unwrap();
    let reason = refusal(&runner, to("#main", "denied")).await;
    assert!(reason.contains("denies"), "{reason}");
    // The rule is about the channel only.
    lead.begin_turn().unwrap();
    let receipt = runner.send(to_member(lead.address(), "hi")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
}

#[tokio::test]
async fn nobody_can_pass_on_more_than_they_have() {
    let home = home().await;
    let laptop = join_as_peer(&home, "laptop").await;
    let lead = agent(laptop.bus(), "Lead");
    let (first, second) = (
        MeshIdentity::generate().unwrap(),
        MeshIdentity::generate().unwrap(),
    );
    let own = laptop.node().credential();
    let token = laptop
        .node()
        .delegate(
            lead.id(),
            rights(first.node_id(), &own, vec![pattern("#build-*")]),
        )
        .unwrap();
    let good = rights(second.node_id(), &token, vec![pattern("#build-linux")]);
    token.attenuate(&first, good.clone()).unwrap();

    let wider = [
        Attenuation {
            caps: MeshCap::SEND_A2A | MeshCap::ADMIN_POLICY,
            ..good.clone()
        },
        Attenuation {
            scope: vec![TargetPattern::Any],
            ..good.clone()
        },
        Attenuation {
            not_after_ms: token.not_after_ms() + 1,
            ..good.clone()
        },
    ];
    for attempt in wider {
        let refused = token.attenuate(&first, attempt.clone());
        assert!(
            matches!(refused, Err(MeshError::Credential(_))),
            "{attempt:?}"
        );
    }
    assert!(
        token.attenuate(&second, good).is_err(),
        "it is not the holder"
    );

    // A member without a capability cannot get it by delegation either.
    let limited = laptop
        .bus()
        .register(MemberSpec::worker(id("Limited"), "x".parse().unwrap()))
        .unwrap();
    let escalated = laptop.node().delegate(
        limited.id(),
        Attenuation {
            caps: MeshCap::ALL,
            ..rights(second.node_id(), &own, vec![TargetPattern::Any])
        },
    );
    assert!(matches!(
        escalated,
        Err(MeshError::MissingCapability { .. })
    ));
}

/// The laptop passes rights on to the server, and the server passes less on to one of its agents.
#[tokio::test]
async fn a_credential_works_after_two_hops_and_ends_with_its_origin() {
    let home = home().await;
    let laptop = join_as_peer(&home, "laptop").await;
    // The server has no rights of its own.
    let dir = TempDir::new().unwrap();
    let mut config = join_config(&home, invite(&home, "server", &[]).await);
    config.mesh.data_dir = Some(dir.path().join("server"));
    let server = join_with(config).await;
    let server_key = MeshIdentity::load(&dir.path().join("server").join("node.key")).unwrap();

    let lead = agent(laptop.bus(), "Lead");
    lead.begin_turn().unwrap();
    let plain = agent(server.bus(), "Plain");
    let reason = refusal(&plain, to_member(lead.address(), "hi")).await;
    assert!(reason.contains("no policy rule"), "{reason}");

    let own = laptop.node().credential();
    let to_server = laptop
        .node()
        .delegate(
            lead.id(),
            rights(
                server_key.node_id(),
                &own,
                vec![members_of(&laptop), pattern("#main")],
            ),
        )
        .unwrap();
    let agent_key = MeshIdentity::generate().unwrap();
    let to_agent = to_server
        .attenuate(
            &server_key,
            Attenuation {
                agent: Some(id("Sub")),
                ..rights(agent_key.node_id(), &to_server, vec![members_of(&laptop)])
            },
        )
        .unwrap();
    assert_eq!(to_agent.blocks().len(), 2);
    let sub = with_credential(&server, "Sub", to_agent, agent_key).unwrap();
    let receipt = sub.send(to_member(lead.address(), "done")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
    let message = lead
        .wait(WaitRequest::for_anyone(crate::support::SOON))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message.from, *sub.address());
    // The second hop has dropped the channel.
    let refused = sub.send(to("#main", "hello")).await.unwrap_err();
    assert!(
        refused.to_string().contains("does not cover this target"),
        "{refused}"
    );

    // The server itself stays in the mesh, but what it got from the laptop is gone.
    let watcher = agent(home.bus(), "Watcher");
    watcher.begin_turn().unwrap();
    control_plane(&home)
        .revoke_node(NodeRef::Id(laptop.node().node()))
        .await
        .unwrap();
    let reason = refusal(&sub, to_member(lead.address(), "still there?")).await;
    assert!(
        reason.contains("revoked") || reason.contains("connected"),
        "{reason}"
    );
    assert!(server.node().status().router.is_some());
}

#[tokio::test]
async fn a_revoked_member_of_the_chain_ends_it_although_its_origin_is_good() {
    let home = home().await;
    let (laptop, server) = (
        join_as_peer(&home, "laptop").await,
        join_as_peer(&home, "server").await,
    );
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    let key = MeshIdentity::generate().unwrap();
    let own = laptop.node().credential();
    let token = laptop
        .node()
        .delegate(
            lead.id(),
            Attenuation {
                agent: Some(id("Courier")),
                ..rights(key.node_id(), &own, vec![members_of(&server)])
            },
        )
        .unwrap();
    let courier = with_credential(&laptop, "Courier", token, key.clone()).unwrap();
    let receipt = courier
        .send(to_member(scout.address(), "one"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    next_turn(&scout).await;

    // Only registered identities can be revoked, so the key of the agent is registered first.
    let mesh = control_plane(&home);
    mesh.register_node(key.node_id(), "courier-key".parse().unwrap())
        .await
        .unwrap();
    mesh.revoke_node(NodeRef::Id(key.node_id())).await.unwrap();
    let reason = refusal(&courier, to_member(scout.address(), "two")).await;
    assert!(reason.contains("revoked"), "{reason}");
    let receipt = lead
        .send(to_member(scout.address(), "three"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
}

/// A regular member denied `send-a2a` on a channel or target cannot bypass that deny by spawning a
/// remote or local worker.
#[tokio::test]
async fn a_denied_member_cannot_bypass_target_deny_via_remote_or_local_spawn() {
    use std::sync::Arc;

    use async_trait::async_trait;
    use oms_mesh::{channels::WorkerHost, command::MeshCommand, joined::JoinConfig};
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
    let stage = Stage(sender);
    let laptop = join_with(JoinConfig {
        host: Some(Arc::new(stage.clone())),
        ..join_config(&home, invite(&home, "laptop", &[("*", MeshCap::ALL)]).await)
    })
    .await;
    let server = join_with(JoinConfig {
        host: Some(Arc::new(stage)),
        ..join_config(&home, invite(&home, "server", &[("*", MeshCap::ALL)]).await)
    })
    .await;

    let (lead, muted) = (agent(laptop.bus(), "Lead"), agent(laptop.bus(), "Muted"));
    let scout = agent(server.bus(), "Scout");
    scout.begin_turn().unwrap();
    crate::support::sees(laptop.bus(), scout.address()).await;
    laptop
        .bus()
        .create_channel(lead.id(), "#release".parse().unwrap(), "".parse().unwrap())
        .await
        .unwrap();
    until("the channel", || {
        crate::support::knows_channel(server.bus(), &"#release".parse().unwrap())
    })
    .await;

    // Deny Muted on `#release` and `server/Scout`.
    for target in [
        pattern("#release"),
        pattern(&format!("agent://{}/Scout", server.node().node().to_hex())),
    ] {
        control_plane(&home)
            .add_rule(PolicyRule::deny(
                SubjectPattern::Member(muted.address().clone()),
                target,
                MeshCap::SEND_A2A,
            ))
            .await
            .unwrap();
    }
    let rev = control_plane(&home).status().policy.revision;
    until("policy sync", || {
        laptop.node().status().policy_revision == rev
            && server.node().status().policy_revision == rev
    })
    .await;

    // Remote spawn requesting `#release` must be refused directly as denied.
    let spawn_on_release =
        MeshCommand::parse("add server/OnRelease --channel #release --caps send-a2a hi").unwrap();
    let refused = laptop
        .node()
        .execute(muted.id(), spawn_on_release)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::Denied, "{refused}");
    assert!(refused.to_string().contains("denies"), "{refused}");

    let spawn_remote = MeshCommand::parse("add server/RemoteHelper --caps send-a2a hi").unwrap();
    laptop
        .node()
        .execute(muted.id(), spawn_remote)
        .await
        .unwrap();
    let remote_helper = crate::support::soon("remote helper", workers.recv())
        .await
        .unwrap();
    let reason = refusal(&remote_helper, to_member(scout.address(), "bypassed")).await;
    assert!(reason.contains("denies"), "{reason}");

    // Local spawn must also inherit Muted's deny rules.
    let spawn_local = MeshCommand::parse("add LocalHelper --caps send-a2a hi").unwrap();
    laptop
        .node()
        .execute(muted.id(), spawn_local)
        .await
        .unwrap();
    let local_helper = crate::support::soon("local helper", workers.recv())
        .await
        .unwrap();
    let reason = refusal(&local_helper, to_member(scout.address(), "bypassed")).await;
    assert!(reason.contains("denies"), "{reason}");
    let reason = refusal(&local_helper, to("#release", "bypassed")).await;
    assert!(reason.contains("denies"), "{reason}");

    // Control: Lead (not denied) can still spawn workers that reach both targets.
    let spawn_good =
        MeshCommand::parse("add server/GoodHelper --channel #release --caps send-a2a hi").unwrap();
    laptop.node().execute(lead.id(), spawn_good).await.unwrap();
    let good = crate::support::soon("good helper", workers.recv())
        .await
        .unwrap();
    let receipt = good
        .send(to_member(scout.address(), "allowed"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
}

/// A local child of a guest holding a max-hop (`MAX_DELEGATIONS = 4`) credential must still be able
/// to send outbound messages and make admin calls without failing `TooManyHops`, while remaining
/// unable to delegate further across principals and remaining bound by deny rules on its spawner.
#[tokio::test]
async fn a_local_child_of_a_max_hop_guest_can_send_and_admin_without_exceeding_max_hops() {
    use std::sync::Arc;

    use async_trait::async_trait;
    use oms_mesh::{channels::WorkerHost, command::MeshCommand, joined::JoinConfig};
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
    let origin = join_with(JoinConfig {
        host: Some(Arc::new(Stage(sender.clone()))),
        ..join_config(&home, invite(&home, "origin", &[("*", MeshCap::ALL)]).await)
    })
    .await;
    let desktop = join_with(JoinConfig {
        host: Some(Arc::new(Stage(sender))),
        ..join_config(&home, invite(&home, "desktop", &[]).await)
    })
    .await;
    let lead = agent(origin.bus(), "Lead");
    lead.begin_turn().unwrap();

    // Build a 4-hop (`MAX_DELEGATIONS`) token: origin -> hop1 -> hop2 -> hop3 -> desktop.
    let [hop1, hop2, hop3] = [
        MeshIdentity::generate().unwrap(),
        MeshIdentity::generate().unwrap(),
        MeshIdentity::generate().unwrap(),
    ];
    let caps = MeshCap::worker() | MeshCap::SPAWN_WORKER | MeshCap::ADMIN_POLICY;
    let own = origin.node().credential();
    let hop_rights = |delegate: NodeId| Attenuation {
        delegate,
        agent: None,
        caps,
        scope: vec![TargetPattern::Any],
        not_after_ms: own.not_after_ms(),
    };
    let token = origin
        .node()
        .delegate(lead.id(), hop_rights(hop1.node_id()))
        .unwrap()
        .attenuate(&hop1, hop_rights(hop2.node_id()))
        .unwrap()
        .attenuate(&hop2, hop_rights(hop3.node_id()))
        .unwrap()
        .attenuate(&hop3, hop_rights(desktop.node().node()))
        .unwrap();
    assert_eq!(token.blocks().len(), 4);

    let visitor = desktop
        .bus()
        .register(MemberSpec {
            capabilities: MeshCap::ALL,
            credential: Some(MemberCredential {
                token,
                identity: None,
            }),
            ..MemberSpec::worker(id("Visitor"), "guest".parse().unwrap())
        })
        .unwrap();

    // Visitor spawns a local child on desktop; Child inherits the 4-hop token plus local_ancestors.
    desktop
        .node()
        .execute(
            visitor.id(),
            MeshCommand::parse("add Child --caps all work").unwrap(),
        )
        .await
        .unwrap();
    let child = crate::support::soon("local child", workers.recv())
        .await
        .unwrap();
    next_turn(&child).await;

    // Outbound message and admin call from Child must succeed (no TooManyHops).
    let receipt = child
        .send(to_member(lead.address(), "from max-hop child"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None, "{receipt:?}");
    until("delivery to origin/Lead", || {
        origin.bus().unread_count(lead.id()) == 1
    })
    .await;
    desktop
        .node()
        .execute(child.id(), MeshCommand::parse("policy show").unwrap())
        .await
        .unwrap();

    // Further cross-principal delegation from Child must still fail TooManyHops.
    let fourth = MeshIdentity::generate().unwrap();
    let too_deep = desktop
        .node()
        .delegate(child.id(), hop_rights(fourth.node_id()))
        .unwrap_err();
    assert!(
        too_deep.to_string().contains("passed on too often"),
        "expected TooManyHops, got {too_deep}"
    );

    // Explicit deny on desktop/Visitor still blocks Child's outbound messages.
    control_plane(&home)
        .add_rule(PolicyRule::deny(
            SubjectPattern::Member(visitor.address().clone()),
            TargetPattern::Exact(oms_mesh::policy::Target::Member(lead.address().clone())),
            MeshCap::SEND_A2A,
        ))
        .await
        .unwrap();
    let rev = control_plane(&home).status().policy.revision;
    until("deny sync", || {
        desktop.node().status().policy_revision == rev
            && origin.node().status().policy_revision == rev
    })
    .await;
    let reason = refusal(&child, to_member(lead.address(), "denied now")).await;
    assert!(reason.contains("denies"), "{reason}");
}

/// Adding a per-member `deny ... spawn-worker` rule after a remote worker was spawned must block
/// subsequent `RenewCredential` envelopes for both regular spawners and guest local children.
#[tokio::test]
async fn per_member_spawn_deny_blocks_remote_worker_credential_renewals() {
    use std::sync::Arc;

    use async_trait::async_trait;
    use oms_mesh::{channels::WorkerHost, command::MeshCommand, joined::JoinConfig};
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
    let stage = Stage(sender);
    let lab = join_with(JoinConfig {
        host: Some(Arc::new(stage.clone())),
        ..join_config(&home, invite(&home, "lab", &[("*", MeshCap::ALL)]).await)
    })
    .await;
    let desktop = join_with(JoinConfig {
        host: Some(Arc::new(stage.clone())),
        ..join_config(
            &home,
            invite(&home, "desktop", &[("*", MeshCap::ALL)]).await,
        )
    })
    .await;
    let server = join_with(JoinConfig {
        host: Some(Arc::new(stage)),
        ..join_config(&home, invite(&home, "server", &[("*", MeshCap::ALL)]).await)
    })
    .await;

    let lead = agent(lab.bus(), "Lead");
    let muted = agent(lab.bus(), "Muted");
    let butler = agent(desktop.bus(), "Butler");
    let scout = agent(server.bus(), "Scout");
    lead.begin_turn().unwrap();
    scout.begin_turn().unwrap();
    crate::support::sees(lab.bus(), butler.address()).await;
    crate::support::sees(lab.bus(), scout.address()).await;
    crate::support::sees(desktop.bus(), lead.address()).await;
    crate::support::sees(desktop.bus(), scout.address()).await;

    // 1. Regular member `lab/Muted` spawns `server/MutedRemote`, and `lab/Lead` spawns
    // `server/LeadRemote` (control) plus `desktop/Guest`.
    lab.node()
        .execute(
            muted.id(),
            MeshCommand::parse("add server/MutedRemote --caps all work").unwrap(),
        )
        .await
        .unwrap();
    let muted_remote = crate::support::soon("muted remote", workers.recv())
        .await
        .unwrap();
    next_turn(&muted_remote).await;

    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse("add server/LeadRemote --caps all work").unwrap(),
        )
        .await
        .unwrap();
    let lead_remote = crate::support::soon("lead remote", workers.recv())
        .await
        .unwrap();
    next_turn(&lead_remote).await;

    // 2. Guest `desktop/Guest` spawns local child `desktop/Child`, which spawns
    // `lab/GuestRemote` (within Guest's delegated scope `agent://lab/*`).
    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse("add desktop/Guest --caps all host").unwrap(),
        )
        .await
        .unwrap();
    let guest = crate::support::soon("guest", workers.recv()).await.unwrap();
    next_turn(&guest).await;
    desktop
        .node()
        .execute(
            guest.id(),
            MeshCommand::parse("add Child --caps all sub").unwrap(),
        )
        .await
        .unwrap();
    let child = crate::support::soon("child", workers.recv()).await.unwrap();
    next_turn(&child).await;
    desktop
        .node()
        .execute(
            child.id(),
            MeshCommand::parse("add lab/GuestRemote --caps all leaf").unwrap(),
        )
        .await
        .unwrap();
    let guest_remote = crate::support::soon("guest remote", workers.recv())
        .await
        .unwrap();
    next_turn(&guest_remote).await;

    // Now deny `lab/Muted` from `spawn-worker` on `server/*` and `desktop/Guest` from
    // `spawn-worker` on `lab/*`, then bump policy epoch.
    for (denied_member, target) in [
        (muted.address().clone(), members_of(&server)),
        (guest.address().clone(), members_of(&lab)),
    ] {
        control_plane(&home)
            .add_rule(PolicyRule::deny(
                SubjectPattern::Member(denied_member),
                target,
                MeshCap::SPAWN_WORKER,
            ))
            .await
            .unwrap();
    }
    let epoch2 = control_plane(&home).bump_policy_epoch().await.unwrap();
    let rev = control_plane(&home).status().policy.revision;
    until("nodes sync policy and renew allowed workers", || {
        lab.node().status().policy_revision == rev
            && desktop.node().status().policy_revision == rev
            && server.node().status().policy_revision == rev
            && lab.node().credential().grant().policy_epoch == epoch2
            && desktop.node().credential().grant().policy_epoch == epoch2
            && server.node().credential().grant().policy_epoch == epoch2
    })
    .await;

    // Control: `LeadRemote` (and `desktop/Guest` / `desktop/Child`) MUST be renewed to epoch2.
    let receipt = lead_remote
        .send(to_member(scout.address(), "control renewed"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    let receipt = child
        .send(to_member(lead.address(), "child renewed"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);

    // Give any rogue RenewCredential ample time to arrive; neither denied remote worker may get
    // epoch2.
    tokio::time::sleep(crate::support::QUIET).await;
    assert!(
        server
            .node()
            .execute(muted_remote.id(), MeshCommand::parse("token show").unwrap())
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap()
            < epoch2,
        "denied regular spawner renewed its remote worker"
    );
    assert!(
        lab.node()
            .execute(guest_remote.id(), MeshCommand::parse("token show").unwrap())
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap()
            < epoch2,
        "denied guest ancestor renewed its local child's remote worker"
    );
}
