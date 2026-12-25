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

/// Replacing an ended guest (`desktop/Visitor`) with a new generation spawned by an un-denied
/// principal (`lab/Lead`) must never renew the first generation's remote worker (`lab/Helper`) or
/// strip `deny lab/Muted` from its credential.
#[tokio::test]
async fn replacing_a_denied_guest_with_the_same_name_cannot_strip_its_deny_from_remote_workers() {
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
        host: Some(Arc::new(stage)),
        ..join_config(
            &home,
            invite(&home, "desktop", &[("*", MeshCap::ALL)]).await,
        )
    })
    .await;

    let lead = agent(lab.bus(), "Lead");
    let muted = agent(lab.bus(), "Muted");
    let vault = agent(lab.bus(), "Vault");
    let butler = agent(desktop.bus(), "Butler");
    vault.begin_turn().unwrap();
    crate::support::sees(lab.bus(), butler.address()).await;
    crate::support::sees(desktop.bus(), lead.address()).await;
    crate::support::sees(desktop.bus(), vault.address()).await;

    // Deny `lab/Muted` from messaging `lab/Vault`.
    control_plane(&home)
        .add_rule(PolicyRule::deny(
            SubjectPattern::Member(muted.address().clone()),
            TargetPattern::Exact(oms_mesh::policy::Target::Member(vault.address().clone())),
            MeshCap::SEND_A2A,
        ))
        .await
        .unwrap();
    let rev = control_plane(&home).status().policy.revision;
    until("deny synced", || {
        lab.node().status().policy_revision == rev && desktop.node().status().policy_revision == rev
    })
    .await;

    // `lab/Muted` spawns `desktop/Visitor` (gen1), which spawns `lab/Helper`.
    lab.node()
        .execute(
            muted.id(),
            MeshCommand::parse("add desktop/Visitor --caps all visit").unwrap(),
        )
        .await
        .unwrap();
    let visitor_one = crate::support::soon("visitor gen1", workers.recv())
        .await
        .unwrap();
    next_turn(&visitor_one).await;

    desktop
        .node()
        .execute(
            visitor_one.id(),
            MeshCommand::parse("add lab/Helper --caps all help").unwrap(),
        )
        .await
        .unwrap();
    let helper = crate::support::soon("lab helper", workers.recv())
        .await
        .unwrap();
    next_turn(&helper).await;

    // `lab/Helper` inherits `delegators = ["Muted"]` and is denied on `lab/Vault`.
    let denied = refusal(&helper, to_member(vault.address(), "before replacement")).await;
    assert!(denied.contains("denies"), "{denied}");

    // End `desktop/Visitor` (gen1) and have un-denied `lab/Lead` spawn `desktop/Visitor` (gen2).
    let visitor_id = visitor_one.id().clone();
    drop(visitor_one);
    until("visitor gen1 ended", || {
        desktop
            .bus()
            .member(&visitor_id)
            .is_ok_and(|record| record.state.has_ended())
    })
    .await;

    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse("add desktop/Visitor --caps all replacement").unwrap(),
        )
        .await
        .unwrap();
    let visitor_two = crate::support::soon("visitor gen2", workers.recv())
        .await
        .unwrap();
    next_turn(&visitor_two).await;

    // Control: `desktop/Visitor` (gen2) has `lab/Lead`'s un-denied rights and can message Vault.
    let receipt = visitor_two
        .send(to_member(vault.address(), "from gen2"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    until("vault got gen2 message", || {
        lab.bus().unread_count(vault.id()) == 1
    })
    .await;

    // Bump policy epoch so `lab` renews `desktop/Visitor` (gen2) via `RenewCredential`.
    let epoch_two = control_plane(&home).bump_policy_epoch().await.unwrap();
    let rev = control_plane(&home).status().policy.revision;
    until("gen2 renewed to epoch2", || {
        lab.node().status().policy_revision == rev
            && desktop.node().status().policy_revision == rev
            && lab.node().credential().grant().policy_epoch == epoch_two
            && desktop.node().credential().grant().policy_epoch == epoch_two
    })
    .await;
    let receipt = visitor_two
        .send(to_member(vault.address(), "from gen2 after bump"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    until("vault got gen2 epoch2 message", || {
        lab.bus().unread_count(vault.id()) == 2
    })
    .await;

    // Wait for any rogue RenewCredential aimed at `lab/Helper`.
    tokio::time::sleep(crate::support::QUIET).await;
    let helper_epoch = lab
        .node()
        .execute(helper.id(), MeshCommand::parse("token show").unwrap())
        .await
        .unwrap()
        .data["policy_epoch"]
        .as_u64()
        .unwrap();
    assert!(
        helper_epoch < epoch_two,
        "lab/Helper was renewed from replacement desktop/Visitor (gen2) to epoch {helper_epoch}"
    );
    let err = helper
        .send(to_member(vault.address(), "bypass deny"))
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        ErrorCode::StaleCredential,
        "lab/Helper unexpectedly renewed or bypassed deny after replacement: {err}"
    );
    assert_eq!(lab.bus().unread_count(vault.id()), 2);

    // Control: a LIVE guest (`desktop/ActiveVisitor` spawned by `lab/Muted`) that stays alive
    // across an epoch bump still renews its own `lab/ActiveHelper`, while preserving `deny Muted`.
    lab.node()
        .execute(
            muted.id(),
            MeshCommand::parse("add desktop/ActiveVisitor --caps all live").unwrap(),
        )
        .await
        .unwrap();
    let active_visitor = crate::support::soon("active visitor", workers.recv())
        .await
        .unwrap();
    next_turn(&active_visitor).await;
    desktop
        .node()
        .execute(
            active_visitor.id(),
            MeshCommand::parse("add lab/ActiveHelper --caps all live helper").unwrap(),
        )
        .await
        .unwrap();
    let active_helper = crate::support::soon("active helper", workers.recv())
        .await
        .unwrap();
    next_turn(&active_helper).await;

    let epoch_three = control_plane(&home).bump_policy_epoch().await.unwrap();
    until("nodes synced epoch3", || {
        lab.node().credential().grant().policy_epoch == epoch_three
            && desktop.node().credential().grant().policy_epoch == epoch_three
    })
    .await;
    let receipt = active_helper
        .send(to_member(lead.address(), "live renewal works"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    assert_eq!(
        lab.node()
            .execute(
                active_helper.id(),
                MeshCommand::parse("token show").unwrap()
            )
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap(),
        epoch_three
    );
    let still_denied = refusal(&active_helper, to_member(vault.address(), "still denied")).await;
    assert!(still_denied.contains("denies"), "{still_denied}");
    assert_eq!(lab.bus().unread_count(vault.id()), 2);
}

/// Renewing a sibling remote worker or a replacement generation with a byte-identical token must
/// never bypass `deny ... spawn-worker` on a denied sibling or renew orphaned local descendants of
/// an ended guest generation (nor their remote workers).
#[tokio::test]
async fn renewing_a_sibling_or_replacement_worker_cannot_bypass_spawn_deny_or_renew_orphans() {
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
        host: Some(Arc::new(stage)),
        ..join_config(
            &home,
            invite(&home, "desktop", &[("*", MeshCap::ALL)]).await,
        )
    })
    .await;

    let lead = agent(lab.bus(), "Lead");
    let butler = agent(desktop.bus(), "Butler");
    lead.begin_turn().unwrap();
    butler.begin_turn().unwrap();
    crate::support::sees(lab.bus(), butler.address()).await;
    crate::support::sees(desktop.bus(), lead.address()).await;

    // 1. Sibling remote workers with identical caps and channels receive byte-identical tokens.
    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse("add desktop/WorkerA --caps all work").unwrap(),
        )
        .await
        .unwrap();
    let alpha = crate::support::soon("worker A", workers.recv())
        .await
        .unwrap();
    next_turn(&alpha).await;

    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse("add desktop/WorkerB --caps all work").unwrap(),
        )
        .await
        .unwrap();
    let beta = crate::support::soon("worker B", workers.recv())
        .await
        .unwrap();
    next_turn(&beta).await;

    // WorkerB spawns a remote worker back on lab so we also verify transitive renewal isolation.
    desktop
        .node()
        .execute(
            beta.id(),
            MeshCommand::parse("add lab/WorkerBRemote --caps all leaf").unwrap(),
        )
        .await
        .unwrap();
    let beta_remote = crate::support::soon("worker B remote", workers.recv())
        .await
        .unwrap();
    next_turn(&beta_remote).await;

    // Deny lab/Lead SPAWN_WORKER specifically on desktop/WorkerB, then bump policy epoch.
    control_plane(&home)
        .add_rule(PolicyRule::deny(
            SubjectPattern::Member(lead.address().clone()),
            TargetPattern::Exact(oms_mesh::policy::Target::Member(beta.address().clone())),
            MeshCap::SPAWN_WORKER,
        ))
        .await
        .unwrap();
    let epoch_two = control_plane(&home).bump_policy_epoch().await.unwrap();
    let rev = control_plane(&home).status().policy.revision;
    until("nodes sync epoch two", || {
        lab.node().status().policy_revision == rev
            && desktop.node().status().policy_revision == rev
            && lab.node().credential().grant().policy_epoch == epoch_two
            && desktop.node().credential().grant().policy_epoch == epoch_two
    })
    .await;

    // Control: WorkerA MUST be renewed to epoch_two.
    let receipt = alpha
        .send(to_member(lead.address(), "worker A renewed"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    assert_eq!(
        desktop
            .node()
            .execute(alpha.id(), MeshCommand::parse("token show").unwrap())
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap(),
        epoch_two
    );

    // Wait for any rogue propagation to WorkerB or WorkerBRemote.
    tokio::time::sleep(crate::support::QUIET).await;
    assert!(
        desktop
            .node()
            .execute(beta.id(), MeshCommand::parse("token show").unwrap())
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap()
            < epoch_two,
        "renewing sibling WorkerA bypassed deny SPAWN_WORKER on WorkerB"
    );
    assert!(
        lab.node()
            .execute(beta_remote.id(), MeshCommand::parse("token show").unwrap())
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap()
            < epoch_two,
        "renewing sibling WorkerA transitively renewed WorkerB's remote worker"
    );
    let err = beta
        .send(to_member(lead.address(), "worker B stale"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StaleCredential, "{err}");

    // 2. Orphaned child of an ended guest generation must NOT be renewed when a replacement
    // generation with the same name and identical rights is renewed.
    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse("add desktop/Visitor --caps all first").unwrap(),
        )
        .await
        .unwrap();
    let visitor_one = crate::support::soon("visitor first", workers.recv())
        .await
        .unwrap();
    next_turn(&visitor_one).await;

    desktop
        .node()
        .execute(
            visitor_one.id(),
            MeshCommand::parse("add Orphan --caps all child").unwrap(),
        )
        .await
        .unwrap();
    let orphan = crate::support::soon("orphan", workers.recv())
        .await
        .unwrap();
    next_turn(&orphan).await;

    desktop
        .node()
        .execute(
            orphan.id(),
            MeshCommand::parse("add lab/OrphanRemote --caps all leaf").unwrap(),
        )
        .await
        .unwrap();
    let orphan_remote = crate::support::soon("orphan remote", workers.recv())
        .await
        .unwrap();
    next_turn(&orphan_remote).await;

    // End Visitor (first generation) and replace it with identical rights from lab/Lead.
    let visitor_id = visitor_one.id().clone();
    drop(visitor_one);
    until("visitor first ended", || {
        desktop
            .bus()
            .member(&visitor_id)
            .is_ok_and(|record| record.state.has_ended())
    })
    .await;

    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse("add desktop/Visitor --caps all replacement").unwrap(),
        )
        .await
        .unwrap();
    let visitor_two = crate::support::soon("visitor replacement", workers.recv())
        .await
        .unwrap();
    next_turn(&visitor_two).await;

    desktop
        .node()
        .execute(
            visitor_two.id(),
            MeshCommand::parse("add LiveChild --caps all live").unwrap(),
        )
        .await
        .unwrap();
    let live_child = crate::support::soon("live child", workers.recv())
        .await
        .unwrap();
    next_turn(&live_child).await;

    // Bump policy epoch to epoch_three so lab renews Visitor (replacement).
    let epoch_three = control_plane(&home).bump_policy_epoch().await.unwrap();
    let rev = control_plane(&home).status().policy.revision;
    until("nodes sync epoch three", || {
        lab.node().status().policy_revision == rev
            && desktop.node().status().policy_revision == rev
            && lab.node().credential().grant().policy_epoch == epoch_three
            && desktop.node().credential().grant().policy_epoch == epoch_three
    })
    .await;

    // Control: Visitor (replacement) and its own LiveChild MUST renew to epoch_three.
    let receipt = live_child
        .send(to_member(lead.address(), "live child renewed"))
        .await
        .unwrap();
    assert_eq!(receipt.undelivered(), None);
    assert_eq!(
        desktop
            .node()
            .execute(live_child.id(), MeshCommand::parse("token show").unwrap())
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap(),
        epoch_three
    );

    // Wait for any rogue propagation to dead first generation's Orphan or OrphanRemote.
    tokio::time::sleep(crate::support::QUIET).await;
    assert!(
        desktop
            .node()
            .execute(orphan.id(), MeshCommand::parse("token show").unwrap())
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap()
            < epoch_three,
        "renewing replacement Visitor renewed dead generation's orphaned child"
    );
    assert!(
        lab.node()
            .execute(
                orphan_remote.id(),
                MeshCommand::parse("token show").unwrap()
            )
            .await
            .unwrap()
            .data["policy_epoch"]
            .as_u64()
            .unwrap()
            < epoch_three,
        "renewing replacement Visitor transitively renewed orphan's remote worker"
    );
    let err = orphan
        .send(to_member(lead.address(), "orphan stale"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StaleCredential, "{err}");
}

/// Denying an unrelated capability (such as `discover`) for a member must not prevent renewing
/// remote workers that have explicit channels; those workers still renew and retain `send-a2a`
/// while the kernel denies `discover` via the recorded delegators.
#[tokio::test]
async fn denying_discover_for_a_spawner_still_renews_remote_workers_with_channels_and_keeps_send_a2a()
 {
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
        host: Some(Arc::new(stage)),
        ..join_config(
            &home,
            invite(&home, "desktop", &[("*", MeshCap::ALL)]).await,
        )
    })
    .await;

    let lead = agent(lab.bus(), "Lead");
    let butler = agent(desktop.bus(), "Butler");
    lead.begin_turn().unwrap();
    butler.begin_turn().unwrap();
    crate::support::sees(lab.bus(), butler.address()).await;
    crate::support::sees(desktop.bus(), lead.address()).await;

    let lab_channel: oms_mesh::address::ChannelName = "#lab".parse().unwrap();
    lab.bus()
        .create_channel(lead.id(), lab_channel.clone(), "".parse().unwrap())
        .await
        .unwrap();
    until("desktop knows #lab", || {
        crate::support::knows_channel(desktop.bus(), &lab_channel)
    })
    .await;
    desktop.bus().join(butler.id(), &lab_channel).unwrap();

    // Start a remote worker with an explicit channel and default worker capabilities
    // (`discover,send-a2a`).
    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse("add desktop/Visitor --channel #lab --caps discover,send-a2a work")
                .unwrap(),
        )
        .await
        .unwrap();
    let visitor = crate::support::soon("visitor", workers.recv())
        .await
        .unwrap();
    next_turn(&visitor).await;

    // Deny `discover` for `lab/Lead` on `*`, then bump the policy epoch so `lab` must renew
    // `desktop/Visitor`.
    control_plane(&home)
        .add_rule(PolicyRule::deny(
            SubjectPattern::Member(lead.address().clone()),
            TargetPattern::Any,
            MeshCap::DISCOVER,
        ))
        .await
        .unwrap();
    let epoch_two = control_plane(&home).bump_policy_epoch().await.unwrap();
    let rev = control_plane(&home).status().policy.revision;
    until("nodes sync policy and epoch", || {
        lab.node().status().policy_revision == rev
            && desktop.node().status().policy_revision == rev
            && lab.node().credential().grant().policy_epoch == epoch_two
            && desktop.node().credential().grant().policy_epoch == epoch_two
    })
    .await;

    // Wait for `desktop/Visitor` to receive its epoch-2 renewal.
    crate::support::soon("visitor renewed to epoch 2", async {
        loop {
            let epoch = desktop
                .node()
                .execute(visitor.id(), MeshCommand::parse("token show").unwrap())
                .await
                .unwrap()
                .data["policy_epoch"]
                .as_u64()
                .unwrap();
            if epoch == epoch_two {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;

    // Visitor must retain `send-a2a` on `#lab` and direct messaging to `lab/Lead`.
    let channel_receipt = visitor.send(to("#lab", "still posting")).await.unwrap();
    assert_eq!(channel_receipt.remote, RemoteDelivery::Relayed);
    let direct_receipt = visitor
        .send(to_member(lead.address(), "still messaging"))
        .await
        .unwrap();
    assert_eq!(direct_receipt.undelivered(), None, "{direct_receipt:?}");

    // The kernel still enforces `deny lab/Lead discover *` via the recorded delegators.
    let peers = desktop
        .node()
        .execute(visitor.id(), MeshCommand::parse("peers").unwrap())
        .await
        .unwrap()
        .text;
    assert!(
        !peers.contains("lab") && !peers.contains("desktop"),
        "denied discover leaked peers: {peers}"
    );

    // Starting another remote worker with `--channel #lab --caps discover,send-a2a` also succeeds
    // because only `send-a2a` is checked on channels when starting a worker.
    let desktop_hex = desktop.node().node().to_hex();
    lab.node()
        .execute(
            lead.id(),
            MeshCommand::parse(&format!(
                "add agent://{desktop_hex}/Second --channel #lab --caps discover,send-a2a work"
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    let second = crate::support::soon("second visitor", workers.recv())
        .await
        .unwrap();
    next_turn(&second).await;
    let second_receipt = second.send(to("#lab", "second posting")).await.unwrap();
    assert_eq!(second_receipt.remote, RemoteDelivery::Relayed);

    // Denying `send-a2a` on `#lab` after the worker has started still allows renewing the worker
    // so it keeps direct messaging while the kernel blocks `#lab` via the recorded delegators.
    control_plane(&home)
        .add_rule(PolicyRule::deny(
            SubjectPattern::Member(lead.address().clone()),
            pattern("#lab"),
            MeshCap::SEND_A2A,
        ))
        .await
        .unwrap();
    let epoch_three = control_plane(&home).bump_policy_epoch().await.unwrap();
    let rev = control_plane(&home).status().policy.revision;
    until("nodes sync epoch 3", || {
        lab.node().status().policy_revision == rev
            && desktop.node().status().policy_revision == rev
            && lab.node().credential().grant().policy_epoch == epoch_three
            && desktop.node().credential().grant().policy_epoch == epoch_three
    })
    .await;
    crate::support::soon("visitor renewed to epoch 3", async {
        loop {
            let epoch = desktop
                .node()
                .execute(visitor.id(), MeshCommand::parse("token show").unwrap())
                .await
                .unwrap()
                .data["policy_epoch"]
                .as_u64()
                .unwrap();
            if epoch == epoch_three {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    let denied_channel = visitor.send(to("#lab", "blocked now")).await.unwrap_err();
    assert_eq!(denied_channel.code(), ErrorCode::Denied, "{denied_channel}");
    let still_direct = visitor
        .send(to_member(lead.address(), "direct still works"))
        .await
        .unwrap();
    assert_eq!(still_direct.undelivered(), None, "{still_direct:?}");
}
