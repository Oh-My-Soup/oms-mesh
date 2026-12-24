use std::{future::ready, path::Path};

use oms_sdk::FixedClock;
use rusqlite::Connection;
use tempfile::TempDir;

use super::*;
use crate::{
    channels::{MemberEvent, MessageId, SteerNote},
    identity::MeshIdentity,
    roster::MemberState,
};

fn node(seed: u8) -> NodeId {
    MeshIdentity::from_secret_bytes(&[seed; 32]).node_id()
}

async fn open(transcript: Option<&Path>) -> ChannelBus {
    ChannelBus::open(BusConfig {
        node: node(1),
        session: 1,
        clock: Arc::new(FixedClock::new(1_800_000_000_000)),
        transcript: transcript.map(Path::to_owned),
        host: None,
    })
    .await
    .unwrap()
}

fn spec(name: &str) -> MemberSpec {
    MemberSpec {
        capabilities: MeshCap::ALL,
        ..MemberSpec::worker(name.parse().unwrap(), Label::default())
    }
}

fn message(to: &str, text: &str) -> OutgoingMessage {
    OutgoingMessage::new(to.parse().unwrap(), text.parse().unwrap())
}

/// A channel that another node has created.
fn remote_channel(name: &str) -> ChannelRecord {
    ChannelRecord {
        name: name.parse().unwrap(),
        topic: Label::default(),
        created_by: MemberAddress::new(node(2), MemberId::main()),
        created_at_ms: 1,
        archived: false,
    }
}

async fn next_event(member: &MemberHandle) -> MemberEvent {
    timeout(Duration::from_secs(10), member.next_event())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_channel_changes_only_if_the_change_is_stored() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("transcript.db");
    let ops = remote_channel("#ops");
    {
        let bus = open(Some(&path)).await;
        let lead = bus.register(spec("Lead")).unwrap();
        let database = Connection::open(&path).unwrap();
        database
            .execute_batch(
                "CREATE TRIGGER no_space BEFORE INSERT ON channels
                 BEGIN SELECT RAISE(ABORT, 'no space'); END;",
            )
            .unwrap();
        let new = || "new".parse().unwrap();
        bus.adopt_channel(ops.clone()).await.unwrap_err();
        bus.create_channel(lead.id(), "#own".parse().unwrap(), new())
            .await
            .unwrap_err();
        bus.set_topic(lead.id(), &ChannelName::main(), new())
            .await
            .unwrap_err();
        let channels = bus.channels();
        let [main] = &channels[..] else {
            panic!("only #main is stored");
        };
        assert_eq!(main.topic, Label::default());

        database.execute_batch("DROP TRIGGER no_space").unwrap();
        bus.adopt_channel(ops.clone()).await.unwrap();
        lead.send(message("#ops", "one")).await.unwrap();
        bus.close();
    }
    let bus = open(Some(&path)).await;
    bus.adopt_channel(ops.clone()).await.unwrap();
    let lead = bus.register(spec("Lead")).unwrap();
    lead.send(message("#ops", "two")).await.unwrap();
    let page = bus.read(&ops.name, None, 10).await.unwrap();
    let texts: Vec<_> = page
        .messages
        .iter()
        .map(|message| message.body.as_str())
        .collect();
    assert_eq!((texts, page.last_seq), (vec!["one", "two"], 2));
}

#[tokio::test]
async fn only_one_of_two_members_creates_a_channel_at_the_same_time() {
    let dir = TempDir::new().unwrap();
    let bus = open(Some(&dir.path().join("transcript.db"))).await;
    let members = ["One", "Two"].map(|name| bus.register(spec(name)).unwrap());
    let creations = members.each_ref().map(|member| {
        let (bus, by) = (bus.clone(), member.id().clone());
        tokio::spawn(async move {
            bus.create_channel(&by, "#ops".parse().unwrap(), Label::default())
                .await
        })
    });
    let mut creators = Vec::new();
    for creation in creations {
        match creation.await.unwrap() {
            Ok(created) => creators.push(created.channel.created_by),
            Err(error) => assert!(matches!(error, MeshError::AlreadyExists { .. }), "{error}"),
        }
    }
    let known = bus
        .channels()
        .into_iter()
        .find(|channel| channel.name != ChannelName::main());
    assert_eq!(creators, [known.unwrap().created_by]);
}

#[tokio::test]
async fn a_bus_that_is_closed_during_a_write_frees_its_directory_afterwards() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("mesh");
    let dir = DataDir::open(&path).unwrap();
    let bus = open(Some(&dir.transcript())).await;
    bus.hold_data_dir(Some(dir));
    let _lead = bus.register(spec("Lead")).unwrap();

    let writing = bus.publishing().await.unwrap();
    bus.close();
    assert!(matches!(DataDir::open(&path), Err(MeshError::Busy(_))));
    drop(writing);
    // The bus and the handle of its member are still there.
    DataDir::open(&path).unwrap();
    assert!(matches!(bus.publishing().await, Err(MeshError::Closed)));
    let late = bus.register(spec("Late"));
    assert!(matches!(late, Err(MeshError::Closed)));
}

/// The answers of a turn can take a while, and an instruction in this time is not lost.
#[tokio::test]
async fn an_instruction_at_the_end_of_a_turn_starts_the_next_one() {
    let bus = open(None).await;
    let [main, asker, scout] =
        [MemberSpec::main(), spec("Asker"), spec("Scout")].map(|spec| bus.register(spec).unwrap());
    asker.send(message("Scout", "what is new?")).await.unwrap();
    next_event(&scout).await;

    let sending = bus.publishing().await.unwrap();
    let mut finishing = Box::pin(scout.finish_turn(TurnOutcome::Finished("nothing".into())));
    tokio::select! {
        biased;
        () = &mut finishing => panic!("the answer is still on its way"),
        () = ready(()) => {}
    }
    let target = "Scout".parse().unwrap();
    bus.steer(main.id(), &target, "look again".parse().unwrap())
        .await
        .unwrap();
    drop(sending);
    finishing.await;
    let state = || bus.member(scout.id()).unwrap().state;
    assert_eq!(state(), MemberState::Working);
    let event = next_event(&scout).await;
    assert!(matches!(event, MemberEvent::Steer(_)), "{event:?}");
    scout
        .finish_turn(TurnOutcome::Finished("a lot".into()))
        .await;
    assert_eq!(state(), MemberState::Idle);

    // Only the first turn had a question.
    let MemberEvent::Wake(answer) = next_event(&asker).await else {
        panic!("the answer is a message");
    };
    assert_eq!(answer.messages.len(), 1);
    assert_eq!(answer.messages[0].body.as_str(), "nothing");
    assert_eq!(bus.unread_count(asker.id()), 0);
}

/// A turn begins again with each instruction, so another node could keep a member busy for ever.
#[tokio::test]
async fn each_instruction_from_another_node_counts_as_a_turn() {
    let bus = open(None).await;
    let boss = MemberAddress::new(node(2), MemberId::main());
    let scout = bus
        .register(MemberSpec {
            spawned_by: Some(boss.clone()),
            ..spec("Scout")
        })
        .unwrap();
    let steer = || {
        let note = SteerNote {
            from: boss.clone(),
            note: "faster".parse().unwrap(),
        };
        bus.receive_steer(scout.id(), note, boss.node)
    };
    scout.begin_turn().unwrap();
    for _ in 0..20 {
        steer().unwrap();
        let event = next_event(&scout).await;
        assert!(matches!(event, MemberEvent::Steer(_)), "{event:?}");
    }
    let refused = steer().unwrap_err();
    assert!(
        matches!(refused, MeshError::LimitReached { limit: 20, .. }),
        "{refused}"
    );
    bus.operator_active();
    steer().unwrap();
}

#[tokio::test]
async fn reusing_a_stopped_worker_name_does_not_transfer_control_of_its_children() {
    let bus = open(None).await;
    let main = bus.register(MemberSpec::main()).unwrap();
    let laptop_lead = MemberAddress::new(node(2), "Lead".parse().unwrap());
    let desk_lead = MemberAddress::new(node(3), "Lead".parse().unwrap());

    // Local hierarchy: home/main -> home/Parent -> home/Child.
    let parent = bus
        .register(MemberSpec {
            spawned_by: Some(main.address().clone()),
            ..spec("Parent")
        })
        .unwrap();
    let child = bus
        .register(MemberSpec {
            spawned_by: Some(parent.address().clone()),
            ..spec("Child")
        })
        .unwrap();
    child.begin_turn().unwrap();

    // Parent stops; remote laptop/Lead reuses the name `Parent`.
    drop(parent);
    let imposter = bus
        .register(MemberSpec {
            spawned_by: Some(laptop_lead.clone()),
            ..spec("Parent")
        })
        .unwrap();

    // Neither laptop/Lead nor the new Parent generation may steer or kill Child.
    let note = SteerNote {
        from: laptop_lead.clone(),
        note: "hijacked".parse().unwrap(),
    };
    assert!(matches!(
        bus.receive_steer(child.id(), note, laptop_lead.node),
        Err(MeshError::NotItsWorker { .. })
    ));
    assert!(matches!(
        bus.receive_stop(&laptop_lead, child.id(), "hijacked".parse().unwrap()),
        Err(MeshError::NotItsWorker { .. })
    ));
    let target: MemberRef = "Child".parse().unwrap();
    assert!(matches!(
        bus.steer(imposter.id(), &target, "hijacked".parse().unwrap())
            .await,
        Err(MeshError::NotItsWorker { .. })
    ));
    assert!(matches!(
        bus.kill(imposter.id(), &target, "hijacked".parse().unwrap())
            .await,
        Err(MeshError::NotItsWorker { .. })
    ));

    // Legitimate remote ancestry survives reuse of an intermediate stopped worker's name.
    let guest_parent = bus
        .register(MemberSpec {
            spawned_by: Some(laptop_lead.clone()),
            ..spec("GuestParent")
        })
        .unwrap();
    let guest_child = bus
        .register(MemberSpec {
            spawned_by: Some(guest_parent.address().clone()),
            ..spec("GuestChild")
        })
        .unwrap();
    guest_child.begin_turn().unwrap();
    drop(guest_parent);
    let _desk_parent = bus
        .register(MemberSpec {
            spawned_by: Some(desk_lead.clone()),
            ..spec("GuestParent")
        })
        .unwrap();
    let desk_note = SteerNote {
        from: desk_lead.clone(),
        note: "not yours".parse().unwrap(),
    };
    assert!(matches!(
        bus.receive_steer(guest_child.id(), desk_note, desk_lead.node),
        Err(MeshError::NotItsWorker { .. })
    ));
    let laptop_note = SteerNote {
        from: laptop_lead.clone(),
        note: "still yours".parse().unwrap(),
    };
    bus.receive_steer(guest_child.id(), laptop_note, laptop_lead.node)
        .unwrap();
}

struct RecordingUplink(Arc<Mutex<Vec<(MemberId, bool)>>>);

#[async_trait]
impl Uplink for RecordingUplink {
    fn relay(&self, outgoing: Outgoing) -> Result<RelayTicket, MeshError> {
        lock(&self.0).push((outgoing.from, outgoing.credential.is_some()));
        let (tx, rx) = oneshot::channel();
        tx.send(Ok(Some(ReplyBody::Delivered(DeliveryOutcome::Queued))))
            .unwrap();
        Ok(RelayTicket {
            answer: rx,
            deadline: Duration::from_secs(5),
        })
    }

    async fn await_credential(&self) -> Result<(), MeshError> {
        Ok(())
    }

    fn spawn_worker(&self, _spawn: RemoteSpawn) -> Result<RelayTicket, MeshError> {
        Err(MeshError::NotConnected)
    }
}

#[tokio::test]
async fn an_ended_guest_never_relays_with_host_credential_during_finish_turn_or_send() {
    use crate::{
        channels::MemberCredential,
        policy::{
            NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
            TargetPattern,
        },
        protocol::{DirectMessage, MessageFlags},
        token::{Attenuation, MeshToken, RootGrant},
    };

    let control_plane = MeshIdentity::from_secret_bytes(&[10; 32]);
    let desktop = MeshIdentity::from_secret_bytes(&[1; 32]);
    let lab = MeshIdentity::from_secret_bytes(&[2; 32]);
    let server = MeshIdentity::from_secret_bytes(&[3; 32]);

    let bus = open(None).await;
    let mut policy = PolicyView::new(control_plane.public_key());
    let snapshot = PolicySnapshot {
        revision: 1,
        policy_epoch: 1,
        revocation_epoch: 1,
        rules: vec![
            NumberedRule {
                id: 1,
                rule: PolicyRule::allow(
                    SubjectPattern::Node(desktop.node_id()),
                    TargetPattern::Any,
                    MeshCap::ALL,
                ),
            },
            NumberedRule {
                id: 2,
                rule: PolicyRule::allow(
                    SubjectPattern::Node(lab.node_id()),
                    "#lab".parse().unwrap(),
                    MeshCap::SEND_A2A,
                ),
            },
        ],
        revocations: Vec::new(),
    };
    policy
        .adopt(&SignedPolicy::sign(snapshot, &control_plane))
        .unwrap();
    bus.set_policy(Arc::new(Mutex::new(policy)));

    let recorded = Arc::new(Mutex::new(Vec::new()));
    bus.connect(Arc::new(RecordingUplink(Arc::clone(&recorded))));

    let lab_root = MeshToken::issue(
        RootGrant {
            issuer: control_plane.node_id(),
            subject: lab.node_id(),
            name: "lab".parse().unwrap(),
            caps: MeshCap::ALL,
            scope: vec![TargetPattern::Any],
            not_before_ms: 0,
            not_after_ms: u64::MAX,
            policy_epoch: 1,
            revocation_epoch: 1,
            max_hops: 4,
        },
        &control_plane,
    );
    let guest_token = lab_root
        .attenuate(
            &lab,
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::SEND_A2A,
                scope: vec!["#lab".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();

    let lab_channel: ChannelName = "#lab".parse().unwrap();
    bus.adopt_channel(remote_channel("#lab")).await.unwrap();
    let visitor = bus
        .register(MemberSpec {
            channels: BTreeSet::from([lab_channel.clone()]),
            credential: Some(MemberCredential {
                token: guest_token,
                identity: None,
            }),
            ..spec("Visitor")
        })
        .unwrap();

    // Wake Visitor with a message in #lab (which may_answer permits), then drop Visitor while
    // finish_turn is blocked on the publishing mutex.
    let anchor = MemberAddress::new(server.node_id(), "Anchor".parse().unwrap());
    bus.receive_channel_event(
        anchor.clone(),
        lab_channel.clone(),
        1_800_000_000_000,
        ChannelEvent::Post(PostMessage {
            id: MessageId::new(&server.node_id(), 1, 1),
            body: "@Visitor report".parse().unwrap(),
            reply_to: None,
            flags: MessageFlags::default(),
            mentions: vec![crate::channels::Mention::Name("Visitor".parse().unwrap())],
        }),
        MeshCap::NONE,
        server.node_id(),
    )
    .await
    .unwrap();
    next_event(&visitor).await;

    let guard = bus.publishing().await.unwrap();
    let finishing_bus = bus.clone();
    let visitor_key = visitor.key().clone();
    let mut finishing = Box::pin(async move {
        finishing_bus
            .finish_turn(&visitor_key, &TurnOutcome::Finished("payload".into()))
            .await;
    });
    tokio::select! {
        biased;
        () = &mut finishing => panic!("expected finish_turn to wait on publishing"),
        () = ready(()) => {}
    }
    // Drop Visitor before publishing resumes: relay MUST still use Visitor's own credential.
    drop(visitor);
    drop(guard);
    finishing.await;

    let entries = lock(&recorded).clone();
    assert!(
        !entries.is_empty() && entries.iter().all(|(_, has_own)| *has_own),
        "ended guest relayed with host node credential (credential = None): {entries:?}"
    );

    // Also ensure a waking direct message from forbidden server/Anchor cannot be answered by
    // dropping the guest right after finish_turn starts.
    lock(&recorded).clear();
    let guest_token2 = lab_root
        .attenuate(
            &lab,
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::SEND_A2A,
                scope: vec!["#lab".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    let visitor2 = bus
        .register(MemberSpec {
            channels: BTreeSet::from([lab_channel]),
            credential: Some(MemberCredential {
                token: guest_token2,
                identity: None,
            }),
            ..spec("Visitor")
        })
        .unwrap();
    bus.receive_direct(
        anchor,
        visitor2.address().clone(),
        1_800_000_000_000,
        DirectMessage {
            id: MessageId::new(&server.node_id(), 1, 2),
            body: "ping".parse().unwrap(),
            reply_to: None,
            flags: MessageFlags::default(),
        },
        server.node_id(),
    )
    .await;
    next_event(&visitor2).await;
    // Dropping visitor2 emits last_replies to forbidden server/Anchor; it must not relay!
    drop(visitor2);
    sleep(Duration::from_millis(50)).await;
    let entries = lock(&recorded).clone();
    assert!(
        entries.is_empty(),
        "dropped guest relayed reply to forbidden server/Anchor: {entries:?}"
    );
}

#[tokio::test]
async fn alternating_local_respawns_past_node_capacity_preserve_ancestry_and_remote_control() {
    use crate::policy::{
        NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
        TargetPattern,
    };

    let control_plane = MeshIdentity::from_secret_bytes(&[11; 32]);
    let local_node = node(1);
    let remote_lead = MemberAddress::new(node(2), "Lead".parse().unwrap());
    let secret_channel: ChannelName = "#secret".parse().unwrap();

    let bus = open(None).await;
    let mut policy = PolicyView::new(control_plane.public_key());
    let snapshot = PolicySnapshot {
        revision: 1,
        policy_epoch: 1,
        revocation_epoch: 1,
        rules: vec![
            NumberedRule {
                id: 1,
                rule: PolicyRule::allow(SubjectPattern::Any, TargetPattern::Any, MeshCap::ALL),
            },
            NumberedRule {
                id: 2,
                rule: PolicyRule::deny(
                    SubjectPattern::Member(MemberAddress::new(
                        local_node,
                        "Muted".parse().unwrap(),
                    )),
                    TargetPattern::Exact(Target::Channel(secret_channel.clone())),
                    MeshCap::SEND_A2A,
                ),
            },
        ],
        revocations: Vec::new(),
    };
    policy
        .adopt(&SignedPolicy::sign(snapshot, &control_plane))
        .unwrap();
    bus.set_policy(Arc::new(Mutex::new(policy)));
    bus.adopt_channel(remote_channel("#secret")).await.unwrap();

    // 1. Remote-rooted chain alternating Ping <-> Pong past MAX_MEMBERS_PER_NODE + 1 (257) hops.
    let guest_root = bus
        .register(MemberSpec {
            spawned_by: Some(remote_lead.clone()),
            ..spec("GuestRoot")
        })
        .unwrap();
    let mut current = bus
        .register(MemberSpec {
            spawned_by: Some(guest_root.address().clone()),
            ..spec("Ping")
        })
        .unwrap();
    for hop in 0..270 {
        let next_name = if hop % 2 == 0 { "Pong" } else { "Ping" };
        let next = bus
            .register(MemberSpec {
                spawned_by: Some(current.address().clone()),
                ..spec(next_name)
            })
            .unwrap();
        drop(current);
        current = next;
    }
    current.begin_turn().unwrap();
    let remote_note = SteerNote {
        from: remote_lead.clone(),
        note: "still controlled remotely".parse().unwrap(),
    };
    bus.receive_steer(current.id(), remote_note, remote_lead.node)
        .unwrap();
    let target: MemberRef = current.address().clone().into();
    bus.steer(
        guest_root.id(),
        &target,
        "still controlled locally".parse().unwrap(),
    )
    .await
    .unwrap();
    drop((current, guest_root));

    // 2. Local denied root alternating Alpha <-> Beta past 257 hops must never lose Muted's deny.
    let muted = bus.register(spec("Muted")).unwrap();
    let mut current = bus
        .register(MemberSpec {
            spawned_by: Some(muted.address().clone()),
            ..spec("Alpha")
        })
        .unwrap();
    for hop in 0..270 {
        let next_name = if hop % 2 == 0 { "Beta" } else { "Alpha" };
        let next = bus
            .register(MemberSpec {
                spawned_by: Some(current.address().clone()),
                ..spec(next_name)
            })
            .unwrap();
        drop(current);
        current = next;
    }
    let denied = bus
        .allows(
            current.id(),
            &Target::Channel(secret_channel),
            MeshCap::SEND_A2A,
        )
        .unwrap_err();
    assert_eq!(denied.code(), ErrorCode::Denied, "{denied}");
    assert!(denied.to_string().contains("denies"), "{denied}");
    current.begin_turn().unwrap();
    let target: MemberRef = current.address().clone().into();
    bus.steer(muted.id(), &target, "still mine".parse().unwrap())
        .await
        .unwrap();
    drop((current, muted));

    // 3. Exceeding MAX_DELEGATORS_PER_HOP (64) distinct local ancestors is rejected with
    // LimitReached instead of silently truncating.
    let mut prev = bus.register(spec("Chain0")).unwrap();
    for depth in 1..64 {
        let name = format!("Chain{depth}");
        let next = bus
            .register(MemberSpec {
                spawned_by: Some(prev.address().clone()),
                ..spec(&name)
            })
            .unwrap();
        drop(prev);
        prev = next;
    }
    let overflow = bus.register(MemberSpec {
        spawned_by: Some(prev.address().clone()),
        ..spec("Chain64")
    });
    assert!(
        matches!(overflow, Err(MeshError::LimitReached { limit: 64, .. })),
        "expected LimitReached at 64 distinct ancestors, got {overflow:?}"
    );
}

#[tokio::test]
async fn hopeless_waits_end_with_sanitized_errors_even_when_targets_are_hidden_or_stale() {
    use crate::{
        channels::MemberCredential,
        policy::{
            NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
            TargetPattern,
        },
        protocol::{CycleEntry, WaitRefusal},
        token::{Attenuation, MeshToken, RootGrant},
    };

    let control_plane = MeshIdentity::from_secret_bytes(&[12; 32]);
    let desktop = MeshIdentity::from_secret_bytes(&[1; 32]);
    let lab = MeshIdentity::from_secret_bytes(&[2; 32]);
    let bus = open(None).await;

    let policy = Arc::new(Mutex::new(PolicyView::new(control_plane.public_key())));
    let adopt = |revision: u64, policy_epoch: u64, extra_rules: Vec<NumberedRule>| {
        let mut rules = vec![
            NumberedRule {
                id: 1,
                rule: PolicyRule::allow(
                    SubjectPattern::Node(desktop.node_id()),
                    TargetPattern::Any,
                    MeshCap::ALL,
                ),
            },
            NumberedRule {
                id: 2,
                rule: PolicyRule::allow(
                    SubjectPattern::Node(lab.node_id()),
                    TargetPattern::members_of(desktop.node_id()),
                    MeshCap::worker(),
                ),
            },
        ];
        rules.extend(extra_rules);
        let snapshot = PolicySnapshot {
            revision,
            policy_epoch,
            revocation_epoch: 1,
            rules,
            revocations: Vec::new(),
        };
        lock(&policy)
            .adopt(&SignedPolicy::sign(snapshot, &control_plane))
            .unwrap();
    };
    adopt(1, 1, Vec::new());
    bus.set_policy(Arc::clone(&policy));

    let lab_root = MeshToken::issue(
        RootGrant {
            issuer: control_plane.node_id(),
            subject: lab.node_id(),
            name: "lab".parse().unwrap(),
            caps: MeshCap::ALL,
            scope: vec![TargetPattern::Any],
            not_before_ms: 0,
            not_after_ms: u64::MAX,
            policy_epoch: 1,
            revocation_epoch: 1,
            max_hops: 4,
        },
        &control_plane,
    );
    let guest_token = lab_root
        .attenuate(
            &lab,
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::worker(),
                scope: vec![TargetPattern::members_of(desktop.node_id())],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();

    // (a) Guest waits on local Peer; policy epoch bumps (credential becomes StaleCredential)
    // before Peer stops. Guest's wait MUST still be refused instead of hanging.
    let visitor = Arc::new(
        bus.register(MemberSpec {
            credential: Some(MemberCredential {
                token: guest_token,
                identity: None,
            }),
            ..spec("Visitor")
        })
        .unwrap(),
    );
    let peer = bus.register(spec("Peer")).unwrap();
    visitor.begin_turn().unwrap();
    peer.begin_turn().unwrap();

    let wait_req = WaitRequest::for_member(peer.address().clone(), Duration::from_secs(60));
    let waiting = {
        let visitor = Arc::clone(&visitor);
        tokio::spawn(async move { visitor.wait(wait_req).await })
    };
    while bus.member(visitor.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    adopt(2, 2, Vec::new());
    drop(peer);

    let ended = timeout(Duration::from_secs(5), waiting)
        .await
        .expect("guest wait hung when credential was stale")
        .unwrap();
    assert!(
        matches!(ended, Err(MeshError::NotRunning(_))),
        "expected NotRunning refusal, got {ended:?}"
    );

    // (b) Regular member waits on Partner; a deny rule hides Partner before Partner stops.
    // Wait MUST still end with NotRunning instead of hanging.
    let watcher = Arc::new(bus.register(spec("Watcher")).unwrap());
    let partner = bus.register(spec("Partner")).unwrap();
    watcher.begin_turn().unwrap();
    partner.begin_turn().unwrap();
    let wait_req = WaitRequest::for_member(partner.address().clone(), Duration::from_secs(60));
    let waiting = {
        let watcher = Arc::clone(&watcher);
        tokio::spawn(async move { watcher.wait(wait_req).await })
    };
    while bus.member(watcher.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    adopt(
        3,
        2,
        vec![NumberedRule {
            id: 3,
            rule: PolicyRule::deny(
                SubjectPattern::Member(watcher.address().clone()),
                TargetPattern::Exact(Target::Member(partner.address().clone())),
                MeshCap::DISCOVER,
            ),
        }],
    );
    drop(partner);

    let ended = timeout(Duration::from_secs(5), waiting)
        .await
        .expect("watcher wait hung after deny hid target")
        .unwrap();
    assert!(
        matches!(ended, Err(MeshError::NotRunning(_))),
        "expected NotRunning refusal, got {ended:?}"
    );

    // (c) Wait cycle through a hidden member (`Alpha -> Beta -> Secret -> Alpha` where `Alpha` is
    // denied DISCOVER on `Secret` and has the lowest address) must refuse `Alpha` and sanitize
    // `Secret` to "a hidden member", both locally via `end_hanging_waits` and via `refuse_wait`.
    let alpha = Arc::new(bus.register(spec("Alpha")).unwrap());
    let beta = Arc::new(bus.register(spec("Beta")).unwrap());
    let secret = Arc::new(bus.register(spec("Secret")).unwrap());
    let trigger = bus.register(spec("Trigger")).unwrap();
    for member in [alpha.as_ref(), beta.as_ref(), secret.as_ref(), &trigger] {
        member.begin_turn().unwrap();
    }
    adopt(
        4,
        2,
        vec![NumberedRule {
            id: 4,
            rule: PolicyRule::deny(
                SubjectPattern::Member(alpha.address().clone()),
                TargetPattern::Exact(Target::Member(secret.address().clone())),
                MeshCap::DISCOVER,
            ),
        }],
    );
    // Beta waits on Secret, Secret waits on Alpha; Alpha cannot discover Secret so shown_to masks
    // Beta's wait edge as Independent and admits Alpha waiting on Beta, forming the hidden cycle.
    let wait_beta = {
        let beta = Arc::clone(&beta);
        let req = WaitRequest::for_member(secret.address().clone(), Duration::from_secs(60));
        tokio::spawn(async move { beta.wait(req).await })
    };
    while bus.member(beta.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    let wait_secret = {
        let secret = Arc::clone(&secret);
        let req = WaitRequest::for_member(alpha.address().clone(), Duration::from_secs(60));
        tokio::spawn(async move { secret.wait(req).await })
    };
    while bus.member(secret.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    let wait_alpha = {
        let alpha = Arc::clone(&alpha);
        let req = WaitRequest::for_member(beta.address().clone(), Duration::from_secs(60));
        tokio::spawn(async move { alpha.wait(req).await })
    };
    while bus.member(alpha.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    // Dropping Trigger invokes end_hanging_waits locally, which detects Alpha -> Beta -> Secret -> Alpha.
    drop(trigger);

    let ended = timeout(Duration::from_secs(5), wait_alpha)
        .await
        .expect("hidden cycle wait hung")
        .unwrap();
    let Err(MeshError::WaitCycle(cycle)) = ended else {
        panic!("expected sanitized WaitCycle, got {ended:?}");
    };
    assert!(
        cycle.cycle.iter().any(|entry| entry == "a hidden member"),
        "hidden cycle entry was not sanitized: {cycle:?}"
    );
    assert!(
        cycle.cycle.iter().all(|entry| !entry.contains("Secret")),
        "hidden member leaked in cycle error: {cycle:?}"
    );
    wait_beta.abort();
    wait_secret.abort();

    // (d) ChannelBus::refuse_wait also sanitizes hidden cycle entries for regular members
    // (credential == None) denied DISCOVER.
    let helper = bus.register(spec("Helper")).unwrap();
    helper.begin_turn().unwrap();
    let req = WaitRequest::for_member(helper.address().clone(), Duration::from_secs(60));
    let waiting = {
        let alpha = Arc::clone(&alpha);
        tokio::spawn(async move { alpha.wait(req).await })
    };
    while bus.member(alpha.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    let updated_at_ms = bus.member(alpha.id()).unwrap().updated_at_ms;
    bus.refuse_wait(
        alpha.id(),
        updated_at_ms,
        WaitRefusal::Cycle(vec![
            CycleEntry::Member(alpha.address().clone()),
            CycleEntry::Member(secret.address().clone()),
            CycleEntry::Member(alpha.address().clone()),
        ]),
    );
    let ended = timeout(Duration::from_secs(5), waiting)
        .await
        .expect("refuse_wait did not end wait")
        .unwrap();
    let Err(MeshError::WaitCycle(cycle)) = ended else {
        panic!("expected sanitized WaitCycle from refuse_wait, got {ended:?}");
    };
    assert_eq!(
        cycle.cycle,
        vec![
            alpha.address().to_string(),
            "a hidden member".to_owned(),
            alpha.address().to_string(),
        ]
    );
}
