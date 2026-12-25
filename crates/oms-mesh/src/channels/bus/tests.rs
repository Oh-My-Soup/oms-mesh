//! Behavior-named unit tests for [`ChannelBus`] rooms, mentions, waits, and credential renewals.

use std::{future::ready, path::Path};

use oms_sdk::FixedClock;
use rusqlite::Connection;
use tempfile::TempDir;

use super::*;
use crate::{
    channels::{MemberEvent, MessageId, SteerNote},
    identity::MeshIdentity,
    roster::{ChannelRecord, MemberState},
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

    // (c) Local wait cycle through a hidden member (`Alpha -> Beta -> Secret -> Alpha` where
    // `Alpha` is denied DISCOVER on `Secret`) must be refused immediately by `begin_wait` with
    // `Secret` sanitized to "a hidden member" (without deadlocking or waiting for an unrelated
    // member to stop), and a hidden cycle formed later via `apply_roster` must also be refused
    // with sanitized output by `end_hanging_waits`.
    let alpha = Arc::new(bus.register(spec("Alpha")).unwrap());
    let beta = Arc::new(bus.register(spec("Beta")).unwrap());
    let secret = Arc::new(bus.register(spec("Secret")).unwrap());
    for member in [alpha.as_ref(), beta.as_ref(), secret.as_ref()] {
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
    // Beta waits on Secret, Secret waits on Alpha; Alpha cannot discover Secret, yet `begin_wait`
    // must still detect the local hidden cycle immediately and sanitize `Secret`.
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
    let ended = timeout(
        Duration::from_secs(5),
        alpha.wait(WaitRequest::for_member(
            beta.address().clone(),
            Duration::from_secs(60),
        )),
    )
    .await
    .expect("local hidden cycle wait deadlocked instead of failing immediately");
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
    drop((beta, secret));

    // Also verify `end_hanging_waits` sanitizes a hidden cycle completed later via `apply_roster`.
    // Pick a remote node ID greater than `desktop` so `Alpha` is the lowest address in the cycle
    // and `desktop`'s `end_hanging_waits` is the node responsible for refusing it.
    let remote_peer = (2_u8..=u8::MAX)
        .map(|seed| MeshIdentity::from_secret_bytes(&[seed; 32]))
        .find(|candidate| candidate.node_id() > desktop.node_id())
        .unwrap();
    let remote_secret_addr =
        MemberAddress::new(remote_peer.node_id(), "RemoteSecret".parse().unwrap());
    adopt(
        5,
        2,
        vec![NumberedRule {
            id: 5,
            rule: PolicyRule::deny(
                SubjectPattern::Member(alpha.address().clone()),
                TargetPattern::Exact(Target::Member(remote_secret_addr.clone())),
                MeshCap::DISCOVER,
            ),
        }],
    );
    let lab_cert = crate::token::NodeCertificate::issue(
        remote_peer.node_id(),
        "remote".parse().unwrap(),
        &control_plane,
    );
    let remote_record =
        |state: MemberState, waiting_for: Option<crate::roster::WaitTarget>| MemberRecord {
            member_id: remote_secret_addr.member.clone(),
            node_id: remote_secret_addr.node,
            role: Label::default(),
            model: None,
            state,
            channels: BTreeSet::new(),
            capabilities: MeshCap::worker(),
            waiting_for,
            spawned_by: None,
            updated_at_ms: 1,
        };
    bus.apply_roster(crate::protocol::RosterSync {
        node: lab_cert.clone(),
        session: 1,
        complete: true,
        members: vec![remote_record(MemberState::Working, None)],
        removed: Vec::new(),
        left: false,
    })
    .unwrap();
    let bridge = Arc::new(bus.register(spec("Bridge")).unwrap());
    bridge.begin_turn().unwrap();
    let wait_bridge = {
        let bridge = Arc::clone(&bridge);
        let req = WaitRequest::for_member(remote_secret_addr.clone(), Duration::from_secs(60));
        tokio::spawn(async move { bridge.wait(req).await })
    };
    while bus.member(bridge.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    let wait_alpha = {
        let alpha = Arc::clone(&alpha);
        let req = WaitRequest::for_member(bridge.address().clone(), Duration::from_secs(60));
        tokio::spawn(async move { alpha.wait(req).await })
    };
    while bus.member(alpha.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    bus.apply_roster(crate::protocol::RosterSync {
        node: lab_cert,
        session: 1,
        complete: true,
        members: vec![remote_record(
            MemberState::Waiting,
            Some(crate::roster::WaitTarget::Member(alpha.address().clone())),
        )],
        removed: Vec::new(),
        left: false,
    })
    .unwrap();
    let ended = timeout(Duration::from_secs(5), wait_alpha)
        .await
        .expect("roster-completed hidden cycle hung")
        .unwrap();
    let Err(MeshError::WaitCycle(cycle)) = ended else {
        panic!("expected sanitized WaitCycle from end_hanging_waits, got {ended:?}");
    };
    assert!(
        cycle.cycle.iter().any(|entry| entry == "a hidden member"),
        "hidden cycle entry was not sanitized: {cycle:?}"
    );
    assert!(
        cycle
            .cycle
            .iter()
            .all(|entry| !entry.contains("RemoteSecret")),
        "hidden remote member leaked in cycle error: {cycle:?}"
    );
    wait_bridge.abort();
    drop(bridge);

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
            CycleEntry::Member(remote_secret_addr),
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

#[tokio::test]
async fn local_worker_registration_refuses_ended_or_reused_spawner_generations() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::policy::{
        NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
        TargetPattern,
    };

    struct CountingHost {
        started: Arc<AtomicUsize>,
        handles: Mutex<Vec<MemberHandle>>,
    }

    #[async_trait]
    impl WorkerHost for CountingHost {
        async fn start(&self, worker: MemberHandle) -> Result<(), MeshError> {
            self.started.fetch_add(1, Ordering::SeqCst);
            lock(&self.handles).push(worker);
            Ok(())
        }
    }

    let started = Arc::new(AtomicUsize::new(0));
    let host = Arc::new(CountingHost {
        started: Arc::clone(&started),
        handles: Mutex::new(Vec::new()),
    });
    let bus = ChannelBus::open(BusConfig {
        node: node(1),
        session: 1,
        clock: Arc::new(FixedClock::new(1_800_000_000_000)),
        transcript: None,
        host: Some(host),
    })
    .await
    .unwrap();

    let control_plane = MeshIdentity::from_secret_bytes(&[14; 32]);
    let secret_channel: ChannelName = "#secret".parse().unwrap();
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
                    SubjectPattern::Member(MemberAddress::new(node(1), "Muted".parse().unwrap())),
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

    // 1. Denied spawner `Muted` ends before `start_worker` registers its child on `#secret`:
    // registration must fail NotRunning instead of dropping ancestry and bypassing `may_use`.
    let muted = bus.register(spec("Muted")).unwrap();
    let muted_key = muted.key().clone();
    let muted_addr = muted.address().clone();
    drop(muted);
    let child_spec = MemberSpec {
        channels: BTreeSet::from([secret_channel]),
        spawned_by: Some(muted_addr),
        ..spec("DeniedChild")
    };
    let err = bus
        .start_worker(child_spec, Some(&muted_key))
        .await
        .unwrap_err();
    assert!(
        matches!(err, MeshError::NotRunning(_)),
        "ended denied spawner should fail NotRunning, got {err:?}"
    );
    assert!(bus.member(&"DeniedChild".parse().unwrap()).is_err());
    assert_eq!(started.load(Ordering::SeqCst), 0);

    // 2. Remote-owned guest `Visitor` ends and a fresh local `Visitor` generation reuses its name:
    // `start_worker` with the old generation key must still fail NotRunning and never attach the
    // new generation's ancestry.
    let remote_lead = MemberAddress::new(node(2), "Lead".parse().unwrap());
    let old_visitor = bus
        .register(MemberSpec {
            spawned_by: Some(remote_lead.clone()),
            ..spec("Visitor")
        })
        .unwrap();
    let old_key = old_visitor.key().clone();
    let visitor_addr = old_visitor.address().clone();
    drop(old_visitor);
    let fresh_visitor = bus.register(spec("Visitor")).unwrap();

    let err = bus
        .start_worker(
            MemberSpec {
                spawned_by: Some(visitor_addr.clone()),
                ..spec("StaleChild")
            },
            Some(&old_key),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, MeshError::NotRunning(_)),
        "reused spawner name should reject old generation key, got {err:?}"
    );
    assert!(bus.member(&"StaleChild".parse().unwrap()).is_err());
    assert_eq!(started.load(Ordering::SeqCst), 0);

    // Control: a live remote-owned guest generation registers cleanly and preserves ancestry.
    drop(fresh_visitor);
    let live_visitor = bus
        .register(MemberSpec {
            spawned_by: Some(remote_lead.clone()),
            ..spec("Visitor")
        })
        .unwrap();
    bus.start_worker(
        MemberSpec {
            spawned_by: Some(visitor_addr),
            ..spec("LiveChild")
        },
        Some(live_visitor.key()),
    )
    .await
    .unwrap();
    assert_eq!(started.load(Ordering::SeqCst), 1);
    let live_child_id: MemberId = "LiveChild".parse().unwrap();
    bus.receive_steer(
        &live_child_id,
        SteerNote {
            from: remote_lead.clone(),
            note: "remote ancestry intact".parse().unwrap(),
        },
        remote_lead.node,
    )
    .unwrap();
}

#[tokio::test]
async fn wait_awaits_credential_renewal_on_stale_credential_and_returns_ready_messages_immediately()
{
    use crate::{
        channels::MemberCredential,
        policy::{
            NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
            TargetPattern,
        },
        token::{Attenuation, MeshToken, RootGrant},
    };

    let control_plane = MeshIdentity::from_secret_bytes(&[15; 32]);
    let desktop = MeshIdentity::from_secret_bytes(&[1; 32]);
    let lab = MeshIdentity::from_secret_bytes(&[2; 32]);
    let bus = open(None).await;

    let policy = Arc::new(Mutex::new(PolicyView::new(control_plane.public_key())));
    let adopt = |revision: u64, policy_epoch: u64| {
        let snapshot = PolicySnapshot {
            revision,
            policy_epoch,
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
                        TargetPattern::members_of(desktop.node_id()),
                        MeshCap::worker(),
                    ),
                },
            ],
            revocations: Vec::new(),
        };
        lock(&policy)
            .adopt(&SignedPolicy::sign(snapshot, &control_plane))
            .unwrap();
    };
    adopt(1, 1);
    bus.set_policy(Arc::clone(&policy));

    let guest_token_for = |epoch: u64| {
        let lab_root = MeshToken::issue(
            RootGrant {
                issuer: control_plane.node_id(),
                subject: lab.node_id(),
                name: "lab".parse().unwrap(),
                caps: MeshCap::ALL,
                scope: vec![TargetPattern::Any],
                not_before_ms: 0,
                not_after_ms: u64::MAX,
                policy_epoch: epoch,
                revocation_epoch: 1,
                max_hops: 4,
            },
            &control_plane,
        );
        lab_root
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
            .unwrap()
    };

    let visitor = Arc::new(
        bus.register(MemberSpec {
            credential: Some(MemberCredential {
                token: guest_token_for(1),
                identity: None,
            }),
            ..spec("Visitor")
        })
        .unwrap(),
    );
    let peer = Arc::new(bus.register(spec("Peer")).unwrap());
    visitor.begin_turn().unwrap();
    peer.begin_turn().unwrap();

    // Policy epoch bumps to 2: Visitor's credential is now StaleCredential.
    adopt(2, 2);

    // 1. A matching message already in the mailbox is returned immediately despite StaleCredential.
    peer.send(OutgoingMessage::new(
        Recipient::Member(visitor.address().clone().into()),
        "already here".parse().unwrap(),
    ))
    .await
    .unwrap();
    let ready_msg = timeout(
        Duration::from_secs(2),
        visitor.wait(WaitRequest::for_anyone(Duration::from_secs(5))),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(ready_msg.body.as_str(), "already here");

    // 2. `for_member(local_peer)` on a standalone bus (`!knows_other_nodes()`) awaits
    // `credential_renewed` instead of immediately failing NotFound.
    let wait_member = {
        let visitor = Arc::clone(&visitor);
        let req = WaitRequest::for_member(peer.address().clone(), Duration::from_secs(5));
        tokio::spawn(async move { visitor.wait(req).await })
    };
    sleep(Duration::from_millis(30)).await;
    assert!(!wait_member.is_finished(), "wait failed before renewal");
    bus.renew_credential(visitor.id(), None, guest_token_for(2))
        .unwrap();
    while bus.member(visitor.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    peer.send(OutgoingMessage::new(
        Recipient::Member(visitor.address().clone().into()),
        "after renewal".parse().unwrap(),
    ))
    .await
    .unwrap();
    let got = timeout(Duration::from_secs(5), wait_member)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got.body.as_str(), "after renewal");

    // 3. `for_anyone` also awaits `credential_renewed` instead of immediately failing
    // NoRunnablePeer when `!knows_other_nodes()`.
    adopt(3, 3);
    let wait_anyone = {
        let visitor = Arc::clone(&visitor);
        let req = WaitRequest::for_anyone(Duration::from_secs(5));
        tokio::spawn(async move { visitor.wait(req).await })
    };
    sleep(Duration::from_millis(30)).await;
    assert!(
        !wait_anyone.is_finished(),
        "wait_anyone failed before renewal"
    );
    bus.renew_credential(visitor.id(), None, guest_token_for(3))
        .unwrap();
    while bus.member(visitor.id()).unwrap().state != MemberState::Waiting {
        sleep(Duration::from_millis(5)).await;
    }
    peer.send(OutgoingMessage::new(
        Recipient::Member(visitor.address().clone().into()),
        "anyone after renewal".parse().unwrap(),
    ))
    .await
    .unwrap();
    let got = timeout(Duration::from_secs(5), wait_anyone)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got.body.as_str(), "anyone after renewal");

    // 4. If no renewal ever arrives, the wait is bounded by the wait timeout and fails
    // StaleCredential.
    adopt(4, 4);
    let err = timeout(
        Duration::from_secs(2),
        visitor.wait(WaitRequest::for_anyone(Duration::from_millis(80))),
    )
    .await
    .expect("stale wait exceeded its timeout")
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StaleCredential, "{err}");
}

#[tokio::test]
async fn renew_credential_only_propagates_to_the_target_and_its_live_local_descendants() {
    use crate::{
        channels::MemberCredential,
        policy::{
            NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
            TargetPattern,
        },
        token::{Attenuation, MeshToken, RootGrant},
    };

    let control_plane = MeshIdentity::from_secret_bytes(&[16; 32]);
    let desktop = MeshIdentity::from_secret_bytes(&[1; 32]);
    let lab = MeshIdentity::from_secret_bytes(&[2; 32]);
    let bus = open(None).await;

    let policy = Arc::new(Mutex::new(PolicyView::new(control_plane.public_key())));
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
                    TargetPattern::members_of(desktop.node_id()),
                    MeshCap::worker(),
                ),
            },
        ],
        revocations: Vec::new(),
    };
    lock(&policy)
        .adopt(&SignedPolicy::sign(snapshot, &control_plane))
        .unwrap();
    bus.set_policy(Arc::clone(&policy));

    let guest_token_for = |epoch: u64| {
        let lab_root = MeshToken::issue(
            RootGrant {
                issuer: control_plane.node_id(),
                subject: lab.node_id(),
                name: "lab".parse().unwrap(),
                caps: MeshCap::ALL,
                scope: vec![TargetPattern::Any],
                not_before_ms: 0,
                not_after_ms: u64::MAX,
                policy_epoch: epoch,
                revocation_epoch: 1,
                max_hops: 4,
            },
            &control_plane,
        );
        lab_root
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
            .unwrap()
    };

    let epoch_one = guest_token_for(1);
    let epoch_two = guest_token_for(2);
    assert_eq!(epoch_one, guest_token_for(1));
    let remote_lead = MemberAddress::new(lab.node_id(), "Lead".parse().unwrap());

    let register_guest = |name: &str, spawned_by: MemberAddress, token: &MeshToken| {
        bus.register(MemberSpec {
            spawned_by: Some(spawned_by),
            credential: Some(MemberCredential {
                token: token.clone(),
                identity: None,
            }),
            ..spec(name)
        })
        .unwrap()
    };

    // Two identical siblings WorkerA and WorkerB (same byte-equal token), plus local descendants.
    let alpha = register_guest("WorkerA", remote_lead.clone(), &epoch_one);
    let alpha_child = register_guest("WorkerAChild", alpha.address().clone(), &epoch_one);
    let alpha_grandchild = register_guest(
        "WorkerAGrandchild",
        alpha_child.address().clone(),
        &epoch_one,
    );
    // Ending the intermediate child must not sever WorkerA's live controller link to grandchild.
    drop(alpha_child);

    let beta = register_guest("WorkerB", remote_lead.clone(), &epoch_one);
    let beta_child = register_guest("WorkerBChild", beta.address().clone(), &epoch_one);

    // Visitor (first generation) spawns OrphanChild, then ends and is replaced by Visitor (second
    // generation) holding the exact same token.
    let visitor_one = register_guest("Visitor", remote_lead.clone(), &epoch_one);
    let orphan_child = register_guest("OrphanChild", visitor_one.address().clone(), &epoch_one);
    drop(visitor_one);
    let visitor_two = register_guest("Visitor", remote_lead, &epoch_one);
    let visitor_two_child =
        register_guest("VisitorTwoChild", visitor_two.address().clone(), &epoch_one);

    // 1. Renewing WorkerA propagates ONLY to WorkerA and its live descendant WorkerAGrandchild —
    // never to sibling WorkerB, WorkerBChild, Visitor, VisitorTwoChild, or OrphanChild.
    let renewed_alpha = bus
        .renew_credential(alpha.id(), None, epoch_two.clone())
        .unwrap();
    assert_eq!(
        renewed_alpha.len(),
        2,
        "unexpected renewed set: {renewed_alpha:?}"
    );
    assert!(renewed_alpha.contains(alpha.key()));
    assert!(renewed_alpha.contains(alpha_grandchild.key()));
    assert_eq!(bus.credential(alpha.id()).unwrap().token, epoch_two);
    assert_eq!(
        bus.credential(alpha_grandchild.id()).unwrap().token,
        epoch_two
    );
    for untouched in [
        beta.id(),
        beta_child.id(),
        visitor_two.id(),
        visitor_two_child.id(),
        orphan_child.id(),
    ] {
        assert_eq!(
            bus.credential(untouched).unwrap().token,
            epoch_one,
            "renewing WorkerA unexpectedly updated `{untouched}`"
        );
    }

    // 2. Renewing Visitor (second generation) propagates ONLY to Visitor (second generation) and
    // its own live child VisitorTwoChild — never to dead first generation's OrphanChild or WorkerB.
    let renewed_visitor = bus
        .renew_credential(visitor_two.id(), None, epoch_two.clone())
        .unwrap();
    assert_eq!(
        renewed_visitor.len(),
        2,
        "unexpected renewed set: {renewed_visitor:?}"
    );
    assert!(renewed_visitor.contains(visitor_two.key()));
    assert!(renewed_visitor.contains(visitor_two_child.key()));
    assert_eq!(bus.credential(visitor_two.id()).unwrap().token, epoch_two);
    assert_eq!(
        bus.credential(visitor_two_child.id()).unwrap().token,
        epoch_two
    );
    for untouched in [orphan_child.id(), beta.id(), beta_child.id()] {
        assert_eq!(
            bus.credential(untouched).unwrap().token,
            epoch_one,
            "renewing Visitor (second generation) unexpectedly updated `{untouched}`"
        );
    }
}

#[tokio::test]
async fn renew_credential_rejects_dropped_delegators_agents_participants_or_widened_rights() {
    use crate::{
        channels::MemberCredential,
        policy::{
            NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
            TargetPattern,
        },
        token::{Attenuation, MeshToken, RootGrant},
    };

    let control_plane = MeshIdentity::from_secret_bytes(&[17; 32]);
    let desktop = MeshIdentity::from_secret_bytes(&[1; 32]);
    let lab = MeshIdentity::from_secret_bytes(&[2; 32]);
    let middle = MeshIdentity::from_secret_bytes(&[3; 32]);
    let courier = MeshIdentity::from_secret_bytes(&[4; 32]);
    let bus = open(None).await;

    let policy = Arc::new(Mutex::new(PolicyView::new(control_plane.public_key())));
    let snapshot = PolicySnapshot {
        revision: 1,
        policy_epoch: 1,
        revocation_epoch: 1,
        rules: vec![NumberedRule {
            id: 1,
            rule: PolicyRule::allow(SubjectPattern::Any, TargetPattern::Any, MeshCap::ALL),
        }],
        revocations: Vec::new(),
    };
    lock(&policy)
        .adopt(&SignedPolicy::sign(snapshot, &control_plane))
        .unwrap();
    bus.set_policy(Arc::clone(&policy));

    let root = |epoch: u64| {
        MeshToken::issue(
            RootGrant {
                issuer: control_plane.node_id(),
                subject: lab.node_id(),
                name: "lab".parse().unwrap(),
                caps: MeshCap::ALL,
                scope: vec![TargetPattern::Any],
                not_before_ms: 0,
                not_after_ms: u64::MAX,
                policy_epoch: epoch,
                revocation_epoch: 1,
                max_hops: 4,
            },
            &control_plane,
        )
    };
    let narrow_scope = vec![
        "#main".parse::<TargetPattern>().unwrap(),
        TargetPattern::members_of(desktop.node_id()),
    ];
    let muted_starter = MemberAddress::new(lab.node_id(), "Muted".parse().unwrap());
    let lead_starter = MemberAddress::new(lab.node_id(), "Lead".parse().unwrap());

    let initial = root(1)
        .attenuate_as(
            &lab,
            vec!["Muted".parse().unwrap()],
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::worker(),
                scope: narrow_scope.clone(),
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    let worker = bus
        .register(MemberSpec {
            spawned_by: Some(muted_starter.clone()),
            credential: Some(MemberCredential {
                token: initial.clone(),
                identity: None,
            }),
            ..spec("Worker")
        })
        .unwrap();

    // 1. Wrong expected starter on the same node fails NotItsWorker.
    let valid_epoch_two = root(2)
        .attenuate_as(
            &lab,
            vec!["muted".parse().unwrap(), "Child".parse().unwrap()],
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::SEND_A2A,
                scope: vec!["#main".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    assert!(matches!(
        bus.renew_credential(worker.id(), Some(&lead_starter), valid_epoch_two.clone()),
        Err(MeshError::NotItsWorker { .. })
    ));

    // 2. Dropping a delegator, widening caps, or widening scope is rejected.
    let dropped_delegator = root(2)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::worker(),
                scope: narrow_scope.clone(),
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    let widened_caps = root(2)
        .attenuate_as(
            &lab,
            vec!["Muted".parse().unwrap()],
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::worker() | MeshCap::SPAWN_WORKER,
                scope: narrow_scope.clone(),
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    let widened_scope = root(2)
        .attenuate_as(
            &lab,
            vec!["Muted".parse().unwrap()],
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::worker(),
                scope: vec!["#main".parse().unwrap(), "#ops".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    for bad in [dropped_delegator, widened_caps, widened_scope] {
        assert!(
            matches!(
                bus.renew_credential(worker.id(), Some(&muted_starter), bad),
                Err(MeshError::Invalid { .. })
            ),
            "expected widening or delegator-dropping renewal to fail"
        );
        assert_eq!(bus.credential(worker.id()).unwrap().token, initial);
    }

    // Valid non-widening renewal preserving delegator (case-insensitively) succeeds.
    bus.renew_credential(worker.id(), Some(&muted_starter), valid_epoch_two.clone())
        .unwrap();
    assert_eq!(bus.credential(worker.id()).unwrap().token, valid_epoch_two);

    // 3. Dropping (signer, agent) or changing bound agent is rejected.
    let agent_chain = root(1)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            Attenuation {
                delegate: courier.node_id(),
                agent: Some("Courier".parse().unwrap()),
                caps: MeshCap::SEND_A2A,
                scope: vec!["#main".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap()
        .attenuate(
            &courier,
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::SEND_A2A,
                scope: vec!["#main".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    let agent_child = bus
        .register(MemberSpec {
            credential: Some(MemberCredential {
                token: agent_chain.clone(),
                identity: None,
            }),
            ..spec("AgentChild")
        })
        .unwrap();
    let dropped_agent = root(2)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            Attenuation {
                delegate: courier.node_id(),
                agent: None,
                caps: MeshCap::SEND_A2A,
                scope: vec!["#main".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap()
        .attenuate(
            &courier,
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::SEND_A2A,
                scope: vec!["#main".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    let swapped_agent = root(2)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            Attenuation {
                delegate: courier.node_id(),
                agent: Some("Other".parse().unwrap()),
                caps: MeshCap::SEND_A2A,
                scope: vec!["#main".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap()
        .attenuate(
            &courier,
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::SEND_A2A,
                scope: vec!["#main".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    for bad in [dropped_agent, swapped_agent] {
        assert!(matches!(
            bus.renew_credential(agent_child.id(), None, bad),
            Err(MeshError::Invalid { .. })
        ));
        assert_eq!(bus.credential(agent_child.id()).unwrap().token, agent_chain);
    }

    // 4. Dropping an intermediate delegate participant is rejected; keeping it succeeds.
    let relay_chain = |epoch: u64| {
        root(epoch)
            .attenuate_as(
                &lab,
                vec!["Lead".parse().unwrap()],
                Attenuation {
                    delegate: middle.node_id(),
                    agent: None,
                    caps: MeshCap::SEND_A2A,
                    scope: vec!["#main".parse().unwrap()],
                    not_after_ms: u64::MAX,
                },
            )
            .unwrap()
            .attenuate(
                &middle,
                Attenuation {
                    delegate: desktop.node_id(),
                    agent: None,
                    caps: MeshCap::SEND_A2A,
                    scope: vec!["#main".parse().unwrap()],
                    not_after_ms: u64::MAX,
                },
            )
            .unwrap()
    };
    let relay_child = bus
        .register(MemberSpec {
            credential: Some(MemberCredential {
                token: relay_chain(1),
                identity: None,
            }),
            ..spec("RelayChild")
        })
        .unwrap();
    let skipped_middle = root(2)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            Attenuation {
                delegate: desktop.node_id(),
                agent: None,
                caps: MeshCap::SEND_A2A,
                scope: vec!["#main".parse().unwrap()],
                not_after_ms: u64::MAX,
            },
        )
        .unwrap();
    assert!(matches!(
        bus.renew_credential(relay_child.id(), None, skipped_middle),
        Err(MeshError::Invalid { .. })
    ));
    let valid_relay = relay_chain(2);
    bus.renew_credential(relay_child.id(), None, valid_relay.clone())
        .unwrap();
    assert_eq!(bus.credential(relay_child.id()).unwrap().token, valid_relay);
}

#[tokio::test]
async fn renew_credential_rejects_larger_max_hops_even_with_self_hop_padding() {
    use crate::{
        channels::MemberCredential,
        policy::{
            NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
            TargetPattern,
        },
        token::{Attenuation, MeshToken, RootGrant},
    };

    let control_plane = MeshIdentity::from_secret_bytes(&[18; 32]);
    let desktop = MeshIdentity::from_secret_bytes(&[1; 32]);
    let lab = MeshIdentity::from_secret_bytes(&[2; 32]);
    let bus = open(None).await;

    let policy = Arc::new(Mutex::new(PolicyView::new(control_plane.public_key())));
    let snapshot = PolicySnapshot {
        revision: 1,
        policy_epoch: 1,
        revocation_epoch: 1,
        rules: vec![NumberedRule {
            id: 1,
            rule: PolicyRule::allow(SubjectPattern::Any, TargetPattern::Any, MeshCap::ALL),
        }],
        revocations: Vec::new(),
    };
    lock(&policy)
        .adopt(&SignedPolicy::sign(snapshot, &control_plane))
        .unwrap();
    bus.set_policy(Arc::clone(&policy));

    let root = |epoch: u64, max_hops: usize| {
        MeshToken::issue(
            RootGrant {
                issuer: control_plane.node_id(),
                subject: lab.node_id(),
                name: "lab".parse().unwrap(),
                caps: MeshCap::ALL,
                scope: vec![TargetPattern::Any],
                not_before_ms: 0,
                not_after_ms: u64::MAX,
                policy_epoch: epoch,
                revocation_epoch: 1,
                max_hops,
            },
            &control_plane,
        )
    };
    let delegate_to = |target: NodeId| Attenuation {
        delegate: target,
        agent: None,
        caps: MeshCap::SEND_A2A,
        scope: vec!["#main".parse().unwrap()],
        not_after_ms: u64::MAX,
    };
    let starter = MemberAddress::new(lab.node_id(), "Lead".parse().unwrap());

    // Initial credential: max_hops = 2, 1 counted hop (lab -> desktop) => remaining budget = 1.
    let initial = root(1, 2)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(desktop.node_id()),
        )
        .unwrap();
    let worker = bus
        .register(MemberSpec {
            spawned_by: Some(starter.clone()),
            credential: Some(MemberCredential {
                token: initial.clone(),
                identity: None,
            }),
            ..spec("BudgetWorker")
        })
        .unwrap();

    // 1. Increasing root.max_hops (2 -> 3) with the same counted hop widens remaining budget
    // (1 -> 2) and must be rejected.
    let larger_max_hops = root(2, 3)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(desktop.node_id()),
        )
        .unwrap();
    assert!(matches!(
        bus.renew_credential(worker.id(), Some(&starter), larger_max_hops),
        Err(MeshError::Invalid { .. })
    ));
    assert_eq!(bus.credential(worker.id()).unwrap().token, initial);

    // 2. Padding the chain with a pure same-principal self-hop (signer == delegate, agent = None)
    // does not consume oms-mesh-kernel's max_hops, so max_hops = 3 still widens remaining budget
    // (1 -> 2) and must be rejected.
    let self_hop_padded = root(2, 3)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(lab.node_id()),
        )
        .unwrap()
        .attenuate(&lab, delegate_to(desktop.node_id()))
        .unwrap();
    assert!(matches!(
        bus.renew_credential(worker.id(), Some(&starter), self_hop_padded),
        Err(MeshError::Invalid { .. })
    ));
    assert_eq!(bus.credential(worker.id()).unwrap().token, initial);

    // 3. Keeping remaining budget equal (1 <= 1) with a pure self-hop succeeds.
    let same_budget_with_self_hop = root(2, 2)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(lab.node_id()),
        )
        .unwrap()
        .attenuate(&lab, delegate_to(desktop.node_id()))
        .unwrap();
    bus.renew_credential(
        worker.id(),
        Some(&starter),
        same_budget_with_self_hop.clone(),
    )
    .unwrap();
    assert_eq!(
        bus.credential(worker.id()).unwrap().token,
        same_budget_with_self_hop
    );

    // 4. Narrowing remaining budget (1 -> 0) succeeds, and subsequent re-widening (0 -> 1) fails.
    let zero_remaining = root(3, 1)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(desktop.node_id()),
        )
        .unwrap();
    bus.renew_credential(worker.id(), Some(&starter), zero_remaining.clone())
        .unwrap();
    assert_eq!(bus.credential(worker.id()).unwrap().token, zero_remaining);

    let rewidened = root(4, 2)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(desktop.node_id()),
        )
        .unwrap();
    assert!(matches!(
        bus.renew_credential(worker.id(), Some(&starter), rewidened),
        Err(MeshError::Invalid { .. })
    ));
    assert_eq!(bus.credential(worker.id()).unwrap().token, zero_remaining);

    // 5. Renewing at the same zero remaining budget (0 <= 0) succeeds.
    let zero_remaining_epoch_four = root(4, 1)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(desktop.node_id()),
        )
        .unwrap();
    bus.renew_credential(
        worker.id(),
        Some(&starter),
        zero_remaining_epoch_four.clone(),
    )
    .unwrap();
    assert_eq!(
        bus.credential(worker.id()).unwrap().token,
        zero_remaining_epoch_four
    );
}

#[tokio::test]
async fn renew_credential_rejects_compressed_equivalent_chain_with_fewer_counted_hops() {
    use crate::{
        channels::MemberCredential,
        policy::{
            NumberedRule, PolicyRule, PolicySnapshot, PolicyView, SignedPolicy, SubjectPattern,
            TargetPattern,
        },
        token::{Attenuation, MeshToken, RootGrant},
    };

    let control_plane = MeshIdentity::from_secret_bytes(&[19; 32]);
    let desktop = MeshIdentity::from_secret_bytes(&[1; 32]);
    let lab = MeshIdentity::from_secret_bytes(&[2; 32]);
    let middle = MeshIdentity::from_secret_bytes(&[3; 32]);
    let bus = open(None).await;

    let policy = Arc::new(Mutex::new(PolicyView::new(control_plane.public_key())));
    let snapshot = PolicySnapshot {
        revision: 1,
        policy_epoch: 1,
        revocation_epoch: 1,
        rules: vec![NumberedRule {
            id: 1,
            rule: PolicyRule::allow(SubjectPattern::Any, TargetPattern::Any, MeshCap::ALL),
        }],
        revocations: Vec::new(),
    };
    lock(&policy)
        .adopt(&SignedPolicy::sign(snapshot, &control_plane))
        .unwrap();
    bus.set_policy(Arc::clone(&policy));

    let root = |epoch: u64, max_hops: usize| {
        MeshToken::issue(
            RootGrant {
                issuer: control_plane.node_id(),
                subject: lab.node_id(),
                name: "lab".parse().unwrap(),
                caps: MeshCap::ALL,
                scope: vec![TargetPattern::Any],
                not_before_ms: 0,
                not_after_ms: u64::MAX,
                policy_epoch: epoch,
                revocation_epoch: 1,
                max_hops,
            },
            &control_plane,
        )
    };
    let delegate_to = |target: NodeId, agent: Option<&str>| Attenuation {
        delegate: target,
        agent: agent.map(|name| name.parse().unwrap()),
        caps: MeshCap::SEND_A2A,
        scope: vec!["#main".parse().unwrap()],
        not_after_ms: u64::MAX,
    };

    // 1. Cross-principal cycle compression: lab -> middle -> lab -> desktop (3 counted hops,
    // max_hops = 4 => remaining = 1) vs equivalent lab -> middle -> desktop (2 counted hops,
    // same participant set {lab, middle, desktop} and delegator (lab, Lead), max_hops = 4 =>
    // remaining = 2).
    let cycled = root(1, 4)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(middle.node_id(), None),
        )
        .unwrap()
        .attenuate(&middle, delegate_to(lab.node_id(), None))
        .unwrap()
        .attenuate(&lab, delegate_to(desktop.node_id(), None))
        .unwrap();
    let cycle_worker = bus
        .register(MemberSpec {
            credential: Some(MemberCredential {
                token: cycled.clone(),
                identity: None,
            }),
            ..spec("CycleWorker")
        })
        .unwrap();

    let compressed_cycle = root(2, 4)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(middle.node_id(), None),
        )
        .unwrap()
        .attenuate(&middle, delegate_to(desktop.node_id(), None))
        .unwrap();
    assert!(matches!(
        bus.renew_credential(cycle_worker.id(), None, compressed_cycle),
        Err(MeshError::Invalid { .. })
    ));
    assert_eq!(bus.credential(cycle_worker.id()).unwrap().token, cycled);

    // Compressing the chain while lowering max_hops proportionally (3 - 2 = 1 <= 4 - 3 = 1)
    // keeps remaining delegation authority non-widening and succeeds.
    let compressed_same_budget = root(2, 3)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(middle.node_id(), None),
        )
        .unwrap()
        .attenuate(&middle, delegate_to(desktop.node_id(), None))
        .unwrap();
    bus.renew_credential(cycle_worker.id(), None, compressed_same_budget.clone())
        .unwrap();
    assert_eq!(
        bus.credential(cycle_worker.id()).unwrap().token,
        compressed_same_budget
    );

    // 2. Agent-bound same-principal hop compression: repeated (lab -> lab, agent = Some("Bot"))
    // hops each count toward max_hops in oms-mesh-kernel. Compressing 2 such hops into 1 keeps
    // the exact same (signer, agent) and participant set while widening remaining budget (1 -> 2),
    // so it must be rejected.
    let agent_bound = root(1, 4)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(lab.node_id(), Some("Bot")),
        )
        .unwrap()
        .attenuate(&lab, delegate_to(lab.node_id(), Some("Bot")))
        .unwrap()
        .attenuate(&lab, delegate_to(desktop.node_id(), None))
        .unwrap();
    let agent_worker = bus
        .register(MemberSpec {
            credential: Some(MemberCredential {
                token: agent_bound.clone(),
                identity: None,
            }),
            ..spec("AgentBudgetWorker")
        })
        .unwrap();

    let compressed_agent = root(2, 4)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(lab.node_id(), Some("Bot")),
        )
        .unwrap()
        .attenuate(&lab, delegate_to(desktop.node_id(), None))
        .unwrap();
    assert!(matches!(
        bus.renew_credential(agent_worker.id(), None, compressed_agent),
        Err(MeshError::Invalid { .. })
    ));
    assert_eq!(
        bus.credential(agent_worker.id()).unwrap().token,
        agent_bound
    );

    // Matching remaining budget (3 - 2 = 1 <= 4 - 3 = 1) succeeds.
    let compressed_agent_same_budget = root(2, 3)
        .attenuate_as(
            &lab,
            vec!["Lead".parse().unwrap()],
            delegate_to(lab.node_id(), Some("Bot")),
        )
        .unwrap()
        .attenuate(&lab, delegate_to(desktop.node_id(), None))
        .unwrap();
    bus.renew_credential(
        agent_worker.id(),
        None,
        compressed_agent_same_budget.clone(),
    )
    .unwrap();
    assert_eq!(
        bus.credential(agent_worker.id()).unwrap().token,
        compressed_agent_same_budget
    );
}

#[tokio::test]
async fn register_rejects_ended_or_unknown_local_spawner() {
    let bus = open(None).await;

    let unknown_local = MemberAddress::new(bus.node(), "Ghost".parse().unwrap());
    let missing = bus.register(MemberSpec {
        spawned_by: Some(unknown_local),
        ..spec("OrphanOfGhost")
    });
    assert!(
        matches!(missing, Err(MeshError::NotFound { .. })),
        "expected NotFound for unknown local spawner, got {missing:?}"
    );

    let spawner = bus.register(spec("ShortLived")).unwrap();
    let spawner_addr = spawner.address().clone();
    drop(spawner);

    let ended = bus.register(MemberSpec {
        spawned_by: Some(spawner_addr),
        ..spec("OrphanOfEnded")
    });
    assert!(
        matches!(ended, Err(MeshError::NotRunning(_))),
        "expected NotRunning for ended local spawner, got {ended:?}"
    );

    // Remote spawners are not local members and must still register with remote controller ancestry.
    let remote_spawner = MemberAddress::new(
        MeshIdentity::from_secret_bytes(&[91; 32]).node_id(),
        "RemoteLead".parse().unwrap(),
    );
    let guest = bus
        .register(MemberSpec {
            spawned_by: Some(remote_spawner),
            ..spec("RemoteSpawnedWorker")
        })
        .expect("remote spawner should still be accepted");
    drop(guest);
}
