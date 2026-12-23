//! Meshes and workers for the tests.

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use oms_mesh::{
    access::MeshAccess,
    address::{ChannelName, MemberAddress, MemberId, Recipient},
    caps::MeshCap,
    channels::{
        ChannelBus, MemberEvent, MemberHandle, MemberSpec, OutgoingMessage, TurnOutcome, WakeTurn,
        WorkerHost,
    },
    control_plane::{ControlPlane, Grant, InviteOptions},
    error::MeshError,
    invite::Invite,
    joined::{JoinConfig, JoinedMesh},
    one::{MeshOne, MeshOneConfig},
    policy::{PolicyRule, SubjectPattern, TargetPattern},
    report::Report,
    roster::MemberState,
    transport::Endpoint,
};
use oms_sdk::Clock;
use tokio::time::{Instant, timeout};

/// Longest time for anything that should happen soon.
pub(crate) const SOON: Duration = Duration::from_secs(10);
/// How long to watch for something that must not happen.
pub(crate) const QUIET: Duration = Duration::from_millis(300);

/// Shows the time of Tokio, for tests that pause it and let hours pass in a moment.
pub(crate) struct PausedClock(Instant);

impl PausedClock {
    pub(crate) fn start() -> Self {
        Self(Instant::now())
    }
}

impl Clock for PausedClock {
    fn now_unix_ms(&self) -> u64 {
        1_800_000_000_000 + u64::try_from(self.0.elapsed().as_millis()).unwrap()
    }
}

/// Waits for something that has to happen soon.
pub(crate) async fn soon<T>(what: &str, future: impl Future<Output = T>) -> T {
    timeout(SOON, future)
        .await
        .unwrap_or_else(|_| panic!("{what} took too long"))
}

/// Waits until a condition holds.
pub(crate) async fn until(what: &str, condition: impl Fn() -> bool) {
    soon(what, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

pub(crate) fn id(name: &str) -> MemberId {
    name.parse().unwrap()
}

pub(crate) fn to(recipient: &str, text: &str) -> OutgoingMessage {
    OutgoingMessage::new(recipient.parse().unwrap(), text.parse().unwrap())
}

pub(crate) fn to_member(address: &MemberAddress, text: &str) -> OutgoingMessage {
    let recipient = Recipient::Member(address.clone().into());
    OutgoingMessage::new(recipient, text.parse().unwrap())
}

pub(crate) fn state_of(bus: &ChannelBus, member: &MemberAddress) -> Option<MemberState> {
    bus.members()
        .into_iter()
        .find(|record| record.address() == *member)
        .map(|record| record.state)
}

pub(crate) fn knows_channel(bus: &ChannelBus, name: &ChannelName) -> bool {
    bus.channels().iter().any(|channel| channel.name == *name)
}

/// A registered agent without a program behind it. The test does everything itself.
pub(crate) fn agent(bus: &ChannelBus, name: &str) -> MemberHandle {
    let spec = MemberSpec {
        capabilities: MeshCap::ALL,
        ..MemberSpec::worker(id(name), "agent".parse().unwrap())
    };
    bus.register(spec).unwrap()
}

/// The next turn that a message starts.
pub(crate) async fn next_turn(member: &MemberHandle) -> WakeTurn {
    match soon("a turn", member.next_event()).await {
        Some(MemberEvent::Wake(turn)) => turn,
        other => panic!("expected a turn, got {other:?}"),
    }
}

/// Checks that nothing starts a turn of a member for a while.
pub(crate) async fn stays_quiet(member: &MemberHandle) {
    if let Ok(event) = timeout(QUIET, member.next_event()).await {
        panic!("{} should not have been woken: {event:?}", member.id());
    }
}

pub(crate) fn bodies(turn: &WakeTurn) -> Vec<&str> {
    turn.messages
        .iter()
        .map(|message| message.body.as_str())
        .collect()
}

/// Runs workers that answer each turn with a function of its last message.
pub(crate) struct Scripted(pub(crate) fn(&str) -> TurnOutcome);

#[async_trait]
impl WorkerHost for Scripted {
    async fn start(&self, worker: MemberHandle) -> Result<(), MeshError> {
        let script = self.0;
        tokio::spawn(async move {
            while let Some(event) = worker.next_event().await {
                let outcome = match &event {
                    MemberEvent::Wake(turn) => script(bodies(turn).last().unwrap()),
                    MemberEvent::Steer(note) => script(note.note.as_str()),
                };
                worker.finish_turn(outcome).await;
            }
        });
        Ok(())
    }
}

/// Echoes in capitals.
pub(crate) fn shout() -> Arc<dyn WorkerHost> {
    Arc::new(Scripted(|text| TurnOutcome::Finished(text.to_uppercase())))
}

// --- Meshes ---

/// A mesh that other nodes can reach at a port on this machine.
pub(crate) async fn home() -> MeshOne {
    home_with(MeshOneConfig::in_memory()).await
}

pub(crate) async fn home_with(config: MeshOneConfig) -> MeshOne {
    MeshOne::start(MeshOneConfig {
        listen: vec![Endpoint::Tcp("127.0.0.1:0".into())],
        ..config
    })
    .await
    .unwrap()
}

pub(crate) fn control_plane(home: &MeshOne) -> &ControlPlane {
    home.server().control_plane().unwrap()
}

/// An invitation for a node with one grant for each pair of target and capabilities.
pub(crate) async fn invite(home: &MeshOne, name: &str, grants: &[(&str, MeshCap)]) -> Invite {
    let grants = grants
        .iter()
        .map(|(target, caps)| Grant {
            target: target.parse().unwrap(),
            caps: *caps,
        })
        .collect();
    let options = InviteOptions {
        name: Some(name.parse().unwrap()),
        grants,
        ..InviteOptions::default()
    };
    control_plane(home)
        .invite(home.node().node(), options)
        .await
        .unwrap()
}

pub(crate) fn join_config(home: &MeshOne, invite: Invite) -> JoinConfig {
    let address = home.endpoints()[0].clone();
    JoinConfig::new(MeshAccess::with_invite(address, invite))
}

/// Adds a node with these rights and waits until it is connected.
pub(crate) async fn join(home: &MeshOne, name: &str, grants: &[(&str, MeshCap)]) -> JoinedMesh {
    join_with(join_config(home, invite(home, name, grants).await)).await
}

pub(crate) async fn join_with(config: JoinConfig) -> JoinedMesh {
    let joined = JoinedMesh::start(config).await.unwrap();
    joined.node().connected(SOON).await.unwrap();
    joined
}

/// Adds a node that can see everybody and talk to everybody.
pub(crate) async fn join_as_peer(home: &MeshOne, name: &str) -> JoinedMesh {
    join(home, name, &[("*", MeshCap::worker())]).await
}

/// Everything that a node or a server reports, for tests that look for the reason of a failure.
#[derive(Clone, Default)]
pub(crate) struct Reports(Arc<Mutex<Vec<String>>>);

impl Reports {
    pub(crate) fn receiver(&self) -> Report {
        let list = Arc::clone(&self.0);
        Report::new(move |_, text| list.lock().unwrap().push(text))
    }

    pub(crate) fn contain(&self, what: &str) -> bool {
        let list = self.0.lock().unwrap();
        list.iter().any(|text| text.contains(what))
    }

    pub(crate) async fn mention(&self, what: &str) {
        until(what, || self.contain(what)).await;
    }
}

/// Sends a message and returns why it was not delivered. The own node can refuse it, or another one.
async fn try_to_send(member: &MemberHandle, message: &OutgoingMessage) -> Option<String> {
    match member.send(message.clone()).await {
        Ok(receipt) => receipt.undelivered(),
        Err(error) => Some(error.to_string()),
    }
}

/// Sends a message until the policy that every node has received allows it.
pub(crate) async fn send_when_allowed(member: &MemberHandle, message: OutgoingMessage) {
    soon("the new policy", async {
        while try_to_send(member, &message).await.is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// Sends a message until the policy refuses it, and returns the reason.
pub(crate) async fn refusal(member: &MemberHandle, message: OutgoingMessage) -> String {
    soon("the new policy", async {
        loop {
            if let Some(reason) = try_to_send(member, &message).await {
                return reason;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

/// Lets a node do something, or everybody if there is no node.
pub(crate) async fn allow(
    home: &MeshOne,
    subject: Option<&JoinedMesh>,
    target: &str,
    caps: MeshCap,
) -> u64 {
    let rule = PolicyRule::allow(subject_of(subject), pattern(target), caps);
    control_plane(home).add_rule(rule).await.unwrap()
}

pub(crate) async fn deny(
    home: &MeshOne,
    subject: Option<&JoinedMesh>,
    target: &str,
    caps: MeshCap,
) -> u64 {
    let rule = PolicyRule::deny(subject_of(subject), pattern(target), caps);
    control_plane(home).add_rule(rule).await.unwrap()
}

fn subject_of(node: Option<&JoinedMesh>) -> SubjectPattern {
    node.map_or(SubjectPattern::Any, |node| {
        SubjectPattern::Node(node.node().node())
    })
}

pub(crate) fn pattern(text: &str) -> TargetPattern {
    text.parse().unwrap()
}

/// Waits until a bus knows a member of another node.
pub(crate) async fn sees(bus: &ChannelBus, member: &MemberAddress) {
    until("the roster", || state_of(bus, member).is_some()).await;
}
