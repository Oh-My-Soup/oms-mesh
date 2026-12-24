//! A mesh whose control plane is no router. Nodes use a router in between that has its own key.

use std::sync::Arc;

use oms_mesh::{
    access::MeshAccess,
    address::NodeRef,
    caps::MeshCap,
    channels::{MemberHandle, RemoteDelivery},
    joined::{JoinConfig, JoinedMesh},
    one::{MeshOne, MeshOneConfig},
    protocol::RouterAddress,
    router::RouterConfig,
    server::MeshServer,
    transport::{Endpoint, MeshListener},
};
use oms_sdk::{Clock, FixedClock, SystemClock};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};

use crate::support::{
    QUIET, Reports, SOON, agent, control_plane, home, home_with, invite, join_as_peer, join_config,
    join_with, knows_channel, next_turn, sees, to, to_member, until,
};

pub(crate) const RELAY: [(&str, MeshCap); 1] = [("mesh://relay", MeshCap::ROUTE_RELAY)];

/// A router at a free port. It ends together with this value.
pub(crate) struct Relay {
    server: MeshServer,
    address: RouterAddress,
}

impl Relay {
    pub(crate) async fn start(
        home: &MeshOne,
        name: &str,
        grants: &[(&str, MeshCap)],
        reports: &Reports,
    ) -> Self {
        let invite = invite(home, name, grants).await;
        let mesh = MeshAccess::with_invite(home.endpoints()[0].clone(), invite);
        Self::with_access(mesh, Arc::new(SystemClock), reports).await
    }

    async fn with_access(mesh: MeshAccess, clock: Arc<dyn Clock>, reports: &Reports) -> Self {
        let listener = MeshListener::bind(&Endpoint::Tcp("127.0.0.1:0".into()))
            .await
            .unwrap();
        let endpoint = listener.endpoint().unwrap();
        let config = RouterConfig {
            mesh,
            announce: endpoint.clone(),
        };
        let server = MeshServer::for_router(config, clock, reports.receiver())
            .await
            .unwrap();
        let accepting = server.clone();
        tokio::spawn(async move { accepting.listen(listener).await });
        let address = RouterAddress {
            node: server.node(),
            endpoint,
        };
        Self { server, address }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.server.close();
    }
}

pub(crate) async fn without_router() -> MeshOne {
    without_router_at(Arc::new(SystemClock)).await
}

async fn without_router_at(clock: Arc<dyn Clock>) -> MeshOne {
    home_with(MeshOneConfig {
        is_router: false,
        clock,
        ..MeshOneConfig::in_memory()
    })
    .await
}

/// Another address of the control plane, which works until the task is aborted.
async fn detour(home: &MeshOne) -> (Endpoint, JoinHandle<()>) {
    let Endpoint::Tcp(there) = home.endpoints()[0].clone() else {
        panic!("the control plane has no port");
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let here = Endpoint::Tcp(listener.local_addr().unwrap().to_string());
    let passing = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let (mut near, _) = listener.accept().await.unwrap();
            let mut far = TcpStream::connect(&there).await.unwrap();
            connections.spawn(async move { copy_bidirectional(&mut near, &mut far).await });
        }
    });
    (here, passing)
}

/// Waits until all nodes use this router.
pub(crate) async fn all_use(router: &Relay, nodes: &[&JoinedMesh]) {
    until("the connections to the router", || {
        nodes
            .iter()
            .all(|node| node.node().status().router == Some(router.address.node))
    })
    .await;
}

async fn reaches(from: &MemberHandle, to: &MemberHandle) {
    sees(from.bus(), to.address()).await;
    let receipt = from.send(to_member(to.address(), "hello")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
    next_turn(to).await;
}

#[tokio::test]
async fn nodes_find_the_router_and_talk_through_it() {
    let home = without_router().await;
    let relay = Relay::start(&home, "relay", &RELAY, &Reports::default()).await;
    // The node next to the control plane has started first, and has to find the router as well.
    home.node().connected(SOON).await.unwrap();
    let laptop = join_as_peer(&home, "laptop").await;
    let server = join_as_peer(&home, "server").await;
    all_use(&relay, &[&laptop, &server]).await;
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    reaches(&lead, &scout).await;
    reaches(&scout, &agent(home.bus(), "Local")).await;

    // A change of the policy reaches the nodes through the router.
    let revoked = NodeRef::Id(laptop.node().node());
    control_plane(&home).revoke_node(revoked).await.unwrap();
    until("the end of the connection", || {
        laptop.node().status().router.is_none()
    })
    .await;
    all_use(&relay, &[&server]).await;
}

/// Nodes at different routers would not see each other.
#[tokio::test]
async fn all_nodes_use_the_same_router_and_another_one_takes_over_when_it_is_gone() {
    let home = without_router().await;
    let first = Relay::start(&home, "first", &RELAY, &Reports::default()).await;
    let laptop = join_as_peer(&home, "laptop").await;
    all_use(&first, &[&laptop]).await;
    let mut others = Vec::new();
    for name in ["second", "third", "fourth"] {
        let reports = Reports::default();
        others.push(Relay::start(&home, name, &RELAY, &reports).await);
        reports.mention("this one stands by").await;
    }
    let server = join_as_peer(&home, "server").await;
    let nodes = [&laptop, &server];
    all_use(&first, &nodes).await;
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    reaches(&lead, &scout).await;
    // One that stands by does not take in anybody who asks for it either.
    let config = JoinConfig {
        router: Some(others[0].address.clone()),
        ..join_config(&home, invite(&home, "stray", &[]).await)
    };
    let stray = JoinedMesh::start(config).await.unwrap();
    assert!(stray.node().connected(QUIET).await.is_err());
    drop(stray);

    // They take over in the order in which they came.
    drop(first);
    all_use(&others[0], &nodes).await;
    reaches(&scout, &lead).await;
}

/// The control plane then takes another router for all nodes, but the first one does not know that.
#[tokio::test]
async fn nodes_leave_a_router_that_has_lost_the_control_plane() {
    let time = Arc::new(FixedClock::new(1_800_000_000_000));
    let clock = || -> Arc<dyn Clock> { Arc::<FixedClock>::clone(&time) };
    let home = without_router_at(clock()).await;
    let peer = |invitation| {
        join_with(JoinConfig {
            clock: clock(),
            ..join_config(&home, invitation)
        })
    };
    let everything = [("*", MeshCap::worker())];

    let (address, way) = detour(&home).await;
    let access = MeshAccess::with_invite(address, invite(&home, "first", &RELAY).await);
    let first = Relay::with_access(access, clock(), &Reports::default()).await;
    let laptop = peer(invite(&home, "laptop", &everything).await).await;
    all_use(&first, &[&laptop]).await;
    let reports = Reports::default();
    let access = MeshAccess::with_invite(
        home.endpoints()[0].clone(),
        invite(&home, "second", &RELAY).await,
    );
    let second = Relay::with_access(access, clock(), &reports).await;
    reports.mention("this one stands by").await;
    way.abort();
    reports.mention("nodes use this router now").await;

    // All credentials end. The new policy tells the second router at once that it needs another
    // one, and the first router does not hear of it.
    time.advance_ms(2 * 60 * 60 * 1000);
    control_plane(&home).bump_policy_epoch().await.unwrap();
    // The first router refuses the old credential, so the laptop asks the control plane.
    let lead = agent(laptop.bus(), "Lead");
    let _receipt = lead.send(to("#main", "is anybody there?")).await;
    all_use(&second, &[&laptop]).await;
    let server = peer(invite(&home, "server", &everything).await).await;
    reaches(&lead, &agent(server.bus(), "Scout")).await;
}

#[tokio::test]
async fn a_control_plane_that_relays_itself_needs_no_router() {
    let home = home().await;
    let reports = Reports::default();
    let _relay = Relay::start(&home, "relay", &RELAY, &reports).await;
    let laptop = join_as_peer(&home, "laptop").await;
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(home.bus(), "Scout"));
    reaches(&lead, &scout).await;
    reports.mention("needs no other router").await;
}

/// The credential of the router is out of date after that, just like all others.
#[tokio::test]
async fn a_router_goes_on_after_a_new_policy_epoch() {
    let home = without_router().await;
    let relay = Relay::start(&home, "relay", &RELAY, &Reports::default()).await;
    let laptop = join_as_peer(&home, "laptop").await;
    let epoch = control_plane(&home).bump_policy_epoch().await.unwrap();
    until("the new policy", || {
        laptop.node().status().policy_epoch == epoch
    })
    .await;
    let server = join_as_peer(&home, "server").await;
    all_use(&relay, &[&laptop, &server]).await;
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    reaches(&lead, &scout).await;
}

#[tokio::test]
async fn nodes_move_to_another_router_when_theirs_is_revoked() {
    let home = without_router().await;
    let first = Relay::start(&home, "first", &RELAY, &Reports::default()).await;
    let laptop = join_as_peer(&home, "laptop").await;
    let server = join_as_peer(&home, "server").await;
    all_use(&first, &[&laptop, &server]).await;
    // The nodes do not know the second one yet.
    let second = Relay::start(&home, "second", &RELAY, &Reports::default()).await;
    control_plane(&home)
        .revoke_node(NodeRef::Id(first.address.node))
        .await
        .unwrap();
    all_use(&second, &[&laptop, &server]).await;
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    reaches(&lead, &scout).await;
}

/// A router keeps nothing, so the nodes tell a new one about their channels.
#[tokio::test]
async fn a_channel_outlives_the_router_and_its_creator_can_still_archive_it() {
    let home = without_router().await;
    let first = Relay::start(&home, "first", &RELAY, &Reports::default()).await;
    let laptop = join_as_peer(&home, "laptop").await;
    let server = join_as_peer(&home, "server").await;
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(server.bus(), "Scout"));
    let ops = "#ops".parse().unwrap();
    laptop
        .bus()
        .create_channel(lead.id(), "#ops".parse().unwrap(), "".parse().unwrap())
        .await
        .unwrap();
    until("the channel", || knows_channel(server.bus(), &ops)).await;
    server.bus().join(scout.id(), &ops).unwrap();

    drop(first);
    let nodes = [&laptop, &server];
    until("the end of the router", || {
        nodes
            .iter()
            .all(|node| node.node().status().router.is_none())
    })
    .await;
    let second = Relay::start(&home, "second", &RELAY, &Reports::default()).await;
    all_use(&second, &nodes).await;
    // Either of them can have told the router first.
    reaches(&lead, &scout).await;
    let archived = laptop.bus().archive_channel(lead.id(), &ops).await.unwrap();
    assert_eq!(archived.remote, RemoteDelivery::Relayed);
    until("the archive", || {
        let channels = server.bus().channels();
        channels
            .iter()
            .any(|channel| channel.name == ops && channel.archived)
    })
    .await;
    let left = server.bus().member(scout.id()).unwrap();
    assert!(!left.channels.contains(&ops), "nobody stays in it");
}

#[tokio::test]
async fn a_program_without_the_right_to_relay_is_no_router() {
    let home = without_router().await;
    let reports = Reports::default();
    let relay = Relay::start(&home, "relay", &[], &reports).await;
    reports.mention("no policy rule allows it").await;
    // Even a node that is told to use it does not get a connection.
    let config = JoinConfig {
        router: Some(relay.address.clone()),
        ..join_config(&home, invite(&home, "laptop", &[]).await)
    };
    let laptop = JoinedMesh::start(config).await.unwrap();
    assert!(laptop.node().connected(QUIET).await.is_err());
}
