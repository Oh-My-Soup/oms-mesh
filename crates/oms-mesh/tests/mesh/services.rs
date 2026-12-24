//! Services that nodes offer to each other.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use oms_mesh::{
    access::MeshAccess,
    address::NodeRef,
    caps::MeshCap,
    error::{ErrorCode, MeshError},
    joined::{JoinConfig, JoinedMesh},
    node::{ServiceCall, ServiceHandler},
    one::MeshOneConfig,
    protocol::ServiceResponse,
};
use oms_sdk::FixedClock;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::support::{
    agent, allow, home, home_with, invite, join, join_config, join_with, pattern, soon, to_member,
};

/// Adds numbers, and fails for anything else.
struct Calculator;

#[async_trait]
impl ServiceHandler for Calculator {
    async fn call(&self, call: ServiceCall) -> ServiceResponse {
        let numbers = call.payload.as_array().map(|numbers| {
            numbers
                .iter()
                .map(Value::as_i64)
                .try_fold(0_i64, |sum, number| sum.checked_add(number?))
        });
        match (call.operation.as_str(), numbers.flatten()) {
            ("add", Some(sum)) => ServiceResponse::Result(json!({"sum": sum, "for": call.caller})),
            ("fill", _) => ServiceResponse::Result(Value::String("x".repeat(2 * 1024 * 1024))),
            _ => ServiceResponse::Failed("only numbers can be added".into()),
        }
    }
}

const NAME: &str = "svc://calculator";

async fn with_calculator(home: &oms_mesh::one::MeshOne) -> JoinedMesh {
    let server = join(home, "server", &[(NAME, MeshCap::EXPOSE_SERVICE)]).await;
    provide_calculator(&server);
    server
}

fn provide_calculator(server: &JoinedMesh) {
    server
        .node()
        .provide(
            NAME.parse().unwrap(),
            "adds numbers".parse().unwrap(),
            Arc::new(Calculator),
        )
        .unwrap();
}

#[tokio::test]
async fn a_service_is_found_and_called_only_while_it_is_exposed_and_allowed() {
    let home = home().await;
    let server = with_calculator(&home).await;
    let caps = MeshCap::DISCOVER | MeshCap::INVOKE_TOOL;
    let client = join(&home, "client", &[("svc://*", caps)]).await;
    let bystander = join(&home, "bystander", &[("svc://*", MeshCap::DISCOVER)]).await;
    let (owner, user, watcher) = (
        agent(server.bus(), "Owner"),
        agent(client.bus(), "User"),
        agent(bystander.bus(), "Watcher"),
    );
    let service = NAME.parse().unwrap();
    let call = || {
        client.node().call(
            user.id(),
            None,
            &service,
            "add".parse().unwrap(),
            json!([1, 2, 3]),
        )
    };
    let find = || client.node().discover(user.id(), pattern("svc://*"));

    assert!(find().await.unwrap().is_empty(), "it is only provided");
    server.node().expose(owner.id(), &service).await.unwrap();
    let found = find().await.unwrap();
    assert_eq!(found[0].name, service);
    assert_eq!(found[0].node, server.node().node());
    match call().await.unwrap() {
        ServiceResponse::Result(result) => {
            assert_eq!(result["sum"], 6);
            assert_eq!(result["for"], user.address().to_string());
        }
        ServiceResponse::Failed(reason) => panic!("expected a sum, got {reason:?}"),
    }

    // This node may know about the service, but not call it.
    let node = server.node().node();
    let refused = bystander
        .node()
        .call(
            watcher.id(),
            Some(&NodeRef::Id(node)),
            &service,
            "add".parse().unwrap(),
            json!([1]),
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(MeshError::Remote {
                code: ErrorCode::Denied,
                ..
            })
        ),
        "{refused:?}"
    );

    server.node().withdraw(owner.id(), &service).await.unwrap();
    assert_eq!(find().await.unwrap().len(), 0);
    assert!(matches!(call().await, Err(MeshError::NotFound { .. })));
}

#[tokio::test]
async fn a_node_can_only_expose_what_the_policy_allows_it() {
    let home = home().await;
    let server = with_calculator(&home).await;
    let owner = agent(server.bus(), "Owner");
    let other = "svc://other".parse().unwrap();
    server
        .node()
        .provide(
            "svc://other".parse().unwrap(),
            "something else".parse().unwrap(),
            Arc::new(Calculator),
        )
        .unwrap();
    let refused = server.node().expose(owner.id(), &other).await;
    assert!(refused.unwrap_err().to_string().contains("no policy rule"));
    let exposed: Vec<_> = server
        .node()
        .offers()
        .into_iter()
        .filter(|(_, is_exposed)| *is_exposed)
        .collect();
    assert!(exposed.is_empty(), "{exposed:?}");

    allow(&home, Some(&server), "svc://other", MeshCap::EXPOSE_SERVICE).await;
    soon("the new rule", async {
        while server.node().expose(owner.id(), &other).await.is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[tokio::test]
async fn failures_and_results_that_are_too_large_are_reported_to_the_caller() {
    let home = home().await;
    let server = with_calculator(&home).await;
    let caps = MeshCap::DISCOVER | MeshCap::INVOKE_TOOL;
    let client = join(&home, "client", &[("svc://*", caps)]).await;
    let (owner, user) = (agent(server.bus(), "Owner"), agent(client.bus(), "User"));
    let service = NAME.parse().unwrap();
    server.node().expose(owner.id(), &service).await.unwrap();
    let call = |operation: &str| {
        client.node().call(
            user.id(),
            None,
            &service,
            operation.parse().unwrap(),
            json!(["one"]),
        )
    };
    assert_eq!(
        call("add").await.unwrap(),
        ServiceResponse::Failed("only numbers can be added".into())
    );
    let error = call("fill").await.unwrap_err().to_string();
    assert!(error.contains("bytes"), "{error}");
    // The connection still works.
    assert!(matches!(
        call("add").await.unwrap(),
        ServiceResponse::Failed(_)
    ));
}

/// A call is not sent again after an error of the router, so the node must not send it too early.
#[tokio::test]
async fn a_call_waits_for_a_new_credential_if_the_old_one_has_expired() {
    let clock = Arc::new(FixedClock::new(1_800_000_000_000));
    let home = home_with(MeshOneConfig {
        clock: Arc::<FixedClock>::clone(&clock),
        ..MeshOneConfig::in_memory()
    })
    .await;
    let mut nodes = Vec::new();
    for (name, caps) in [
        ("server", MeshCap::EXPOSE_SERVICE),
        ("client", MeshCap::INVOKE_TOOL),
    ] {
        let grants = [(NAME, caps), ("agent://*", MeshCap::SEND_A2A)];
        nodes.push(
            join_with(JoinConfig {
                clock: Arc::<FixedClock>::clone(&clock),
                ..join_config(&home, invite(&home, name, &grants).await)
            })
            .await,
        );
    }
    let (server, client) = (&nodes[0], &nodes[1]);
    provide_calculator(server);
    let (owner, user) = (agent(server.bus(), "Owner"), agent(client.bus(), "User"));
    let service = NAME.parse().unwrap();
    server.node().expose(owner.id(), &service).await.unwrap();

    clock.advance_ms(2 * 60 * 60 * 1000);
    // The server renews its credential for this message, and the client has no reason to yet.
    let receipt = owner.send(to_member(user.address(), "hi")).await.unwrap();
    assert_eq!(receipt.undelivered(), None);
    let node = NodeRef::Id(server.node().node());
    let called = client.node().call(
        user.id(),
        Some(&node),
        &service,
        "add".parse().unwrap(),
        json!([1, 2]),
    );
    match called.await.unwrap() {
        ServiceResponse::Result(result) => assert_eq!(result["sum"], 3),
        ServiceResponse::Failed(reason) => panic!("expected a sum, got {reason:?}"),
    }
}

/// Counts its calls.
struct Counter(Arc<AtomicUsize>);

#[async_trait]
impl ServiceHandler for Counter {
    async fn call(&self, _call: ServiceCall) -> ServiceResponse {
        self.0.fetch_add(1, Ordering::Relaxed);
        ServiceResponse::Result(Value::Null)
    }
}

/// Nobody tells the client that the server has started again, because it sees no member there.
#[tokio::test]
async fn a_service_can_be_called_after_its_node_has_started_again() {
    let dir = TempDir::new().unwrap();
    let home = home().await;
    let caps = MeshCap::DISCOVER | MeshCap::INVOKE_TOOL;
    let client = join(&home, "client", &[("svc://*", caps)]).await;
    let user = agent(client.bus(), "User");
    let data_dir = Some(dir.path().join("server"));
    let grants = [(NAME, MeshCap::EXPOSE_SERVICE)];
    let mut config = join_config(&home, invite(&home, "server", &grants).await);
    config.mesh.data_dir.clone_from(&data_dir);
    let service = NAME.parse().unwrap();
    for _ in 0..2 {
        let server = join_with(config).await;
        let calls = Arc::new(AtomicUsize::new(0));
        server
            .node()
            .provide(
                NAME.parse().unwrap(),
                "counts".parse().unwrap(),
                Arc::new(Counter(Arc::clone(&calls))),
            )
            .unwrap();
        let owner = agent(server.bus(), "Owner");
        server.node().expose(owner.id(), &service).await.unwrap();
        let node = NodeRef::Id(server.node().node());
        for expected in 1..=2 {
            client
                .node()
                .call(
                    user.id(),
                    Some(&node),
                    &service,
                    "count".parse().unwrap(),
                    Value::Null,
                )
                .await
                .unwrap();
            assert_eq!(calls.load(Ordering::Relaxed), expected);
        }
        config = JoinConfig::new(MeshAccess {
            data_dir: data_dir.clone(),
            ..MeshAccess::default()
        });
    }
    assert_eq!(client.bus().nodes().len(), 0);
}
