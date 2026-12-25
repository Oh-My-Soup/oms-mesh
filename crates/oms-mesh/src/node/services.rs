//! Services: what this node offers to others, and what others offer.
//!
//! A program provides a service first, and that alone makes nothing visible. Somebody has to expose
//! it, and the policy has to allow that to the node. Whoever wants to find or call it needs the
//! permission of the policy too.

use std::{fmt, sync::Arc};

use async_trait::async_trait;
use serde_json::Value;
use tokio::time::timeout;

use super::{Inner, MeshNode, State, incoming::refused, outgoing::Pending};
use crate::{
    address::{MemberAddress, MemberId, NodeRef, ServiceName},
    caps::MeshCap,
    error::MeshError,
    policy::{Target, TargetPattern},
    protocol::{
        EnvelopeBody, EnvelopeTarget, Frame, InvokeService, ReplyBody, ServiceResponse,
        WORK_DEADLINE,
    },
    roster::{MAX_SERVICES_PER_NODE, ServiceRecord},
    runtime::lock,
    text::Label,
};

/// A call of a service of this node.
#[derive(Debug, Clone)]
pub struct ServiceCall {
    /// Who calls. The policy has allowed it.
    pub caller: MemberAddress,
    pub operation: Label,
    pub payload: Value,
}

/// Does the work of a service.
#[async_trait]
pub trait ServiceHandler: Send + Sync {
    /// Nobody waits for longer than [`WORK_DEADLINE`]. The call is dropped then.
    async fn call(&self, call: ServiceCall) -> ServiceResponse;
}

/// Runs a service for as long as somebody waits for it.
async fn run(
    handler: &dyn ServiceHandler,
    call: ServiceCall,
) -> Result<ServiceResponse, MeshError> {
    timeout(WORK_DEADLINE, handler.call(call))
        .await
        .map_err(|_| MeshError::Timeout("the service"))
}

/// A service that this program can provide.
#[derive(Clone)]
pub(super) struct Offer {
    record: ServiceRecord,
    handler: Arc<dyn ServiceHandler>,
    is_exposed: bool,
}

impl fmt::Debug for Offer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Offer")
            .field("record", &self.record)
            .field("is_exposed", &self.is_exposed)
            .finish_non_exhaustive()
    }
}

impl MeshNode {
    /// Adds a service that can be exposed. Nobody else sees it yet.
    pub fn provide(
        &self,
        name: ServiceName,
        description: Label,
        handler: Arc<dyn ServiceHandler>,
    ) -> Result<(), MeshError> {
        let mut state = lock(&self.inner.state);
        if state.offers.contains_key(&name) {
            return Err(MeshError::AlreadyExists {
                what: "service",
                name: name.to_string(),
            });
        }
        if state.offers.len() >= MAX_SERVICES_PER_NODE {
            return Err(MeshError::LimitReached {
                what: "services of one node",
                limit: MAX_SERVICES_PER_NODE,
            });
        }
        let record = ServiceRecord {
            name: name.clone(),
            node: self.node(),
            description,
        };
        let offer = Offer {
            record,
            handler,
            is_exposed: false,
        };
        state.offers.insert(name, offer);
        Ok(())
    }

    /// The services of this program, and whether they are exposed.
    pub fn offers(&self) -> Vec<(ServiceRecord, bool)> {
        lock(&self.inner.state)
            .offers
            .values()
            .map(|offer| (offer.record.clone(), offer.is_exposed))
            .collect()
    }

    /// The services that a member can expose or hide.
    pub(crate) fn offers_for(
        &self,
        by: &MemberId,
    ) -> Result<Vec<(ServiceRecord, bool)>, MeshError> {
        self.inner.bus.require(by, MeshCap::EXPOSE_SERVICE)?;
        let mut offers = self.offers();
        offers.retain(|(service, _)| {
            let target = Target::Service(service.name.clone());
            self.inner
                .bus
                .allows(by, &target, MeshCap::EXPOSE_SERVICE)
                .is_ok()
        });
        Ok(offers)
    }

    async fn check_service(
        &self,
        by: &MemberId,
        name: &ServiceName,
        caps: MeshCap,
    ) -> Result<(), MeshError> {
        let target = Target::Service(name.clone());
        self.inner.bus.check(by, &target, caps).await
    }

    /// Lets other nodes find and call a service, as far as the policy allows it to them.
    pub async fn expose(&self, by: &MemberId, name: &ServiceName) -> Result<(), MeshError> {
        self.check_service(by, name, MeshCap::EXPOSE_SERVICE)
            .await?;
        let service = self.set_exposed(name, true)?;
        let registered = self
            .inner
            .request(|request| Frame::RegisterService { request, service })
            .await;
        match registered {
            // The node registers the service as soon as it is connected.
            Ok(_) | Err(MeshError::NotConnected) => Ok(()),
            Err(error) => {
                self.set_exposed(name, false)?;
                Err(error)
            }
        }
    }

    /// Hides a service again. Calls that have begun are finished.
    pub async fn withdraw(&self, by: &MemberId, name: &ServiceName) -> Result<(), MeshError> {
        self.check_service(by, name, MeshCap::EXPOSE_SERVICE)
            .await?;
        let service = self.set_exposed(name, false)?.name;
        let withdrawn = self
            .inner
            .request(|request| Frame::WithdrawService { request, service })
            .await;
        match withdrawn {
            Ok(_) | Err(MeshError::NotConnected) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn set_exposed(
        &self,
        name: &ServiceName,
        is_exposed: bool,
    ) -> Result<ServiceRecord, MeshError> {
        let mut state = lock(&self.inner.state);
        let offer = state
            .offers
            .get_mut(name)
            .ok_or_else(|| MeshError::not_found("service on this node", name))?;
        offer.is_exposed = is_exposed;
        Ok(offer.record.clone())
    }

    /// Finds services on all nodes. The policy hides those that `by` must not know about.
    pub async fn discover(
        &self,
        by: &MemberId,
        pattern: TargetPattern,
    ) -> Result<Vec<ServiceRecord>, MeshError> {
        self.inner.bus.require(by, MeshCap::DISCOVER)?;
        let answer = self
            .inner
            .request(|request| Frame::DiscoverServices { request, pattern })
            .await?;
        match answer {
            Frame::Services {
                mut services,
                is_complete: true,
                ..
            } => {
                // The node has asked, and `by` can have fewer rights.
                self.inner.bus.await_credential(by).await?;
                services.retain(|service| {
                    let target = Target::Service(service.name.clone());
                    self.inner
                        .bus
                        .allows(by, &target, MeshCap::DISCOVER)
                        .is_ok()
                });
                Ok(services)
            }
            Frame::Services { services, .. } => Err(MeshError::invalid(
                "pattern",
                format!(
                    "more than {} services match it, so it has to be narrower",
                    services.len()
                ),
            )),
            other => Err(crate::control_plane::unexpected(other)),
        }
    }

    /// Calls a service. Without a node, exactly one has to offer it.
    pub async fn call(
        &self,
        by: &MemberId,
        node: Option<&NodeRef>,
        service: &ServiceName,
        operation: Label,
        payload: Value,
    ) -> Result<ServiceResponse, MeshError> {
        let target = Target::Service(service.clone());
        let (caller_key, authority) = self
            .inner
            .bus
            .check_authority(by, &target, MeshCap::INVOKE_TOOL)
            .await?;
        let node = if let Some(node) = node {
            self.inner.bus.resolve_node_for(by, node).await?
        } else {
            let pattern = TargetPattern::Exact(Target::Service(service.clone()));
            match &self.discover(by, pattern).await?[..] {
                [only] => only.node,
                [] => return Err(MeshError::not_found("service", service)),
                several => {
                    return Err(MeshError::invalid(
                        "service",
                        format!("{} nodes offer `{service}`, so name one", several.len()),
                    ));
                }
            }
        };
        if node == self.node() {
            let handler = self.inner.handler(service, false)?;
            let caller = self.inner.bus.address(by);
            let call = ServiceCall {
                caller,
                operation,
                payload,
            };
            return run(&*handler, call).await;
        }
        if authority.credential.is_none() {
            self.inner.await_credential().await?;
        }
        let call = InvokeService { operation, payload };
        let to = EnvelopeTarget::Service {
            node,
            service: service.clone(),
        };
        let ticket = self.inner.bus.relay_with(
            &caller_key,
            authority,
            to,
            EnvelopeBody::InvokeService(call),
        )?;
        match ticket.outcome().await? {
            Some(ReplyBody::ServiceResponse(response)) => Ok(response),
            _ => Err(MeshError::malformed("reply", "it does not fit the request")),
        }
    }
}

impl Inner {
    /// Finds the program behind a service. Others can only use it while it is exposed.
    fn handler(
        &self,
        service: &ServiceName,
        is_for_others: bool,
    ) -> Result<Arc<dyn ServiceHandler>, MeshError> {
        lock(&self.state)
            .offers
            .get(service)
            .filter(|offer| offer.is_exposed || !is_for_others)
            .map(|offer| Arc::clone(&offer.handler))
            .ok_or_else(|| MeshError::not_found("service", service))
    }

    /// Runs a service for a member of another node, whom the policy allows to call it.
    pub(super) async fn serve_call(
        self: Arc<Self>,
        caller: MemberAddress,
        service: ServiceName,
        call: InvokeService,
    ) -> ReplyBody {
        let handler = match self.handler(&service, true) {
            Ok(handler) => handler,
            Err(error) => return refused(&error),
        };
        let call = ServiceCall {
            caller,
            operation: call.operation,
            payload: call.payload,
        };
        run(&*handler, call)
            .await
            .map_or_else(|error| refused(&error), ReplyBody::ServiceResponse)
    }
}

impl State {
    /// Tells a new router about the services that are exposed.
    pub(super) fn register_offers(&mut self) -> Result<(), MeshError> {
        let exposed: Vec<_> = self
            .offers
            .values()
            .filter(|offer| offer.is_exposed)
            .map(|offer| offer.record.clone())
            .collect();
        for service in exposed {
            self.send_request(Pending::Offer, |request| Frame::RegisterService {
                request,
                service,
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use oms_mesh_kernel::MeshKernelError;
    use oms_sdk::SystemClock;
    use tokio::time::Duration;

    use super::*;
    use crate::{
        channels::MemberSpec,
        error::ErrorCode,
        identity::{MeshIdentity, NodeId},
        node::{
            RouterChoice,
            test_mesh::{TestMesh, identity},
        },
        policy::{PolicyRule, SubjectPattern},
        protocol::{
            Attached, Connection, EnvelopeHeader, IDLE_DEADLINE, RelayReply, RouterAddress, accept,
        },
        token::MeshToken,
        transport::{Endpoint, MeshListener},
    };

    const NAME: &str = "svc://files";
    const SOON: Duration = Duration::from_secs(30);

    /// A router that may relay, but answers as each test likes.
    struct BadRouter {
        mesh: TestMesh,
        identity: MeshIdentity,
        client: MeshIdentity,
        /// The only node that may expose the service.
        server: MeshIdentity,
        bystander: MeshIdentity,
        listener: MeshListener,
        endpoint: Endpoint,
    }

    impl BadRouter {
        async fn start() -> Self {
            let [router, client, server, bystander] = [2, 3, 4, 5].map(identity);
            let rule = |node: &MeshIdentity, target: &str, caps| {
                let subject = SubjectPattern::Node(node.node_id());
                PolicyRule::allow(subject, target.parse().unwrap(), caps)
            };
            let mesh = TestMesh::start(
                Arc::new(SystemClock),
                &[
                    (&router, "router"),
                    (&client, "client"),
                    (&server, "server"),
                    (&bystander, "bystander"),
                ],
                vec![
                    rule(&router, "mesh://relay", MeshCap::ROUTE_RELAY),
                    rule(&client, "*", MeshCap::DISCOVER | MeshCap::INVOKE_TOOL),
                    rule(&server, NAME, MeshCap::EXPOSE_SERVICE),
                ],
            )
            .await;
            let listener = MeshListener::bind(&Endpoint::Tcp("127.0.0.1:0".into()))
                .await
                .unwrap();
            Self {
                mesh,
                identity: router,
                client,
                server,
                bystander,
                endpoint: listener.endpoint().unwrap(),
                listener,
            }
        }

        /// Takes the next node in that stays connected.
        async fn take_in(&mut self) -> Connection {
            loop {
                let stream = self.listener.accept().await.unwrap();
                let Ok(mut connection) = accept(stream, &self.identity).await else {
                    continue;
                };
                let Ok(Some(Frame::Attach { request, .. })) =
                    connection.reader.receive(IDLE_DEADLINE).await
                else {
                    continue;
                };
                let attached = Attached {
                    credential: Some(self.mesh.token_of(&self.identity)),
                    channels: Vec::new(),
                };
                let answer = Frame::Attached {
                    request,
                    attached: Box::new(attached),
                };
                connection.writer.send(&answer).await.unwrap();
                return connection;
            }
        }

        /// Lets the client call a service. This router says that `provider` offers it, and gives
        /// `answer` to each call. Also returns how many calls came.
        async fn call(
            &mut self,
            provider: NodeId,
            answer: impl Fn(&EnvelopeHeader) -> Frame,
        ) -> (Result<ServiceResponse, MeshError>, usize) {
            let choice = RouterChoice::Fixed(RouterAddress {
                node: self.identity.node_id(),
                endpoint: self.endpoint.clone(),
            });
            let node = self.mesh.node(&self.client, choice).await;
            let user = node
                .bus()
                .register(MemberSpec {
                    capabilities: MeshCap::ALL,
                    ..MemberSpec::worker("User".parse().unwrap(), Label::default())
                })
                .unwrap();
            let mut connection = timeout(SOON, self.take_in()).await.unwrap();
            node.connected(SOON).await.unwrap();

            let name: ServiceName = NAME.parse().unwrap();
            let mut calls = 0_usize;
            let routing = async {
                while let Ok(Some(frame)) = connection.reader.receive(IDLE_DEADLINE).await {
                    let answer = match frame {
                        Frame::DiscoverServices { request, .. } => Frame::Services {
                            request,
                            services: vec![ServiceRecord {
                                name: name.clone(),
                                node: provider,
                                description: Label::default(),
                            }],
                            is_complete: true,
                        },
                        Frame::RelayEnvelope(envelope)
                            if matches!(envelope.header.to, EnvelopeTarget::Service { .. }) =>
                        {
                            calls = calls.saturating_add(1);
                            answer(&envelope.header)
                        }
                        _ => continue,
                    };
                    if connection.writer.send(&answer).await.is_err() {
                        break;
                    }
                }
                // The node has ended the connection, and the call ends with it.
                std::future::pending::<Result<ServiceResponse, MeshError>>().await
            };
            let calling = node.call(user.id(), None, &name, "list".parse().unwrap(), Value::Null);
            let result = timeout(SOON, async {
                tokio::select! {
                    result = calling => result,
                    result = routing => result,
                }
            })
            .await
            .unwrap();
            (result, calls)
        }
    }

    fn signed(
        header: &EnvelopeHeader,
        token: &MeshToken,
        body: &ReplyBody,
        signer: &MeshIdentity,
    ) -> Frame {
        let reply = RelayReply::seal(header.id(), token.clone(), body, signer).unwrap();
        Frame::RelayReply(Box::new(reply))
    }

    #[tokio::test]
    async fn a_router_cannot_invent_a_service_and_answer_for_it() {
        let mut router = BadRouter::start().await;
        let (server, bystander) = (router.server.clone(), router.bystander.clone());
        let token = router.mesh.token_of(&server);
        let answer = ReplyBody::ServiceResponse(ServiceResponse::Result("a letter".into()));

        // Without a credential of its own, the best that a new key can show is a stolen one.
        let made_up = identity(9);
        let (result, calls) = router
            .call(made_up.node_id(), |header| {
                signed(header, &token, &answer, &made_up)
            })
            .await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(calls, 1);

        // This one is part of the mesh, but it may not offer the service.
        let foreign = router.mesh.token_of(&bystander);
        let (result, _) = router
            .call(bystander.node_id(), |header| {
                signed(header, &foreign, &answer, &bystander)
            })
            .await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("not allowed to expose-service"), "{error}");

        let good = |header: &EnvelopeHeader| signed(header, &token, &answer, &server);
        let (result, _) = router.call(server.node_id(), good).await;
        assert_eq!(result.unwrap(), ServiceResponse::Result("a letter".into()));

        router
            .mesh
            .control_plane
            .revoke_node(NodeRef::Id(server.node_id()))
            .await
            .unwrap();
        let (result, _) = router.call(server.node_id(), good).await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("revoked"), "{error}");
    }

    #[tokio::test]
    async fn a_call_is_not_repeated_if_it_may_have_been_carried_out() {
        let mut router = BadRouter::start().await;
        let server = router.server.clone();
        // The server can have the call already when the router says this, and nobody signs it.
        let outdated = MeshError::Credential(MeshKernelError::StalePolicyEpoch);
        let (result, calls) = router
            .call(server.node_id(), |header| {
                Frame::error(Some(header.seq), &outdated)
            })
            .await;
        assert_eq!(result.unwrap_err().code(), ErrorCode::StaleCredential);
        assert_eq!(calls, 1);

        // Nobody accepts the first attempt, which names no run of the server. The second one can
        // have arrived before the server started again.
        let token = router.mesh.token_of(&server);
        let (result, calls) = router
            .call(server.node_id(), |header| {
                let session = header.to_session.map_or(1, |session| session + 1);
                signed(
                    header,
                    &token,
                    &ReplyBody::WrongSession { session },
                    &server,
                )
            })
            .await;
        assert_eq!(result.unwrap_err().code(), ErrorCode::Unavailable);
        assert_eq!(calls, 2);
    }
}
