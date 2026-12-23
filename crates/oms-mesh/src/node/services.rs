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
        self.check_service(by, service, MeshCap::INVOKE_TOOL)
            .await?;
        let node = if let Some(node) = node {
            self.inner.bus.resolve_node(node)?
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
        let call = InvokeService { operation, payload };
        let to = EnvelopeTarget::Service {
            node,
            service: service.clone(),
        };
        let ticket = self
            .inner
            .bus
            .relay(by, to, EnvelopeBody::InvokeService(call))?;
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
