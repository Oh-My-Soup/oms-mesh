//! Who is connected to a router, and what each of them may see and send.
//!
//! No method waits. Frames for a node are put in its line, and a node that takes them too slowly is
//! removed. It connects again and then gets everything from the start.

mod relay;
mod rosters;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

use oms_mesh_kernel::next_sequence;

use self::relay::{Held, PendingReply};
use crate::{
    address::{ChannelName, MemberAddress, MemberId, ServiceName},
    caps::MeshCap,
    error::{ErrorCode, MeshError},
    identity::{NodeId, PublicKey},
    policy::{Access, MAX_NODES, PolicyView, SignedPolicy, Target, TargetPattern},
    protocol::{Attached, Frame, Outbox},
    roster::{ChannelRecord, MAX_SERVICES_PER_NODE, MemberRecord, ServiceRecord},
    text::Label,
    token::{MeshToken, NodeCertificate, VerifiedToken},
};

/// How long a node may stay connected with a credential that has to be renewed.
const RENEWAL_TIME_MS: u64 = 60_000;
/// Most services in one answer. Together they fit into a frame.
const MAX_DISCOVERED: usize = 1000;

/// A node that has proved who it is.
pub(super) struct NewPeer {
    pub(super) certificate: NodeCertificate,
    pub(super) token: VerifiedToken,
    pub(super) session: u64,
    pub(super) outbox: Outbox,
}

/// A connected node.
struct Peer {
    /// Tells connections of the same node apart.
    generation: u64,
    certificate: NodeCertificate,
    token: VerifiedToken,
    session: u64,
    outbox: Outbox,
    /// Since when the credential has been refused.
    stale_since_ms: Option<u64>,
    /// Channel events that arrived in the meantime.
    held: Vec<Held>,
    members: BTreeMap<MemberId, MemberRecord>,
    /// Other nodes of which this one knows members.
    shown: BTreeSet<NodeId>,
    services: BTreeMap<ServiceName, ServiceRecord>,
    /// Envelopes of this node that have no answer yet, by their sequence number.
    pending: BTreeMap<u64, PendingReply>,
}

pub(super) struct Directory {
    policy: PolicyView,
    signed_policy: Option<Arc<SignedPolicy>>,
    credential: Option<MeshToken>,
    /// `false` while nodes use another router, or if the control plane has refused this one.
    is_open: bool,
    peers: BTreeMap<NodeId, Peer>,
    channels: BTreeMap<ChannelName, ChannelRecord>,
    last_generation: u64,
    /// Nodes that did not take their frames, and are removed at the end of the current step.
    overrun: BTreeSet<NodeId>,
    /// Members that seemed to wait in vain at the last check, and since when they have waited.
    suspects: BTreeMap<MemberAddress, u64>,
}

impl fmt::Debug for Directory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Directory")
            .field("policy", &self.policy.revision())
            .field("peers", &self.peers.len())
            .field("channels", &self.channels.len())
            .finish_non_exhaustive()
    }
}

impl Directory {
    pub(super) fn new(trust_root: PublicKey, now_ms: u64) -> Self {
        let main = ChannelRecord {
            name: ChannelName::main(),
            topic: Label::default(),
            created_by: MemberAddress::new(trust_root.node_id(), MemberId::main()),
            created_at_ms: now_ms,
            archived: false,
        };
        Self {
            policy: PolicyView::new(trust_root),
            signed_policy: None,
            credential: None,
            is_open: false,
            peers: BTreeMap::new(),
            channels: BTreeMap::from([(ChannelName::main(), main)]),
            last_generation: 0,
            overrun: BTreeSet::new(),
            suspects: BTreeMap::new(),
        }
    }

    pub(super) fn connected_nodes(&self) -> Vec<NodeId> {
        self.peers.keys().copied().collect()
    }

    /// Takes over a new credential of the router and shows it to all nodes.
    pub(super) fn set_credential(&mut self, credential: MeshToken) {
        let frame = Frame::RouterCredential(Box::new(credential.clone()));
        self.credential = Some(credential);
        for node in self.connected_nodes() {
            self.send(node, &frame);
        }
        self.remove_overrun();
    }

    /// Whether nodes accept the credential of the router under the present policy.
    pub(super) fn has_good_credential(&self, trust_root: &PublicKey, now_ms: u64) -> bool {
        self.credential.as_ref().is_some_and(|credential| {
            credential
                .verify(trust_root)
                .and_then(|token| self.policy.check_credential(&token, now_ms))
                .is_ok()
        })
    }

    /// Accepts nodes from now on.
    pub(super) fn open(&mut self) {
        self.is_open = true;
    }

    /// Cuts off all nodes and accepts no more.
    pub(super) fn close(&mut self, reason: &MeshError) {
        self.is_open = false;
        let connections: Vec<_> = self
            .peers
            .iter()
            .map(|(node, peer)| (*node, peer.generation))
            .collect();
        for (node, generation) in connections {
            self.expel(node, generation, reason);
        }
    }

    // --- Connections ---

    /// Adds a node and tells it everything that it may know.
    pub(super) fn attach(
        &mut self,
        request: u64,
        new: NewPeer,
        now_ms: u64,
    ) -> Result<u64, MeshError> {
        let policy = self
            .signed_policy
            .clone()
            .filter(|_| self.is_open)
            .ok_or(MeshError::InactiveRouter)?;
        self.policy.check_credential(&new.token, now_ms)?;
        let node = new.certificate.node;
        match self.peers.get(&node) {
            Some(peer) if peer.session > new.session => {
                return Err(MeshError::AlreadyExists {
                    what: "connection of a newer run of the node",
                    name: new.certificate.name.to_string(),
                });
            }
            None if self.peers.len() >= MAX_NODES => {
                return Err(MeshError::LimitReached {
                    what: "connected nodes",
                    limit: MAX_NODES,
                });
            }
            _ => {}
        }
        self.remove(node);
        self.last_generation =
            next_sequence(self.last_generation).map_err(MeshError::Credential)?;
        let generation = self.last_generation;
        self.peers.insert(
            node,
            Peer {
                generation,
                certificate: new.certificate,
                token: new.token,
                session: new.session,
                outbox: new.outbox,
                stale_since_ms: None,
                held: Vec::new(),
                members: BTreeMap::new(),
                shown: BTreeSet::new(),
                services: BTreeMap::new(),
                pending: BTreeMap::new(),
            },
        );
        self.send(
            node,
            &Frame::RevokeEpoch(Box::new(SignedPolicy::clone(&policy))),
        );
        let attached = Attached {
            credential: self.credential.clone(),
            channels: self.visible_channels(&node, now_ms),
        };
        self.send(
            node,
            &Frame::Attached {
                request,
                attached: Box::new(attached),
            },
        );
        self.show_rosters(node, now_ms);
        self.remove_overrun();
        Ok(generation)
    }

    /// Finds the connection that a frame came from. It can be gone by now.
    fn peer(&mut self, node: NodeId, generation: u64) -> Result<&mut Peer, MeshError> {
        self.peers
            .get_mut(&node)
            .filter(|peer| peer.generation == generation)
            .ok_or(MeshError::Closed)
    }

    pub(super) fn detach(&mut self, node: NodeId, generation: u64) {
        if self.peer(node, generation).is_ok() {
            self.remove(node);
            self.remove_overrun();
        }
    }

    /// Removes a node and tells it why.
    pub(super) fn expel(&mut self, node: NodeId, generation: u64, error: &MeshError) {
        if self.peer(node, generation).is_ok() {
            self.send(node, &Frame::error(None, error));
            self.detach(node, generation);
        }
    }

    /// Removes a node, tells the others that it is gone, and answers whoever waits for it.
    fn remove(&mut self, node: NodeId) {
        let Some(gone) = self.peers.remove(&node) else {
            return;
        };
        self.overrun.remove(&node);
        self.hide_roster(&gone);
        let error = MeshError::NotFound {
            what: "connected node",
            name: gone.certificate.name.to_string(),
        };
        let mut unanswered = Vec::new();
        for (origin, peer) in &mut self.peers {
            peer.pending.retain(|seq, pending| {
                let is_lost = pending.to == node;
                if is_lost {
                    unanswered.push((*origin, *seq));
                }
                !is_lost
            });
        }
        for (origin, seq) in unanswered {
            self.send(origin, &Frame::error(Some(seq), &error));
        }
    }

    fn remove_overrun(&mut self) {
        while let Some(node) = self.overrun.pop_first() {
            self.remove(node);
        }
    }

    // --- Sending ---

    fn send(&mut self, to: NodeId, frame: &Frame) {
        match frame.encode() {
            Ok(encoded) => self.send_encoded(to, encoded.into()),
            // Every list in a frame of the router has a limit that keeps the frame small enough. If
            // one does not, the node must not go on with a gap.
            Err(_) => {
                self.overrun.insert(to);
            }
        }
    }

    fn send_encoded(&mut self, to: NodeId, frame: Arc<[u8]>) {
        let is_sent = self
            .peers
            .get(&to)
            .is_none_or(|peer| peer.outbox.send_encoded(frame).is_ok());
        if !is_sent {
            self.overrun.insert(to);
        }
    }

    fn answer(&mut self, to: NodeId, request: u64, result: Result<(), MeshError>) {
        let frame = match result {
            Ok(()) => Frame::Ack { request },
            Err(error) => Frame::error(Some(request), &error),
        };
        self.send(to, &frame);
        self.remove_overrun();
    }

    // --- Policy ---

    /// Asks the policy whether a connected node itself may do something.
    fn authorize(
        &self,
        node: &NodeId,
        target: &Target,
        caps: MeshCap,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let peer = self.peers.get(node).ok_or(MeshError::Closed)?;
        let access = Access {
            member: None,
            target,
            caps,
            task: None,
        };
        self.policy
            .authorize(&peer.token, &access, now_ms)
            .map(|_| ())
    }

    fn permits(&self, node: &NodeId, target: &Target, caps: MeshCap, now_ms: u64) -> bool {
        self.authorize(node, target, caps, now_ms).is_ok()
    }

    /// Takes over a newer policy. Nodes that it revokes are cut off at once. Others may have to
    /// renew their credentials, and see from then on what the new policy lets them see.
    pub(super) fn adopt_policy(
        &mut self,
        policy: &Arc<SignedPolicy>,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        if !self.policy.adopt(policy)? {
            return Ok(());
        }
        let old = self.signed_policy.replace(Arc::clone(policy));
        let encoded: Arc<[u8]> = Frame::RevokeEpoch(Box::new(SignedPolicy::clone(policy)))
            .encode()?
            .into();
        for node in self.connected_nodes() {
            self.send_encoded(node, Arc::clone(&encoded));
        }
        self.check_credentials(now_ms);
        // Most changes are about one node, and the others then do not have to hear it all again.
        let concerned = old.and_then(|old| policy.snapshot.concerned_since(&old.snapshot));
        for node in self.connected_nodes() {
            let is_concerned = concerned.as_ref().is_none_or(|some| some.contains(&node));
            // Whoever has to renew its credential sees the changes after that.
            let is_current = self
                .peers
                .get(&node)
                .is_some_and(|peer| peer.stale_since_ms.is_none());
            if is_concerned && is_current {
                self.refresh_view(node, now_ms);
            }
        }
        self.remove_overrun();
        Ok(())
    }

    /// The channels that a node may use.
    fn visible_channels(&self, node: &NodeId, now_ms: u64) -> Vec<ChannelRecord> {
        self.channels
            .values()
            .filter(|channel| {
                let target = Target::Channel(channel.name.clone());
                self.permits(node, &target, MeshCap::SEND_A2A, now_ms)
            })
            .cloned()
            .collect()
    }

    /// Shows a node everything that it may know now, because its rights can have changed.
    fn refresh_view(&mut self, node: NodeId, now_ms: u64) {
        let channels = self.visible_channels(&node, now_ms);
        self.send(node, &Frame::Channels(channels));
        self.show_rosters(node, now_ms);
    }

    /// Removes nodes whose credentials are revoked, or were not renewed in time.
    fn check_credentials(&mut self, now_ms: u64) {
        for node in self.connected_nodes() {
            let Some(peer) = self.peers.get_mut(&node) else {
                continue;
            };
            let Err(error) = self.policy.check_credential(&peer.token, now_ms) else {
                continue;
            };
            let since = *peer.stale_since_ms.get_or_insert(now_ms);
            let may_renew = error.code() == ErrorCode::StaleCredential
                && now_ms.saturating_sub(since) < RENEWAL_TIME_MS;
            if !may_renew {
                let generation = peer.generation;
                self.expel(node, generation, &error);
            }
        }
    }

    pub(super) fn renew(
        &mut self,
        node: NodeId,
        generation: u64,
        request: u64,
        token: VerifiedToken,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        self.peer(node, generation)?;
        let result = self.policy.check_credential(&token, now_ms);
        let mut held = Vec::new();
        if result.is_ok() {
            let peer = self.peer(node, generation)?;
            peer.token = token;
            if peer.stale_since_ms.take().is_some() {
                held = std::mem::take(&mut peer.held);
                self.refresh_view(node, now_ms);
            }
        }
        for event in held {
            self.pass_event(node, event, now_ms);
        }
        self.answer(node, request, result);
        Ok(())
    }

    /// Does what has to be done from time to time.
    pub(super) fn check(&mut self, now_ms: u64) {
        self.check_credentials(now_ms);
        for peer in self.peers.values_mut() {
            peer.pending
                .retain(|_, pending| pending.expires_at_ms > now_ms);
        }
        self.check_waits(now_ms);
        self.remove_overrun();
    }

    // --- Services ---

    pub(super) fn register(
        &mut self,
        node: NodeId,
        generation: u64,
        request: u64,
        service: ServiceRecord,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        self.peer(node, generation)?;
        if service.node != node {
            return Err(MeshError::malformed(
                "service",
                "it belongs to another node",
            ));
        }
        let target = Target::Service(service.name.clone());
        let result = self
            .authorize(&node, &target, MeshCap::EXPOSE_SERVICE, now_ms)
            .and_then(|()| {
                let services = &mut self.peer(node, generation)?.services;
                if !services.contains_key(&service.name) && services.len() >= MAX_SERVICES_PER_NODE
                {
                    return Err(MeshError::LimitReached {
                        what: "services of one node",
                        limit: MAX_SERVICES_PER_NODE,
                    });
                }
                services.insert(service.name.clone(), service);
                Ok(())
            });
        self.answer(node, request, result);
        Ok(())
    }

    pub(super) fn withdraw(
        &mut self,
        node: NodeId,
        generation: u64,
        request: u64,
        service: &ServiceName,
    ) -> Result<(), MeshError> {
        let services = &mut self.peer(node, generation)?.services;
        let result = services
            .remove(service)
            .map(|_| ())
            .ok_or_else(|| MeshError::not_found("service", service));
        self.answer(node, request, result);
        Ok(())
    }

    /// Lists the services that match a pattern, as far as the node may know about them.
    pub(super) fn discover(
        &mut self,
        node: NodeId,
        generation: u64,
        request: u64,
        pattern: &TargetPattern,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        self.peer(node, generation)?;
        let mut services: Vec<_> = self
            .peers
            .values()
            .flat_map(|peer| peer.services.values())
            .filter(|service| {
                let target = Target::Service(service.name.clone());
                pattern.matches(&target)
                    && self.permits(&node, &target, MeshCap::DISCOVER, now_ms)
                    && self.permits(&service.node, &target, MeshCap::EXPOSE_SERVICE, now_ms)
            })
            .take(MAX_DISCOVERED.saturating_add(1))
            .cloned()
            .collect();
        let is_complete = services.len() <= MAX_DISCOVERED;
        services.truncate(MAX_DISCOVERED);
        self.send(
            node,
            &Frame::Services {
                request,
                services,
                is_complete,
            },
        );
        self.remove_overrun();
        Ok(())
    }
}
