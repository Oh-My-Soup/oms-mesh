//! The router: it connects nodes that cannot reach each other.
//!
//! Every node opens one connection to the router, so it works behind address translation and
//! firewalls. The router knows the members, channels and services of all connected nodes. Before it
//! passes anything on or tells anybody about it, it asks the policy.
//!
//! A router is not trusted with the content of messages in one respect: it can read them and lose
//! them, but the receiving node notices if it changes, invents or repeats one.
//!
//! Nodes at different routers do not see each other, so all nodes of a mesh use the same one. Other
//! routers stand by, and the control plane lets one of them take over when it is gone.

mod directory;
mod link;

use std::{
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use oms_sdk::Clock;
use tokio::time::{MissedTickBehavior, interval};

use self::directory::{Directory, NewPeer};
pub use self::link::RouterConfig;
pub(crate) use self::link::RouterLink;
use crate::{
    error::MeshError,
    identity::{MeshIdentity, NodeId, PublicKey},
    policy::SignedPolicy,
    protocol::{Attach, Connection, Frame, IDLE_DEADLINE, Outbox},
    runtime::{Background, lock},
    token::{MeshToken, VerifiedToken},
};

/// How often the router looks for waits that cannot end and for credentials that have expired.
const CHECK_INTERVAL: Duration = Duration::from_secs(1);

struct Inner {
    identity: MeshIdentity,
    trust_root: PublicKey,
    clock: Arc<dyn Clock>,
    directory: Mutex<Directory>,
}

/// Relays between nodes. Copies refer to the same router.
#[derive(Clone)]
pub struct Router(Arc<Inner>);

impl fmt::Debug for Router {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Router")
            .field("node", &self.node())
            .finish_non_exhaustive()
    }
}

impl Router {
    /// Creates a router that trusts the policy of one control plane. It accepts nobody until it is
    /// opened.
    pub(crate) fn new(
        identity: MeshIdentity,
        trust_root: PublicKey,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let now_ms = clock.now_unix_ms();
        Self(Arc::new(Inner {
            directory: Mutex::new(Directory::new(trust_root, now_ms)),
            identity,
            trust_root,
            clock,
        }))
    }

    pub fn node(&self) -> NodeId {
        self.0.identity.node_id()
    }

    pub(crate) fn identity(&self) -> &MeshIdentity {
        &self.0.identity
    }

    /// The nodes that are connected at the moment.
    pub fn connected_nodes(&self) -> Vec<NodeId> {
        lock(&self.0.directory).connected_nodes()
    }

    /// Takes over a newer policy, passes it on, and cuts off every node that it revokes.
    pub(crate) fn adopt_policy(&self, policy: &Arc<SignedPolicy>) -> Result<(), MeshError> {
        lock(&self.0.directory).adopt_policy(policy, self.now_ms())
    }

    /// Sets the credential that shows nodes that this router may relay. The control plane itself
    /// needs none.
    pub(crate) fn set_credential(&self, credential: MeshToken) {
        lock(&self.0.directory).set_credential(credential);
    }

    fn has_good_credential(&self) -> bool {
        lock(&self.0.directory).has_good_credential(&self.0.trust_root, self.now_ms())
    }

    pub(crate) fn open(&self) {
        lock(&self.0.directory).open();
    }

    fn close(&self, reason: &MeshError) {
        lock(&self.0.directory).close(reason);
    }

    fn now_ms(&self) -> u64 {
        self.0.clock.now_unix_ms()
    }

    /// Looks regularly for whatever needs attention without a message, until the result is dropped.
    pub(crate) fn watch_over(&self) -> Background {
        let router = self.clone();
        Background::spawn(async move {
            let mut checks = interval(CHECK_INTERVAL);
            checks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                checks.tick().await;
                lock(&router.0.directory).check(router.now_ms());
            }
        })
    }

    /// Serves a node until its connection ends. `request` is the number of its [`Attach`].
    pub(crate) async fn serve(
        &self,
        connection: Connection,
        request: u64,
        attach: Attach,
    ) -> Result<(), MeshError> {
        let peer = connection.peer();
        let (outbox, sending) = Outbox::new(connection.writer);
        let generation = match self.admit(peer, request, attach, &outbox) {
            Ok(generation) => generation,
            Err(error) => {
                outbox.send(&Frame::error(Some(request), &error))?;
                drop(outbox);
                sending.run().await?;
                return Err(error);
            }
        };
        // Only the directory holds the line now. The connection ends when it removes the node.
        drop(outbox);
        let _admission = Admission {
            router: self,
            peer,
            generation,
        };
        let mut reader = connection.reader;
        let receiving = async {
            while let Some(frame) = reader.receive(IDLE_DEADLINE).await? {
                if let Err(error) = self.receive(peer, generation, frame) {
                    lock(&self.0.directory).expel(peer, generation, &error);
                    // The connection ends as soon as the reason is sent.
                    std::future::pending::<()>().await;
                }
            }
            Ok(())
        };
        tokio::select! {
            ended = sending.run() => ended,
            ended = receiving => ended,
        }
    }

    fn admit(
        &self,
        peer: NodeId,
        request: u64,
        attach: Attach,
        outbox: &Outbox,
    ) -> Result<u64, MeshError> {
        let token = self.credential_of(peer, &attach.token)?;
        attach.certificate.verify(&self.0.trust_root)?;
        if attach.certificate.node != peer {
            return Err(MeshError::WrongPeer {
                expected: attach.certificate.node,
                actual: peer,
            });
        }
        let new = NewPeer {
            certificate: attach.certificate,
            token,
            session: attach.session,
            outbox: outbox.clone(),
        };
        lock(&self.0.directory).attach(request, new, self.now_ms())
    }

    /// Checks the signatures of a credential, and that it belongs to the node that presents it.
    fn credential_of(&self, peer: NodeId, token: &MeshToken) -> Result<VerifiedToken, MeshError> {
        let token = token.verify(&self.0.trust_root)?;
        if token.holder() != peer {
            return Err(MeshError::WrongPeer {
                expected: token.holder(),
                actual: peer,
            });
        }
        Ok(token)
    }

    /// Handles a frame. An error means that the node does not follow the protocol, while a request
    /// that is only refused gets an answer.
    fn receive(&self, peer: NodeId, generation: u64, frame: Frame) -> Result<(), MeshError> {
        let now_ms = self.now_ms();
        // Signatures are checked without holding the lock, because that takes some time.
        match frame {
            Frame::Heartbeat => Ok(()),
            Frame::Renew { request, token } => {
                let token = self.credential_of(peer, &token)?;
                lock(&self.0.directory).renew(peer, generation, request, token, now_ms)
            }
            Frame::RelayEnvelope(envelope) => {
                let opened = envelope.open(&self.0.trust_root, now_ms);
                let mut directory = lock(&self.0.directory);
                directory.relay(peer, generation, envelope, opened, now_ms)
            }
            Frame::RelayReply(reply) => lock(&self.0.directory).pass_reply(peer, generation, reply),
            Frame::RosterSync(sync) => {
                lock(&self.0.directory).update_roster(peer, generation, *sync, now_ms)
            }
            Frame::RegisterService { request, service } => {
                lock(&self.0.directory).register(peer, generation, request, service, now_ms)
            }
            Frame::WithdrawService { request, service } => {
                lock(&self.0.directory).withdraw(peer, generation, request, &service)
            }
            Frame::DiscoverServices { request, pattern } => {
                lock(&self.0.directory).discover(peer, generation, request, &pattern, now_ms)
            }
            _ => Err(MeshError::malformed(
                "frame",
                "a router does not expect it from a node",
            )),
        }
    }
}

/// Removes a node from the directory when its connection has ended.
struct Admission<'a> {
    router: &'a Router,
    peer: NodeId,
    generation: u64,
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        lock(&self.router.0.directory).detach(self.peer, self.generation);
    }
}
