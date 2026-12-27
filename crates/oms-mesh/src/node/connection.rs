//! Keeps the connection to a router and the credential of the node.

use std::{
    collections::BTreeSet,
    pin::pin,
    sync::{Arc, atomic::Ordering},
};

use tokio::time::{Duration, sleep, timeout};

use super::{Inner, Link, RouterChoice, State, assigned_router, outgoing::NodeUplink};
use crate::{
    address::{ChannelName, MemberId},
    caps::MeshCap,
    channels::Outgoing,
    control_plane::unexpected,
    error::{ErrorCode, MeshError},
    identity::NodeId,
    policy::{Access, PolicyView, SignedPolicy, Target},
    protocol::{
        Attach, ChannelEvent, EnvelopeBody, EnvelopeTarget, Frame, FrameReader, FrameWriter,
        IDLE_DEADLINE, Outbox, REPLY_DEADLINE, RosterSync, connect,
    },
    roster::{ChannelRecord, MemberRecord},
    runtime::{Backoff, lock, refresh_after},
    token::{MeshToken, VerifiedToken},
    transport::RawStream,
};

/// The number of the first request on a connection. All others come from the counter of the node.
const ATTACH: u64 = 0;
/// How often the node asks the control plane for the policy at least. A router that hides a change
/// can do so only for this long.
const POLICY_CHECK_INTERVAL: Duration = Duration::from_mins(5);
/// How long a router can go on with a credential that it has to renew.
const ROUTER_RENEWAL_TIME_MS: u64 = 60_000;

/// A connection to a router that has taken this node in.
struct Line {
    router: NodeId,
    /// The credential that this node has shown.
    token: MeshToken,
    /// The credential of the router.
    credential: Option<VerifiedToken>,
    channels: Vec<ChannelRecord>,
    reader: FrameReader,
    writer: FrameWriter,
}

/// Fails unless the policy lets the holder of a credential relay.
fn may_relay(
    policy: &PolicyView,
    credential: &VerifiedToken,
    now_ms: u64,
) -> Result<(), MeshError> {
    let access = Access {
        member: None,
        target: &Target::Relay,
        caps: MeshCap::ROUTE_RELAY,
        task: None,
    };
    policy.authorize(credential, &access, now_ms).map(|_| ())
}

impl Inner {
    /// Connects to a router again and again, until the node leaves.
    pub(super) async fn keep_connected(self: Arc<Self>) {
        let mut backoff = Backoff::new();
        loop {
            let ended = self.connect_once(&mut backoff).await;
            self.disconnect();
            if self.has_left.load(Ordering::Acquire) {
                return;
            }
            let error = ended.err().unwrap_or(MeshError::Closed);
            let pause = backoff.failed(&self.report, "no connection to the mesh", &error);
            sleep(pause).await;
        }
    }

    async fn connect_once(self: &Arc<Self>, backoff: &mut Backoff) -> Result<(), MeshError> {
        let found = self.find_router().await?;
        let known = self.adopt_channels(found.channels).await;
        *backoff = Backoff::new();

        let mut reader = found.reader;
        let (outbox, sending) = Outbox::new(found.writer);
        let link = Link {
            router: found.router,
            credential: found.credential,
            stale_since_ms: None,
            outbox,
        };
        self.begin(link, &found.token, &known)?;
        let receiving = async {
            while let Some(frame) = reader.receive(IDLE_DEADLINE).await? {
                self.receive(frame).await?;
            }
            Ok(())
        };
        let reporting = async {
            loop {
                self.bus.roster_changed().await;
                self.send_changes(&mut lock(&self.state))?;
            }
        };
        tokio::select! {
            ended = sending.run() => ended,
            ended = receiving => ended,
            ended = reporting => ended,
        }
    }

    async fn find_router(&self) -> Result<Line, MeshError> {
        match self.try_router().await {
            Ok(line) => return Ok(line),
            Err(error) => self
                .report
                .detail("the router does not take this node in", &error),
        }
        // Nodes may use another router by now, or this node needs a new credential.
        self.refresh().await?;
        self.try_router().await
    }

    async fn try_router(&self) -> Result<Line, MeshError> {
        let router = match &self.router {
            RouterChoice::Local(server) => {
                return self.attach(server.connect(), server.node()).await;
            }
            RouterChoice::Fixed(router) => router.clone(),
            RouterChoice::Assigned => lock(&self.state)
                .router
                .clone()
                .ok_or(MeshError::NoRouter)?,
        };
        self.attach(router.endpoint.connect().await?, router.node)
            .await
    }

    async fn attach(&self, stream: RawStream, router: NodeId) -> Result<Line, MeshError> {
        let mut connection = connect(stream, &self.identity, router).await?;
        let (token, certificate) = {
            let state = lock(&self.state);
            (state.token.clone(), state.certificate.clone())
        };
        let attach = Attach {
            token: token.clone(),
            certificate,
            session: self.bus.session(),
        };
        let hello = Frame::Attach {
            request: ATTACH,
            attach: Box::new(attach),
        };
        let attaching = async {
            connection.writer.send(&hello).await?;
            loop {
                match connection.reader.receive(REPLY_DEADLINE).await? {
                    Some(Frame::RevokeEpoch(policy)) => self.adopt_policy(&policy)?,
                    Some(Frame::Attached { attached, .. }) => return Ok(*attached),
                    Some(Frame::Heartbeat) => {}
                    Some(other) => return Err(unexpected(other)),
                    None => return Err(MeshError::Closed),
                }
            }
        };
        // A router that only shows signs of life must not keep the node away from the next one.
        let attached = timeout(REPLY_DEADLINE, attaching)
            .await
            .map_err(|_| MeshError::Timeout("the answer of the router"))??;
        Ok(Line {
            router,
            token,
            credential: self.check_router(router, attached.credential.as_ref())?,
            channels: attached.channels,
            reader: connection.reader,
            writer: connection.writer,
        })
    }

    /// Checks that a router may relay. The control plane may in any case.
    fn check_router(
        &self,
        router: NodeId,
        credential: Option<&MeshToken>,
    ) -> Result<Option<VerifiedToken>, MeshError> {
        if router == self.trust_root.node_id() {
            return Ok(None);
        }
        let token = credential
            .ok_or_else(|| MeshError::malformed("answer", "the router has no credential"))?
            .verify(&self.trust_root)?;
        if token.holder() != router {
            return Err(MeshError::WrongPeer {
                expected: router,
                actual: token.holder(),
            });
        }
        may_relay(&lock(&self.policy), &token, self.bus.now_ms())?;
        Ok(Some(token))
    }

    /// Tells the router about channels of this node that it does not know.
    pub(super) fn announce_channels(&self, state: &mut State, known: &BTreeSet<ChannelName>) {
        for channel in self.bus.channels() {
            if channel.archived || known.contains(&channel.name) {
                continue;
            }
            let event = ChannelEvent::Create {
                topic: channel.topic,
                created_by: channel.created_by,
            };
            let announcement = Outgoing {
                from: MemberId::main(),
                from_key: None,
                credential: None,
                local_ancestors: Vec::new(),
                to: EnvelopeTarget::Channel(channel.name),
                body: EnvelopeBody::ChannelEvent(event),
            };
            self.announce(state, announcement);
        }
    }

    /// Takes over the channels of the router and returns their names.
    pub(super) async fn adopt_channels(
        &self,
        channels: Vec<ChannelRecord>,
    ) -> BTreeSet<ChannelName> {
        let mut known = BTreeSet::new();
        for channel in channels {
            known.insert(channel.name.clone());
            if let Err(error) = self.bus.adopt_channel(channel).await {
                self.report
                    .problem("a channel of the mesh is missing", &error);
            }
        }
        known
    }

    /// Starts to exchange messages: tells the router about the members, channels and services here.
    /// `token` is the credential that the router has seen.
    fn begin(
        self: &Arc<Self>,
        link: Link,
        token: &MeshToken,
        known: &BTreeSet<ChannelName>,
    ) -> Result<(), MeshError> {
        let router = link.router;
        let mut state = lock(&self.state);
        if let Some(credential) = &link.credential {
            state.note_enrolled(credential.subject());
        }
        state.link = Some(link);
        // Members can send only after this, and then wait for the lock.
        let members = self.bus.connect(Arc::new(NodeUplink::new(self)));
        self.send_roster(&mut state, true, members, Vec::new())?;
        if state.token != *token {
            state.send_renewal()?;
        }
        // What was on its way when the last connection ended is lost.
        self.renew_workers(&mut state, |_, _| true);
        self.announce_channels(&mut state, known);
        state.register_offers()?;
        drop(state);
        self.connected.send_replace(Some(router));
        Ok(())
    }

    /// Forgets the connection and everybody beyond it.
    pub(super) fn disconnect(&self) {
        self.connected.send_replace(None);
        // Whoever waits for an answer gets an error when these are dropped.
        let (pending, stalled) = {
            let mut state = lock(&self.state);
            state.link = None;
            state.sessions.clear();
            state.clear_router_removed_hints();
            let mut pending = std::mem::take(&mut state.pending);
            let stalled = std::mem::take(&mut state.stalled);
            self.retain_uncertain_spawns(&mut state, &mut pending);
            state.ended_confirmed_spawns.clear();
            (pending, stalled)
        };
        drop((pending, stalled));
        self.bus.disconnect();
    }

    // --- Roster ---

    /// Puts changes of the members here in line. This happens before every other message, so nobody
    /// learns about the effect of a message before its cause.
    pub(super) fn send_changes(&self, state: &mut State) -> Result<(), MeshError> {
        let (members, removed) = self.bus.take_changes();
        if members.is_empty() && removed.is_empty() {
            return Ok(());
        }
        self.send_roster(state, false, members, removed)
    }

    fn send_roster(
        &self,
        state: &mut State,
        complete: bool,
        members: Vec<MemberRecord>,
        removed: Vec<MemberId>,
    ) -> Result<(), MeshError> {
        let link = state.link.as_ref().ok_or(MeshError::NotConnected)?;
        link.outbox.send(&Frame::RosterSync(Box::new(RosterSync {
            node: state.certificate.clone(),
            session: self.bus.session(),
            complete,
            members,
            removed,
            left: false,
        })))
    }

    // --- Policy and credential ---

    pub(super) fn adopt_policy(&self, policy: &SignedPolicy) -> Result<(), MeshError> {
        let is_new = lock(&self.policy).adopt(policy)?;
        if is_new {
            self.check_link(&mut lock(&self.state));
            self.refresh_wanted.notify_one();
        }
        Ok(())
    }

    /// Takes over the new credential of the router. An error ends the connection.
    pub(super) fn adopt_router_credential(&self, credential: &MeshToken) -> Result<(), MeshError> {
        let router = lock(&self.state)
            .link
            .as_ref()
            .map(|link| link.router)
            .ok_or(MeshError::NotConnected)?;
        let credential = self.check_router(router, Some(credential))?;
        let mut state = lock(&self.state);
        if let Some(token) = &credential {
            state.note_enrolled(token.subject());
        }
        if let Some(link) = &mut state.link {
            link.credential = credential;
            link.stale_since_ms = None;
        }
        Ok(())
    }

    /// Ends the connection if the router may not relay any more, or if the other nodes use another
    /// one by now. If only its credential is out of date, it has some time to get a new one.
    fn check_link(&self, state: &mut State) {
        let Some(link) = &mut state.link else {
            return;
        };
        if let (RouterChoice::Assigned, Some(router)) = (&self.router, &state.router) {
            if router.node != link.router {
                self.report.detail(
                    "the node moves to another router",
                    &MeshError::InactiveRouter,
                );
                state.link = None;
                return;
            }
        }
        let Some(credential) = &link.credential else {
            return;
        };
        let now_ms = self.bus.now_ms();
        let checked = may_relay(&lock(&self.policy), credential, now_ms);
        let Err(error) = checked else {
            link.stale_since_ms = None;
            return;
        };
        let since = *link.stale_since_ms.get_or_insert(now_ms);
        let may_renew = error.code() == ErrorCode::StaleCredential
            && now_ms.saturating_sub(since) < ROUTER_RENEWAL_TIME_MS;
        if !may_renew {
            self.report
                .problem("the router may not relay any more", &error);
            // The connection ends as soon as nobody can put frames in its line.
            state.link = None;
        }
    }

    /// Waits until the credential of this node is good. Work is not asked for again after an error of
    /// the router, and what a worker gets is only as good as this credential.
    pub(super) async fn await_credential(&self) -> Result<(), MeshError> {
        let mut too_late = pin!(sleep(REPLY_DEADLINE));
        loop {
            let renewed = self.renewed.notified();
            let checked = self.check_own_credential(&lock(&self.state));
            match checked {
                Err(error) if error.code() == ErrorCode::StaleCredential => {
                    self.refresh_wanted.notify_one();
                    tokio::select! {
                        () = renewed => {}
                        () = too_late.as_mut() => return Err(error),
                    }
                }
                checked => return checked,
            }
        }
    }

    fn check_own_credential(&self, state: &State) -> Result<(), MeshError> {
        let token = state.token.verify(&self.trust_root)?;
        lock(&self.policy).check_credential(&token, self.bus.now_ms())
    }

    /// Whether the credential was issued before the last time that credentials of some node were
    /// revoked. It can still be good itself, but not what this node passes on to a worker there.
    fn precedes_revocation(&self, state: &State) -> bool {
        state.token.grant().revocation_epoch < lock(&self.policy).revocation_epoch()
    }

    /// Renews the credential in time, and as soon as somebody refuses it.
    pub(super) async fn keep_credential(self: Arc<Self>) {
        let mut backoff = Backoff::new();
        let mut due = pin!(sleep(self.time_to_refresh()));
        loop {
            let is_due = tokio::select! {
                () = due.as_mut() => true,
                () = self.refresh_wanted.notified() => false,
            };
            let is_good = {
                let state = lock(&self.state);
                let has_stalled_own = state
                    .stalled
                    .iter()
                    .any(super::outgoing::Letter::has_node_credential);
                !has_stalled_own
                    && self.check_own_credential(&state).is_ok()
                    && !self.precedes_revocation(&state)
            };
            if is_good && !is_due {
                self.resend_stalled(&mut lock(&self.state));
                continue;
            }
            let pause = match self.refresh().await {
                Ok(()) => {
                    backoff = Backoff::new();
                    self.time_to_refresh()
                }
                Err(error) => backoff.failed(
                    &self.report,
                    "the credential of this node was not renewed",
                    &error,
                ),
            };
            due.set(sleep(pause));
        }
    }

    fn time_to_refresh(&self) -> Duration {
        refresh_after(&lock(&self.state).token, self.bus.now_ms()).min(POLICY_CHECK_INTERVAL)
    }

    /// Gets a new credential, the present policy and the router from the control plane.
    /// Passes the credential on to the router and to workers elsewhere.
    pub(super) async fn refresh(&self) -> Result<(), MeshError> {
        let enrollment = self.control_plane.refresh(&self.identity).await?;
        let router = assigned_router(&self.control_plane, &enrollment);
        let mut state = lock(&self.state);
        lock(&self.policy).adopt(&enrollment.policy)?;
        state.token = enrollment.token;
        self.renewed.notify_waiters();
        state.router = router;
        self.check_link(&mut state);
        if state.link.is_some() {
            state.send_renewal()?;
            self.renew_workers(&mut state, |_, giver| giver.is_none());
            self.resend_stalled(&mut state);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use oms_sdk::SystemClock;

    use super::*;
    use crate::{
        node::test_mesh::{TestMesh, identity},
        protocol::{HEARTBEAT_INTERVAL, accept},
    };

    /// The node would never ask for another router otherwise, even if this one is revoked.
    #[tokio::test(start_paused = true)]
    async fn a_router_that_only_shows_signs_of_life_is_given_up() {
        let (laptop, router) = (identity(2), identity(3));
        let mesh = TestMesh::start(Arc::new(SystemClock), &[(&laptop, "laptop")], Vec::new()).await;
        let node = mesh.node(&laptop, RouterChoice::Assigned).await;
        let (near, far) = RawStream::pair();
        let expected = router.node_id();
        tokio::spawn(async move {
            let mut connection = accept(far, &router).await.unwrap();
            while connection.writer.send(&Frame::Heartbeat).await.is_ok() {
                sleep(HEARTBEAT_INTERVAL).await;
            }
        });
        let attaching = node.inner.attach(near, expected);
        let attached = timeout(REPLY_DEADLINE * 2, attaching).await.unwrap();
        let error = attached.err().unwrap();
        assert!(matches!(error, MeshError::Timeout(_)), "{error}");
    }
}
