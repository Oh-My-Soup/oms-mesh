//! Keeps a router that is not part of the control plane connected to it.

use std::{sync::Arc, time::Duration};

use tokio::{sync::Notify, time::sleep};

use super::Router;
use crate::{
    access::{MeshAccess, Place},
    control_plane::{ControlPlaneLink, unexpected},
    data_dir::DataDir,
    error::MeshError,
    identity::MeshIdentity,
    protocol::{Frame, IDLE_DEADLINE, Outbox, REPLY_DEADLINE, connect},
    report::Report,
    runtime::{Backoff, refresh_after},
    transport::Endpoint,
};

/// The number of the only request on the connection.
const REQUEST: u64 = 1;

/// Settings of a router that runs on its own.
#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub mesh: MeshAccess,
    /// Where nodes can reach the router. The control plane tells them when they need it.
    pub announce: Endpoint,
}

/// A router and its connection to the control plane.
#[derive(Debug)]
pub(crate) struct RouterLink {
    router: Router,
    identity: MeshIdentity,
    control_plane: ControlPlaneLink,
    announce: Endpoint,
    /// When the first credential has to be renewed.
    lifetime: Duration,
    /// A new policy has made the credential useless before its time.
    renewal_wanted: Notify,
    _dir: Option<DataDir>,
}

impl RouterLink {
    /// Joins the mesh.
    pub(crate) async fn join(
        config: RouterConfig,
        clock: Arc<dyn oms_sdk::Clock>,
    ) -> Result<Self, MeshError> {
        if config.announce.is_wildcard() {
            return Err(MeshError::invalid(
                "address",
                format!(
                    "nodes cannot connect to `{}`, so the router has to announce another one",
                    config.announce
                ),
            ));
        }
        let place = Place::open(&config.mesh, clock.now_unix_ms()).await?;
        let control_plane = place.link();
        let enrollment = control_plane
            .enroll(
                &place.identity,
                config.mesh.name,
                config.mesh.invite.as_ref(),
            )
            .await?;
        place.remember(None)?;
        let lifetime = refresh_after(&enrollment.token, clock.now_unix_ms());
        let router = Router::new(place.identity.clone(), enrollment.trust_root, clock);
        router.adopt_policy(&Arc::new(enrollment.policy))?;
        router.set_credential(enrollment.token);
        Ok(Self {
            router,
            identity: place.identity,
            control_plane,
            announce: config.announce,
            lifetime,
            renewal_wanted: Notify::new(),
            _dir: place.dir,
        })
    }

    pub(crate) fn router(&self) -> &Router {
        &self.router
    }

    /// Runs until it is dropped. A lost connection is opened again.
    pub(crate) async fn run(self, report: Report) {
        tokio::join!(self.renew_credentials(&report), self.follow_policy(&report));
    }

    async fn renew_credentials(&self, report: &Report) {
        let mut wait = self.lifetime;
        let mut backoff = Backoff::new();
        loop {
            tokio::select! {
                () = sleep(wait) => {}
                () = self.renewal_wanted.notified() => {}
            }
            match self.renew().await {
                Ok(lifetime) => {
                    wait = lifetime;
                    backoff = Backoff::new();
                }
                Err(error) => {
                    let what = "the credential of the router was not renewed";
                    wait = backoff.failed(report, what, &error);
                }
            }
        }
    }

    /// Gets a new credential and returns when to get the next one.
    async fn renew(&self) -> Result<Duration, MeshError> {
        let enrollment = self.control_plane.refresh(&self.identity).await?;
        // Nodes have to know the policy that the credential was issued under.
        self.router.adopt_policy(&Arc::new(enrollment.policy))?;
        let lifetime = refresh_after(&enrollment.token, self.router.now_ms());
        self.router.set_credential(enrollment.token);
        Ok(lifetime)
    }

    async fn follow_policy(&self, report: &Report) {
        let mut backoff = Backoff::new();
        loop {
            let ended = self.watch(report, &mut backoff).await;
            let error = ended.err().unwrap_or(MeshError::Closed);
            let pause = backoff.failed(report, "no connection to the control plane", &error);
            sleep(pause).await;
        }
    }

    async fn watch(&self, report: &Report, backoff: &mut Backoff) -> Result<(), MeshError> {
        let endpoint = self
            .control_plane
            .endpoint()
            .ok_or(MeshError::NotConnected)?;
        let stream = endpoint.connect().await?;
        let mut connection = connect(stream, &self.identity, self.control_plane.node()).await?;
        let hello = Frame::WatchPolicy {
            request: REQUEST,
            endpoint: self.announce.clone(),
        };
        connection.writer.send(&hello).await?;
        match connection.reader.receive(REPLY_DEADLINE).await? {
            Some(Frame::Ack { .. }) => *backoff = Backoff::new(),
            Some(other) => {
                let refusal = unexpected(other);
                self.router.close(&refusal);
                return Err(refusal);
            }
            None => return Err(MeshError::Closed),
        }
        let mut reader = connection.reader;
        // The line stays empty. It only sends heartbeats.
        let (_outbox, sending) = Outbox::new(connection.writer);
        let receiving = async {
            while let Some(frame) = reader.receive(IDLE_DEADLINE).await? {
                match frame {
                    Frame::Heartbeat => {}
                    Frame::RevokeEpoch(policy) => {
                        self.router.adopt_policy(&Arc::from(policy))?;
                        if !self.router.has_good_credential() {
                            self.renewal_wanted.notify_one();
                        }
                    }
                    Frame::RouterActive(true) => {
                        report.note("nodes use this router now");
                        self.router.open();
                    }
                    Frame::RouterActive(false) => {
                        report.note("nodes use another router, so this one stands by");
                        self.router.close(&MeshError::InactiveRouter);
                    }
                    other => return Err(unexpected(other)),
                }
            }
            Ok(())
        };
        tokio::select! {
            ended = sending.run() => ended,
            ended = receiving => ended,
        }
    }
}
