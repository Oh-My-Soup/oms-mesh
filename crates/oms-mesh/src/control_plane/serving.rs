//! Connections to the control plane: short ones for requests, and one that stays for each router.

use std::sync::Arc;

use super::ControlPlane;
use crate::{
    caps::MeshCap,
    error::MeshError,
    policy::{SignedPolicy, Target},
    protocol::{Connection, Frame, HANDSHAKE_DEADLINE, IDLE_DEADLINE, Outbox},
    transport::Endpoint,
};

impl ControlPlane {
    /// Answers the requests of a node until it closes the connection.
    ///
    /// The first refusal ends the connection. Whoever tries out secrets has to authenticate again
    /// for each one.
    pub(crate) async fn serve(
        &self,
        mut connection: Connection,
        first: Frame,
    ) -> Result<(), MeshError> {
        let peer = connection.peer();
        let mut next = Some(first);
        while let Some(frame) = next {
            let answer = self.answer(peer, frame).await.ok_or_else(|| {
                MeshError::malformed("frame", "a control plane does not expect it")
            })?;
            connection.writer.send(&answer).await?;
            if matches!(answer, Frame::Error { .. }) {
                break;
            }
            next = connection.reader.receive(HANDSHAKE_DEADLINE).await?;
        }
        Ok(())
    }

    /// Sends every new policy to a router and tells it whether nodes use it, until its connection
    /// ends or it may not relay any more.
    pub(crate) async fn serve_router(
        &self,
        connection: Connection,
        request: u64,
        endpoint: Endpoint,
    ) -> Result<(), MeshError> {
        let peer = connection.peer();
        let mut policy = self.watch_policy();
        let mut reader = connection.reader;
        let mut writer = connection.writer;
        let listing = match self.admit_router(peer, endpoint) {
            Ok(listing) => listing,
            Err(error) => {
                writer.send(&Frame::error(Some(request), &error)).await?;
                return Err(error);
            }
        };
        writer.send(&Frame::Ack { request }).await?;
        let (outbox, sending) = Outbox::new(writer);
        let feeding = async {
            loop {
                let signed = Arc::clone(&policy.borrow_and_update());
                self.authorize(peer, &Target::Relay, MeshCap::ROUTE_RELAY)?;
                let frame = Frame::RevokeEpoch(Box::new(SignedPolicy::clone(&signed)));
                outbox.send(&frame)?;
                if policy.changed().await.is_err() {
                    return Ok(());
                }
            }
        };
        let assigning = async {
            let mut routers = listing.watch();
            let mut last = None;
            loop {
                let is_active = listing.is_first(&routers.borrow_and_update());
                if last.replace(is_active) != Some(is_active) {
                    outbox.send(&Frame::RouterActive(is_active))?;
                }
                if routers.changed().await.is_err() {
                    return Ok(());
                }
            }
        };
        let receiving = async {
            while let Some(frame) = reader.receive(IDLE_DEADLINE).await? {
                if !matches!(frame, Frame::Heartbeat) {
                    return Err(MeshError::malformed(
                        "frame",
                        "a router only listens on this connection",
                    ));
                }
            }
            Ok(())
        };
        tokio::select! {
            ended = sending.run() => ended,
            ended = feeding => ended,
            ended = assigning => ended,
            ended = receiving => ended,
        }
    }
}
