//! Programs that do not follow the protocol. None of them gets anywhere, and none of them disturbs
//! the others.

use std::time::Duration;

use oms_mesh::{
    address::NodeRef,
    caps::MeshCap,
    error::ErrorCode,
    identity::MeshIdentity,
    one::MeshOne,
    protocol::{
        Attach, Connection, Enrollment, Frame, MAX_FRAME_BYTES, MAX_HANDSHAKE_BYTES, RosterSync,
        connect,
    },
    transport::Endpoint,
};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::support::{
    SOON, agent, control_plane, home, invite, join_as_peer, next_turn, sees, soon, to_member, until,
};

const IDLE: Duration = Duration::from_secs(5);

fn address(home: &MeshOne) -> String {
    match &home.endpoints()[0] {
        Endpoint::Tcp(address) => address.clone(),
        Endpoint::Local(path) => panic!("the test needs a TCP address, not {path:?}"),
    }
}

/// The keys of a connection must not stay in memory after it. This does not compile if the cipher
/// is built without the feature that wipes its key.
#[test]
fn the_cipher_wipes_its_key() {
    fn is_wiped<T: zeroize::ZeroizeOnDrop>() {}
    is_wiped::<chacha20poly1305::ChaCha20Poly1305>();
}

/// Checks that the server still works for everybody else.
async fn still_works(home: &MeshOne) {
    let node = join_as_peer(home, "witness").await;
    assert!(node.node().status().router.is_some());
}

#[tokio::test]
async fn garbage_and_oversized_messages_end_only_their_own_connection() {
    let home = home().await;
    let too_long = u32::try_from(MAX_HANDSHAKE_BYTES).unwrap() + 1;
    let not_json = b"GET / HTTP/1.1\r\nHost: mesh\r\n\r\n".to_vec();
    let mut wrong_shape = 14_u32.to_be_bytes().to_vec();
    wrong_shape.extend_from_slice(b"{\"version\": 1}");
    for bytes in [
        not_json,
        vec![0xff; 4096],
        too_long.to_be_bytes().to_vec(),
        vec![0; 4],
        wrong_shape,
    ] {
        let mut stream = TcpStream::connect(address(&home)).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        let mut answer = Vec::new();
        // The server says nothing to somebody who has not even introduced themselves.
        let ended = soon("the end of the connection", stream.read_to_end(&mut answer)).await;
        assert!(ended.is_err() || answer.is_empty(), "{answer:?}");
    }
    still_works(&home).await;
}

/// A program that speaks the protocol, but is no node.
struct Client {
    identity: MeshIdentity,
    connection: Connection,
}

impl Client {
    async fn connect(home: &MeshOne, identity: MeshIdentity) -> Self {
        let stream = home.endpoints()[0].connect().await.unwrap();
        let connection = connect(stream, &identity, home.server().node())
            .await
            .unwrap();
        Self {
            identity,
            connection,
        }
    }

    async fn ask(&mut self, frame: &Frame) -> Option<Frame> {
        self.connection.writer.send(frame).await.unwrap();
        self.next().await
    }

    async fn next(&mut self) -> Option<Frame> {
        self.connection.reader.receive(IDLE).await.unwrap()
    }

    /// Waits for the reason why the server ends the connection.
    async fn expelled(mut self) -> String {
        soon("the end of the connection", async {
            let mut reason = String::new();
            // The connection may also break before the end is announced.
            while let Ok(Some(frame)) = self.connection.reader.receive(IDLE).await {
                if let Frame::Error {
                    request: None,
                    message,
                    ..
                } = frame
                {
                    reason = message;
                }
            }
            reason
        })
        .await
    }

    /// Joins with an invitation and attaches to the router.
    async fn attached(
        home: &MeshOne,
        name: &str,
        grants: &[(&str, MeshCap)],
    ) -> (Self, Enrollment) {
        let text = invite(home, name, grants).await.reveal();
        let parts: Vec<_> = text.split('-').collect();
        let enroll: Frame = serde_json::from_value(json!({
            "enroll": {"request": 1, "name": null, "invite": [parts[3], parts[4]]},
        }))
        .unwrap();
        let mut client = Self::connect(home, MeshIdentity::generate().unwrap()).await;
        let enrollment = match client.ask(&enroll).await {
            Some(Frame::Enrolled { enrollment, .. }) => *enrollment,
            other => panic!("expected a credential, got {other:?}"),
        };
        let mut client = Self::connect(home, client.identity).await;
        let attach = Frame::Attach {
            request: 2,
            attach: Box::new(Attach {
                token: enrollment.token.clone(),
                certificate: enrollment.certificate.clone(),
                session: 1,
            }),
        };
        assert!(matches!(
            client.ask(&attach).await,
            Some(Frame::RevokeEpoch(_))
        ));
        assert!(matches!(client.next().await, Some(Frame::Attached { .. })));
        (client, enrollment)
    }
}

#[tokio::test]
async fn a_stranger_with_a_key_of_its_own_gets_neither_credential_nor_connection() {
    let home = home().await;
    let mut stranger = Client::connect(&home, MeshIdentity::generate().unwrap()).await;
    let answer = stranger.ask(&Frame::Refresh { request: 1 }).await;
    assert!(
        matches!(
            answer,
            Some(Frame::Error {
                code: ErrorCode::Denied,
                ..
            })
        ),
        "{answer:?}"
    );
    assert!(stranger.next().await.is_none(), "one refusal ends it");

    // Stealing a credential does not help, because it is bound to the key of its holder.
    let (_owner, enrollment) = Client::attached(&home, "owner", &[]).await;
    let mut thief = Client::connect(&home, MeshIdentity::generate().unwrap()).await;
    let stolen = Frame::Attach {
        request: 2,
        attach: Box::new(Attach {
            token: enrollment.token,
            certificate: enrollment.certificate,
            session: 9,
        }),
    };
    let answer = thief.ask(&stolen).await;
    assert!(
        matches!(
            answer,
            Some(Frame::Error {
                code: ErrorCode::Denied,
                ..
            })
        ),
        "{answer:?}"
    );
}

#[tokio::test]
async fn a_node_cannot_speak_for_another_node() {
    let home = home().await;
    let victim = join_as_peer(&home, "victim").await;
    let member = agent(victim.bus(), "Member");
    sees(home.bus(), member.address()).await;

    // It claims that a member of the victim belongs to it.
    let (mut liar, enrollment) = Client::attached(&home, "liar", &[]).await;
    let mut record = victim.bus().member(member.id()).unwrap();
    record.role = "taken over".parse().unwrap();
    let claim = Frame::RosterSync(Box::new(RosterSync {
        node: enrollment.certificate,
        session: 1,
        complete: true,
        members: vec![record],
        removed: Vec::new(),
        left: false,
    }));
    liar.connection.writer.send(&claim).await.unwrap();
    let reason = liar.expelled().await;
    assert!(reason.contains("another node"), "{reason}");
    let known = home.bus().members();
    assert!(
        known
            .iter()
            .all(|record| record.role.as_str() != "taken over")
    );

    // It sends an envelope again that it has received from the victim.
    let grants = [("*", MeshCap::worker())];
    let (mut echo, enrollment) = Client::attached(&home, "echo", &grants).await;
    let mut listener = victim.bus().member(member.id()).unwrap();
    listener.node_id = echo.identity.node_id();
    let own_member = listener.address();
    let hello = Frame::RosterSync(Box::new(RosterSync {
        node: enrollment.certificate,
        session: 1,
        complete: true,
        members: vec![listener],
        removed: Vec::new(),
        left: false,
    }));
    echo.connection.writer.send(&hello).await.unwrap();
    sees(victim.bus(), &own_member).await;
    let sending = member.send(to_member(&own_member, "for you only"));
    let echoing = async {
        let envelope = loop {
            match echo.next().await {
                Some(Frame::RelayEnvelope(envelope)) => break envelope,
                Some(_) => {}
                None => panic!("the connection ended"),
            }
        };
        let again = Frame::RelayEnvelope(envelope);
        echo.connection.writer.send(&again).await.unwrap();
        echo.expelled().await
    };
    let (receipt, reason) = tokio::join!(sending, echoing);
    assert!(reason.contains("was not made by this run"), "{reason}");
    // The only node that could answer is gone, and the sender learns that at once.
    assert!(receipt.unwrap().undelivered().is_some());
    still_works(&home).await;
}

/// A node whose credential is only out of date gets time to renew it. A revoked one gets none.
#[tokio::test]
async fn a_revoked_node_that_does_not_renew_its_credential_is_cut_off_at_once() {
    let home = home().await;
    let (client, enrollment) = Client::attached(&home, "laptop", &[]).await;
    let mesh = control_plane(&home);
    mesh.bump_policy_epoch().await.unwrap();
    mesh.revoke_node(NodeRef::Id(enrollment.certificate.node))
        .await
        .unwrap();
    let reason = client.expelled().await;
    assert!(reason.contains("revoked"), "{reason}");
}

#[tokio::test]
async fn a_frame_that_a_router_does_not_expect_ends_the_connection() {
    let home = home().await;
    let (mut client, _) = Client::attached(&home, "odd", &[]).await;
    client
        .connection
        .writer
        .send(&Frame::Refresh { request: 7 })
        .await
        .unwrap();
    let reason = client.expelled().await;
    assert!(reason.contains("does not expect"), "{reason}");

    let (mut client, _) = Client::attached(&home, "large", &[]).await;
    let huge = Frame::Error {
        request: None,
        code: ErrorCode::Internal,
        message: "x".repeat(MAX_FRAME_BYTES),
    };
    let refused = client.connection.writer.send(&huge).await;
    assert!(
        refused.is_err(),
        "a frame that is too long is not even sent"
    );
    still_works(&home).await;
}

/// A second program with the same key and an older session cannot push the first one out.
#[tokio::test]
async fn an_older_run_of_a_node_does_not_replace_the_present_one() {
    let home = home().await;
    let laptop = join_as_peer(&home, "laptop").await;
    let (lead, scout) = (agent(laptop.bus(), "Lead"), agent(home.bus(), "Scout"));
    let (mut client, enrollment) = Client::attached(&home, "twin", &[]).await;
    let identity = client.identity.clone();
    let attach = |session| Frame::Attach {
        request: 3,
        attach: Box::new(Attach {
            token: enrollment.token.clone(),
            certificate: enrollment.certificate.clone(),
            session,
        }),
    };
    let mut older = Client::connect(&home, identity.clone()).await;
    let answer = older.ask(&attach(0)).await;
    assert!(
        matches!(
            answer,
            Some(Frame::Error {
                code: ErrorCode::Conflict,
                ..
            })
        ),
        "{answer:?}"
    );
    let mut newer = Client::connect(&home, identity).await;
    assert!(matches!(
        newer.ask(&attach(2)).await,
        Some(Frame::RevokeEpoch(_))
    ));
    let replaced = soon("the end of the old connection", async {
        while client
            .connection
            .reader
            .receive(SOON)
            .await
            .is_ok_and(|frame| frame.is_some())
        {}
    });
    replaced.await;

    sees(laptop.bus(), scout.address()).await;
    lead.send(to_member(scout.address(), "hi")).await.unwrap();
    next_turn(&scout).await;
    until("the router to know both", || {
        home.server().router().unwrap().connected_nodes().len() == 3
    })
    .await;
}
