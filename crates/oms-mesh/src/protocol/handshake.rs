//! Mutual authentication and key agreement.
//!
//! This is a signed Diffie-Hellman exchange. Both sides sign a digest of everything that was said:
//! both identities, both random numbers and both temporary keys. A signature is therefore good for
//! one connection between these two sides only. The keys of the connection come from the temporary
//! keys, so a stolen identity does not reveal earlier connections.

use std::fmt;

use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use x25519_dalek::{PublicKey as TemporaryPublic, StaticSecret as TemporarySecret};
use zeroize::Zeroizing;

use super::{
    FrameReader, FrameWriter, HANDSHAKE_DEADLINE, MAX_HANDSHAKE_BYTES, PROTOCOL_VERSION,
    framing::{decode, encode, header, read_payload, write_payload},
};
use crate::{
    address::serde_as_text,
    canonical::Canonical,
    error::MeshError,
    identity::{MeshIdentity, MeshSignature, NodeId, PublicKey, decode_hex, random_bytes},
    transport::RawStream,
};

/// 32 bytes that travel as hexadecimal digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bytes32([u8; 32]);

impl fmt::Display for Bytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for Bytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::str::FromStr for Bytes32 {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        decode_hex("handshake value", text).map(Self)
    }
}

serde_as_text!(Bytes32);

/// First message: who connects, with a fresh random number and temporary key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub version: u16,
    pub key: PublicKey,
    pub nonce: Bytes32,
    pub temporary_key: Bytes32,
}

/// Second message: who answers, and the proof that it holds its key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub key: PublicKey,
    pub nonce: Bytes32,
    pub temporary_key: Bytes32,
    pub proof: MeshSignature,
}

/// Third message: the proof of the side that connects.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthProof {
    pub proof: MeshSignature,
}

/// An encrypted connection to a side that has proved its identity.
#[derive(Debug)]
pub struct Connection {
    peer: PublicKey,
    pub reader: FrameReader,
    pub writer: FrameWriter,
}

impl Connection {
    pub fn peer(&self) -> NodeId {
        self.peer.node_id()
    }

    pub fn peer_key(&self) -> &PublicKey {
        &self.peer
    }
}

/// The temporary secret and random number of one side.
struct Own {
    secret: TemporarySecret,
    nonce: Bytes32,
}

impl Own {
    fn new() -> Result<Self, MeshError> {
        Ok(Self {
            secret: TemporarySecret::from(*Zeroizing::new(random_bytes()?)),
            nonce: Bytes32(random_bytes()?),
        })
    }

    fn temporary_key(&self) -> Bytes32 {
        Bytes32(TemporaryPublic::from(&self.secret).to_bytes())
    }
}

/// The keys of a connection, one for each direction.
struct Keys {
    to_accepting: Zeroizing<[u8; 32]>,
    to_connecting: Zeroizing<[u8; 32]>,
}

/// Everything that both sides have said about themselves.
struct Transcript([u8; 32]);

impl Transcript {
    fn new(hello: &Hello, answer: (&PublicKey, &Bytes32, &Bytes32)) -> Self {
        let (key, nonce, temporary_key) = answer;
        Self(
            Canonical::new("handshake")
                .number(hello.version.into())
                .bytes(hello.key.as_bytes())
                .bytes(&hello.nonce.0)
                .bytes(&hello.temporary_key.0)
                .bytes(key.as_bytes())
                .bytes(&nonce.0)
                .bytes(&temporary_key.0)
                .digest(),
        )
    }

    /// The two sides sign different texts, so a proof cannot be sent back to its author.
    fn accepting_side(&self) -> Canonical {
        Canonical::new("handshake-accept").bytes(&self.0)
    }

    fn connecting_side(&self) -> Canonical {
        Canonical::new("handshake-connect").bytes(&self.0)
    }

    fn keys(&self, own: &Own, theirs: &Bytes32) -> Result<Keys, MeshError> {
        let shared = own.secret.diffie_hellman(&TemporaryPublic::from(theirs.0));
        if !shared.was_contributory() {
            return Err(MeshError::malformed(
                "handshake",
                "the temporary key is weak",
            ));
        }
        let key = |direction| {
            Zeroizing::new(
                Canonical::new(direction)
                    .bytes(shared.as_bytes())
                    .bytes(&self.0)
                    .digest(),
            )
        };
        Ok(Keys {
            to_accepting: key("key-connect-to-accept"),
            to_connecting: key("key-accept-to-connect"),
        })
    }
}

async fn send<T: Serialize>(stream: &mut RawStream, message: &T) -> Result<(), MeshError> {
    let payload = encode(message)?;
    let header = header(payload.len(), MAX_HANDSHAKE_BYTES)?;
    write_payload(&mut stream.writer, header, &payload).await
}

async fn receive<T: serde::de::DeserializeOwned>(stream: &mut RawStream) -> Result<T, MeshError> {
    let read = read_payload(&mut stream.reader, MAX_HANDSHAKE_BYTES, HANDSHAKE_DEADLINE).await?;
    let (payload, _) = read.ok_or(MeshError::Closed)?;
    decode(&payload)
}

/// Authenticates both sides of a connection that this side opened.
///
/// Fails if the other side is not `expected`. There is no way to connect to whoever answers.
pub async fn connect(
    stream: RawStream,
    identity: &MeshIdentity,
    expected: NodeId,
) -> Result<Connection, MeshError> {
    timeout(
        HANDSHAKE_DEADLINE,
        connect_unlimited(stream, identity, expected),
    )
    .await
    .map_err(|_| MeshError::Timeout("the handshake"))?
}

async fn connect_unlimited(
    mut stream: RawStream,
    identity: &MeshIdentity,
    expected: NodeId,
) -> Result<Connection, MeshError> {
    let own = Own::new()?;
    let hello = Hello {
        version: PROTOCOL_VERSION,
        key: identity.public_key(),
        nonce: own.nonce,
        temporary_key: own.temporary_key(),
    };
    send(&mut stream, &hello).await?;
    let challenge: Challenge = receive(&mut stream).await?;
    let actual = challenge.key.node_id();
    if actual != expected {
        return Err(MeshError::WrongPeer { expected, actual });
    }
    let transcript = Transcript::new(
        &hello,
        (&challenge.key, &challenge.nonce, &challenge.temporary_key),
    );
    challenge
        .key
        .verify("handshake", &transcript.accepting_side(), &challenge.proof)?;
    let keys = transcript.keys(&own, &challenge.temporary_key)?;
    let proof = AuthProof {
        proof: identity.sign(&transcript.connecting_side()),
    };
    send(&mut stream, &proof).await?;
    Ok(Connection {
        peer: challenge.key,
        reader: FrameReader::new(stream.reader, &keys.to_connecting),
        writer: FrameWriter::new(stream.writer, &keys.to_accepting),
    })
}

/// Authenticates both sides of a connection that the other side opened.
///
/// The result says who the other side is, and nothing about what it may do.
pub async fn accept(stream: RawStream, identity: &MeshIdentity) -> Result<Connection, MeshError> {
    timeout(HANDSHAKE_DEADLINE, accept_unlimited(stream, identity))
        .await
        .map_err(|_| MeshError::Timeout("the handshake"))?
}

async fn accept_unlimited(
    mut stream: RawStream,
    identity: &MeshIdentity,
) -> Result<Connection, MeshError> {
    let hello: Hello = receive(&mut stream).await?;
    if hello.version != PROTOCOL_VERSION {
        return Err(MeshError::malformed(
            "handshake",
            &format!(
                "protocol version {} instead of {PROTOCOL_VERSION}",
                hello.version
            ),
        ));
    }
    let own = Own::new()?;
    let (key, temporary_key) = (identity.public_key(), own.temporary_key());
    let transcript = Transcript::new(&hello, (&key, &own.nonce, &temporary_key));
    let challenge = Challenge {
        key,
        nonce: own.nonce,
        temporary_key,
        proof: identity.sign(&transcript.accepting_side()),
    };
    send(&mut stream, &challenge).await?;
    let answer: AuthProof = receive(&mut stream).await?;
    hello
        .key
        .verify("handshake", &transcript.connecting_side(), &answer.proof)?;
    let keys = transcript.keys(&own, &hello.temporary_key)?;
    Ok(Connection {
        peer: hello.key,
        reader: FrameReader::new(stream.reader, &keys.to_accepting),
        writer: FrameWriter::new(stream.writer, &keys.to_connecting),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::protocol::Frame;

    const IDLE: Duration = Duration::from_secs(5);

    fn identity(byte: u8) -> MeshIdentity {
        MeshIdentity::from_secret_bytes(&[byte; 32])
    }

    #[tokio::test]
    async fn both_sides_learn_who_the_other_one_is_and_can_talk() {
        let (alice, bob) = (identity(1), identity(2));
        let (left, right) = RawStream::pair();
        let (connected, accepted) =
            tokio::join!(connect(left, &alice, bob.node_id()), accept(right, &bob));
        let (mut connected, mut accepted) = (connected.unwrap(), accepted.unwrap());
        assert_eq!(connected.peer(), bob.node_id());
        assert_eq!(accepted.peer(), alice.node_id());

        connected.writer.send(&Frame::Heartbeat).await.unwrap();
        assert!(matches!(
            accepted.reader.receive(IDLE).await.unwrap(),
            Some(Frame::Heartbeat)
        ));
        accepted
            .writer
            .send(&Frame::Ack { request: 3 })
            .await
            .unwrap();
        assert!(matches!(
            connected.reader.receive(IDLE).await.unwrap(),
            Some(Frame::Ack { request: 3 })
        ));
    }

    #[tokio::test]
    async fn a_connection_to_somebody_else_is_refused() {
        let (alice, bob, mallory) = (identity(1), identity(2), identity(3));
        let (left, right) = RawStream::pair();
        let (connected, _) = tokio::join!(
            connect(left, &alice, bob.node_id()),
            accept(right, &mallory)
        );
        assert!(matches!(
            connected,
            Err(MeshError::WrongPeer { actual, .. }) if actual == mallory.node_id()
        ));
    }

    /// Runs the accepting side against a client that is written out step by step.
    async fn accept_from(
        client: impl AsyncFnOnce(&mut RawStream) -> Result<(), MeshError>,
    ) -> Result<Connection, MeshError> {
        let bob = identity(2);
        let (mut left, right) = RawStream::pair();
        let (sent, accepted) = tokio::join!(
            async {
                let sent = client(&mut left).await;
                (sent, left)
            },
            accept(right, &bob)
        );
        sent.0.unwrap();
        accepted
    }

    /// A client that says it is `claimed` and signs the transcript with `signer`.
    async fn answer_as(
        stream: &mut RawStream,
        claimed: &MeshIdentity,
        signer: &MeshIdentity,
    ) -> Result<(), MeshError> {
        let own = Own::new()?;
        let hello = Hello {
            version: PROTOCOL_VERSION,
            key: claimed.public_key(),
            nonce: own.nonce,
            temporary_key: own.temporary_key(),
        };
        send(stream, &hello).await?;
        let challenge: Challenge = receive(stream).await?;
        let transcript = Transcript::new(
            &hello,
            (&challenge.key, &challenge.nonce, &challenge.temporary_key),
        );
        let proof = signer.sign(&transcript.connecting_side());
        send(stream, &AuthProof { proof }).await
    }

    #[tokio::test]
    async fn claiming_an_identity_without_its_key_is_refused() {
        let (alice, mallory) = (identity(1), identity(3));
        accept_from(async |stream| answer_as(stream, &alice, &alice).await)
            .await
            .unwrap();
        let refused = accept_from(async |stream| answer_as(stream, &alice, &mallory).await).await;
        assert!(matches!(refused, Err(MeshError::BadSignature("handshake"))));
    }

    #[tokio::test]
    async fn a_proof_from_another_connection_is_refused() {
        let (alice, bob) = (identity(1), identity(2));
        let recorded = {
            let own = Own::new().unwrap();
            let hello = Hello {
                version: PROTOCOL_VERSION,
                key: alice.public_key(),
                nonce: own.nonce,
                temporary_key: own.temporary_key(),
            };
            let transcript = Transcript::new(
                &hello,
                (&bob.public_key(), &own.nonce, &own.temporary_key()),
            );
            (hello, alice.sign(&transcript.connecting_side()))
        };
        let refused = accept_from(async |stream| {
            send(stream, &recorded.0).await?;
            let _: Challenge = receive(stream).await?;
            send(stream, &AuthProof { proof: recorded.1 }).await
        })
        .await;
        assert!(matches!(refused, Err(MeshError::BadSignature(_))));
    }

    #[tokio::test]
    async fn a_weak_temporary_key_and_another_version_are_refused() {
        let alice = identity(1);
        let weak = accept_from(async |stream| {
            let hello = Hello {
                version: PROTOCOL_VERSION,
                key: alice.public_key(),
                nonce: Bytes32([1; 32]),
                temporary_key: Bytes32([0; 32]),
            };
            send(stream, &hello).await?;
            let challenge: Challenge = receive(stream).await?;
            let transcript = Transcript::new(
                &hello,
                (&challenge.key, &challenge.nonce, &challenge.temporary_key),
            );
            let proof = alice.sign(&transcript.connecting_side());
            send(stream, &AuthProof { proof }).await
        })
        .await;
        assert!(weak.unwrap_err().to_string().contains("weak"));

        let version = accept_from(async |stream| {
            let own = Own::new()?;
            let hello = Hello {
                version: PROTOCOL_VERSION + 1,
                key: alice.public_key(),
                nonce: own.nonce,
                temporary_key: own.temporary_key(),
            };
            send(stream, &hello).await
        })
        .await;
        assert!(version.unwrap_err().to_string().contains("version"));
    }

    #[tokio::test(start_paused = true)]
    async fn version_one_is_refused_before_the_handshake_challenge() {
        let result = accept_from(async |stream| {
            let own = Own::new()?;
            let hello = Hello {
                version: 1,
                key: identity(1).public_key(),
                nonce: own.nonce,
                temporary_key: own.temporary_key(),
            };
            send(stream, &hello).await
        })
        .await;
        let error = result.unwrap_err();
        assert!(
            matches!(
                &error,
                MeshError::Malformed { what: "handshake", reason }
                    if reason == "protocol version 1 instead of 2"
            ),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_unknown_client_cannot_send_long_messages() {
        let refused = accept_from(async |stream| {
            let size = u32::try_from(MAX_HANDSHAKE_BYTES).unwrap() + 1;
            write_payload(&mut stream.writer, size.to_be_bytes(), b"{").await
        })
        .await;
        assert!(matches!(
            refused,
            Err(MeshError::TooLarge {
                limit: MAX_HANDSHAKE_BYTES,
                ..
            })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_says_nothing_is_dropped() {
        let (_silent, right) = RawStream::pair();
        assert!(matches!(
            accept(right, &identity(2)).await,
            Err(MeshError::Timeout(_))
        ));
    }
}
