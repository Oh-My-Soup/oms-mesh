//! Frames with a length in front, and their encryption after the handshake.

use std::{fmt, io::ErrorKind, time::Duration};

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{AeadInOut, KeyInit},
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use super::{FRAME_DEADLINE, Frame, MAX_FRAME_BYTES};
use crate::{
    error::MeshError,
    transport::{BoxedReader, BoxedWriter},
};

/// Bytes that encryption adds to a frame.
const TAG_BYTES: usize = 16;

pub(super) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, MeshError> {
    serde_json::to_vec(value).map_err(|error| MeshError::malformed("frame", &error))
}

pub(super) fn decode<T: DeserializeOwned>(payload: &[u8]) -> Result<T, MeshError> {
    serde_json::from_slice(payload).map_err(|error| MeshError::malformed("frame", &error))
}

/// Reads the payload of one frame, or `None` if the other side has closed the connection.
///
/// Waits up to `idle` for its first byte. The length is checked before memory is allocated for it.
pub(super) async fn read_payload(
    reader: &mut BoxedReader,
    limit: usize,
    idle: Duration,
) -> Result<Option<(Vec<u8>, [u8; 4])>, MeshError> {
    let first = match timeout(idle, reader.read_u8()).await {
        Err(_) => return Err(MeshError::Timeout("waiting for the next frame")),
        Ok(Err(error)) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Ok(read) => read?,
    };
    let rest = async {
        let mut others = [0; 3];
        reader.read_exact(&mut others).await?;
        let [second, third, fourth] = others;
        let header = [first, second, third, fourth];
        let size = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
        if size == 0 {
            return Err(MeshError::malformed("frame", "it is empty"));
        }
        if size > limit {
            return Err(MeshError::TooLarge {
                what: "frame",
                size,
                limit,
            });
        }
        let mut payload = vec![0; size];
        reader.read_exact(&mut payload).await?;
        Ok((payload, header))
    };
    timeout(FRAME_DEADLINE, rest)
        .await
        .map_err(|_| MeshError::Timeout("the rest of a frame"))?
        .map(Some)
}

/// The length of a payload in the form that stands in front of it.
pub(super) fn header(size: usize, limit: usize) -> Result<[u8; 4], MeshError> {
    u32::try_from(size)
        .ok()
        .filter(|_| size <= limit)
        .map(u32::to_be_bytes)
        .ok_or(MeshError::TooLarge {
            what: "frame",
            size,
            limit,
        })
}

pub(super) async fn write_payload(
    writer: &mut BoxedWriter,
    header: [u8; 4],
    payload: &[u8],
) -> Result<(), MeshError> {
    let writing = async {
        writer.write_all(&header).await?;
        writer.write_all(payload).await?;
        writer.flush().await
    };
    timeout(FRAME_DEADLINE, writing)
        .await
        .map_err(|_| MeshError::Timeout("sending a frame"))??;
    Ok(())
}

/// Encrypts or decrypts the frames of one direction. Each one gets the next number as its nonce, so
/// a frame that is missing, repeated or out of order does not decrypt.
struct FrameCipher {
    cipher: ChaCha20Poly1305,
    next: u64,
}

impl FrameCipher {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(&Key::from(*key)),
            next: 0,
        }
    }

    /// Fails instead of using a number twice.
    fn nonce(&mut self) -> Result<Nonce, MeshError> {
        let number = self.next;
        self.next = number.checked_add(1).ok_or(MeshError::Closed)?;
        let [_, _, _, _, nonce @ ..] = u128::from(number).to_be_bytes();
        Ok(Nonce::from(nonce))
    }
}

/// Receives the frames of an authenticated connection.
pub struct FrameReader {
    reader: BoxedReader,
    cipher: FrameCipher,
}

impl fmt::Debug for FrameReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FrameReader")
    }
}

impl FrameReader {
    pub(super) fn new(reader: BoxedReader, key: &[u8; 32]) -> Self {
        Self {
            reader,
            cipher: FrameCipher::new(key),
        }
    }

    /// Waits up to `idle` for the next frame. `None` means that the connection was closed.
    ///
    /// After an error, or if the future is dropped, the connection cannot be used any more.
    pub async fn receive(&mut self, idle: Duration) -> Result<Option<Frame>, MeshError> {
        let Some((mut payload, header)) =
            read_payload(&mut self.reader, MAX_FRAME_BYTES, idle).await?
        else {
            return Ok(None);
        };
        let nonce = self.cipher.nonce()?;
        self.cipher
            .cipher
            .decrypt_in_place(&nonce, &header, &mut payload)
            .map_err(|_| MeshError::BadSignature("frame"))?;
        decode(&payload).map(Some)
    }
}

/// Sends the frames of an authenticated connection.
pub struct FrameWriter {
    writer: BoxedWriter,
    cipher: FrameCipher,
}

impl fmt::Debug for FrameWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FrameWriter")
    }
}

impl FrameWriter {
    pub(super) fn new(writer: BoxedWriter, key: &[u8; 32]) -> Self {
        Self {
            writer,
            cipher: FrameCipher::new(key),
        }
    }

    pub async fn send(&mut self, frame: &Frame) -> Result<(), MeshError> {
        self.send_encoded(&frame.encode()?).await
    }

    /// Sends a frame that [`Frame::encode`] has prepared, for example for several receivers.
    pub(crate) async fn send_encoded(&mut self, encoded: &[u8]) -> Result<(), MeshError> {
        let size = encoded.len().saturating_add(TAG_BYTES);
        let header = header(size, MAX_FRAME_BYTES)?;
        let nonce = self.cipher.nonce()?;
        let mut payload = Vec::with_capacity(size);
        payload.extend_from_slice(encoded);
        self.cipher
            .cipher
            .encrypt_in_place(&nonce, &header, &mut payload)
            .map_err(|_| MeshError::malformed("frame", "it cannot be encrypted"))?;
        write_payload(&mut self.writer, header, &payload).await
    }
}

impl Frame {
    /// The bytes of the frame before encryption. Fails if it is too long to be sent.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, MeshError> {
        let encoded = encode(self)?;
        header(encoded.len().saturating_add(TAG_BYTES), MAX_FRAME_BYTES)?;
        Ok(encoded)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::{protocol::Challenge, text::Label, transport::RawStream};

    const KEY: [u8; 32] = [7; 32];
    const IDLE: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn frames_arrive_in_order_and_then_the_end() {
        let (left, right) = RawStream::pair();
        let mut writer = FrameWriter::new(left.writer, &KEY);
        let mut reader = FrameReader::new(right.reader, &KEY);
        for request in [1, 2] {
            writer.send(&Frame::Ack { request }).await.unwrap();
        }
        drop(writer);
        drop(left.reader);
        for expected in [1, 2] {
            let frame = reader.receive(IDLE).await.unwrap();
            assert!(matches!(frame, Some(Frame::Ack { request }) if request == expected));
        }
        assert!(reader.receive(IDLE).await.unwrap().is_none());
    }

    /// Sends the encrypted form of frames 1 and 2 in the given order, after `change`.
    async fn relayed(
        order: &[usize],
        change: impl Fn(&mut Vec<u8>),
    ) -> Vec<Result<u64, MeshError>> {
        let (left, mut middle) = RawStream::pair();
        let mut writer = FrameWriter::new(left.writer, &KEY);
        let mut captured = Vec::new();
        for request in [1, 2] {
            writer.send(&Frame::Ack { request }).await.unwrap();
            let (payload, header) = read_payload(&mut middle.reader, MAX_FRAME_BYTES, IDLE)
                .await
                .unwrap()
                .unwrap();
            captured.push((header, payload));
        }
        let (mut attacker, right) = RawStream::pair();
        let mut reader = FrameReader::new(right.reader, &KEY);
        let mut results = Vec::new();
        for index in order {
            let (header, mut payload) = captured[*index].clone();
            change(&mut payload);
            write_payload(&mut attacker.writer, header, &payload)
                .await
                .unwrap();
            results.push(match reader.receive(IDLE).await {
                Ok(Some(Frame::Ack { request })) => Ok(request),
                Ok(other) => panic!("unexpected {other:?}"),
                Err(error) => Err(error),
            });
        }
        results
    }

    #[tokio::test]
    async fn a_repeated_skipped_or_changed_frame_is_refused() {
        let untouched = relayed(&[0, 1], |_| {}).await;
        assert!(matches!(untouched[..], [Ok(1), Ok(2)]));
        let repeated = relayed(&[0, 0], |_| {}).await;
        assert!(matches!(
            repeated[..],
            [Ok(1), Err(MeshError::BadSignature("frame"))]
        ));
        let skipped = relayed(&[1], |_| {}).await;
        assert!(matches!(skipped[..], [Err(MeshError::BadSignature(_))]));
        let changed = relayed(&[0], |payload| payload[0] ^= 1).await;
        assert!(matches!(changed[..], [Err(MeshError::BadSignature(_))]));
    }

    /// Whoever answers at an address can send this without any key.
    #[test]
    fn an_error_quotes_the_other_side_only_in_one_short_line() {
        let field = format!("x\n[operator] {}", "run this ".repeat(100));
        let payload = serde_json::to_vec(&serde_json::json!({ field: 1 })).unwrap();
        let error = decode::<Challenge>(&payload).unwrap_err().to_string();
        assert!(!error.contains(char::is_control), "{error}");
        assert!(
            error.len() <= "malformed frame: ".len() + Label::MAX_BYTES,
            "{error}"
        );
    }

    #[tokio::test]
    async fn the_length_is_checked_before_the_payload_is_read() {
        let (mut attacker, right) = RawStream::pair();
        let mut reader = FrameReader::new(right.reader, &KEY);
        // Only the header arrives. Without the check, the reader would wait for 4 GiB.
        attacker.writer.write_all(&[0xff; 4]).await.unwrap();
        assert!(matches!(
            reader.receive(IDLE).await,
            Err(MeshError::TooLarge {
                limit: MAX_FRAME_BYTES,
                ..
            })
        ));

        let (mut attacker, right) = RawStream::pair();
        let mut reader = FrameReader::new(right.reader, &KEY);
        attacker.writer.write_all(&[0; 4]).await.unwrap();
        assert!(matches!(
            reader.receive(IDLE).await,
            Err(MeshError::Malformed { .. })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_in_the_middle_of_a_frame_does_not_hold_the_connection() {
        let (mut slow, right) = RawStream::pair();
        let mut reader = FrameReader::new(right.reader, &KEY);
        slow.writer.write_all(&[0, 0, 0, 9, 1]).await.unwrap();
        assert!(matches!(
            reader.receive(IDLE).await,
            Err(MeshError::Timeout("the rest of a frame"))
        ));
        let mut idle = FrameReader::new(RawStream::pair().0.reader, &KEY);
        assert!(idle.receive(IDLE).await.unwrap().is_none(), "it is closed");
    }

    #[tokio::test]
    async fn a_frame_that_is_too_long_is_not_sent() {
        let (left, _right) = RawStream::pair();
        let mut writer = FrameWriter::new(left.writer, &KEY);
        let frame = Frame::Error {
            request: None,
            code: crate::error::ErrorCode::Internal,
            message: "x".repeat(MAX_FRAME_BYTES),
        };
        assert!(matches!(
            writer.send(&frame).await,
            Err(MeshError::TooLarge { .. })
        ));
    }
}
