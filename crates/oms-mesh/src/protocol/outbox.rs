//! A bounded line of frames in front of a connection.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use tokio::{sync::mpsc, time::timeout};

use super::{Frame, FrameWriter, HEARTBEAT_INTERVAL};
use crate::error::MeshError;

/// Most frames in one line. A router puts the roster of every other node in it at once.
const MAX_WAITING_FRAMES: usize = 4096;
/// Most bytes in one line.
const MAX_WAITING_BYTES: usize = 16 * 1024 * 1024;

/// Puts frames in line without waiting. Copies share the same line.
#[derive(Debug, Clone)]
pub(crate) struct Outbox {
    frames: mpsc::Sender<Arc<[u8]>>,
    waiting_bytes: Arc<AtomicUsize>,
}

/// Takes the frames out of the line and sends them.
#[derive(Debug)]
pub(crate) struct OutboxWriter {
    writer: FrameWriter,
    frames: mpsc::Receiver<Arc<[u8]>>,
    waiting_bytes: Arc<AtomicUsize>,
}

impl Outbox {
    pub(crate) fn new(writer: FrameWriter) -> (Self, OutboxWriter) {
        let (sender, frames) = mpsc::channel(MAX_WAITING_FRAMES);
        let waiting_bytes = Arc::new(AtomicUsize::new(0));
        let outbox = Self {
            frames: sender,
            waiting_bytes: Arc::clone(&waiting_bytes),
        };
        let writer = OutboxWriter {
            writer,
            frames,
            waiting_bytes,
        };
        (outbox, writer)
    }

    pub(crate) fn send(&self, frame: &Frame) -> Result<(), MeshError> {
        self.send_encoded(frame.encode()?.into())
    }

    /// Puts a frame in line that [`Frame::encode`] has prepared. Fails if the other side takes its
    /// frames too slowly, or not at all.
    pub(crate) fn send_encoded(&self, frame: Arc<[u8]>) -> Result<(), MeshError> {
        let size = frame.len();
        let waiting = self.waiting_bytes.fetch_add(size, Ordering::Relaxed);
        let result = if waiting.saturating_add(size) > MAX_WAITING_BYTES {
            Err(MeshError::Busy("the connection".into()))
        } else {
            self.frames.try_send(frame).map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => MeshError::Busy("the connection".into()),
                mpsc::error::TrySendError::Closed(_) => MeshError::Closed,
            })
        };
        if result.is_err() {
            self.waiting_bytes.fetch_sub(size, Ordering::Relaxed);
        }
        result
    }
}

impl OutboxWriter {
    /// Sends all frames, and a heartbeat whenever there has been none for a while. Returns when the
    /// last [`Outbox`] is gone and everything is sent.
    pub(crate) async fn run(mut self) -> Result<(), MeshError> {
        loop {
            match timeout(HEARTBEAT_INTERVAL, self.frames.recv()).await {
                Ok(Some(frame)) => {
                    self.waiting_bytes.fetch_sub(frame.len(), Ordering::Relaxed);
                    self.writer.send_encoded(&frame).await?;
                }
                Ok(None) => return Ok(()),
                Err(_) => self.writer.send(&Frame::Heartbeat).await?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocol::{FrameReader, IDLE_DEADLINE},
        transport::RawStream,
    };

    const KEY: [u8; 32] = [7; 32];

    #[tokio::test(start_paused = true)]
    async fn a_quiet_connection_carries_heartbeats() {
        let (left, right) = RawStream::pair();
        let (outbox, writer) = Outbox::new(FrameWriter::new(left.writer, &KEY));
        let mut reader = FrameReader::new(right.reader, &KEY);
        let sending = tokio::spawn(writer.run());
        for _ in 0..3 {
            let frame = reader.receive(IDLE_DEADLINE).await.unwrap();
            assert!(matches!(frame, Some(Frame::Heartbeat)));
        }
        outbox.send(&Frame::Ack { request: 1 }).unwrap();
        drop(outbox);
        let frame = reader.receive(IDLE_DEADLINE).await.unwrap();
        assert!(matches!(frame, Some(Frame::Ack { request: 1 })));
        sending.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_receiver_that_takes_nothing_does_not_use_up_the_memory() {
        let (left, _right) = RawStream::pair();
        let (outbox, _writer) = Outbox::new(FrameWriter::new(left.writer, &KEY));
        let large: Arc<[u8]> = vec![0; MAX_WAITING_BYTES / 4].into();
        for _ in 0..4 {
            outbox.send_encoded(Arc::clone(&large)).unwrap();
        }
        assert!(matches!(
            outbox.send_encoded(large),
            Err(MeshError::Busy(_))
        ));

        let (left, _right) = RawStream::pair();
        let (outbox, _writer) = Outbox::new(FrameWriter::new(left.writer, &KEY));
        for _ in 0..MAX_WAITING_FRAMES {
            outbox.send(&Frame::Heartbeat).unwrap();
        }
        assert!(matches!(
            outbox.send(&Frame::Heartbeat),
            Err(MeshError::Busy(_))
        ));
    }
}
