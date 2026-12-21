//! Where Ethernet frames come from and go to.
//!
//! [`Tap`] is the real device; [`MemDevice::pair`] is a virtual cable between
//! two in-process stacks, for tests that need no root and no TAP.

use std::future::Future;
use std::io;

use tokio::sync::{Mutex, mpsc};

use crate::tap::Tap;

/// An Ethernet device. `recv` must be cancel-safe: if its future is dropped
/// before completing, no frame may be lost (the driver races it with timers).
pub trait Device: Send + Sync + 'static {
    /// Receive one frame into `buf`, returning its length.
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// Send one frame.
    fn send(&self, frame: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

impl Device for Tap {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        Tap::recv(self, buf).await
    }

    async fn send(&self, frame: &[u8]) -> io::Result<()> {
        Tap::send(self, frame).await.map(|_| ())
    }
}

/// One end of an in-memory Ethernet cable.
#[derive(Debug)]
pub struct MemDevice {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl MemDevice {
    /// Two devices wired back to back: what one sends, the other receives.
    pub fn pair() -> (MemDevice, MemDevice) {
        let (a_tx, b_rx) = mpsc::unbounded_channel();
        let (b_tx, a_rx) = mpsc::unbounded_channel();
        (
            MemDevice {
                tx: a_tx,
                rx: Mutex::new(a_rx),
            },
            MemDevice {
                tx: b_tx,
                rx: Mutex::new(b_rx),
            },
        )
    }
}

impl Device for MemDevice {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        // `mpsc::Receiver::recv` is cancel-safe, so this is too.
        let frame = self.rx.lock().await.recv().await;
        let frame = frame
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "peer device dropped"))?;
        let n = frame.len().min(buf.len());
        buf[..n].copy_from_slice(&frame[..n]);
        Ok(n)
    }

    async fn send(&self, frame: &[u8]) -> io::Result<()> {
        // A vanished peer is a cable unplugged: frames are silently lost.
        let _ = self.tx.send(frame.to_vec());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pair_carries_frames_both_ways() {
        let (a, b) = MemDevice::pair();
        a.send(b"ping").await.unwrap();
        b.send(b"pong").await.unwrap();
        let mut buf = [0u8; 16];
        let n = b.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        let n = a.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
    }
}
