//! A running stack: the sans-IO core behind a mutex, driven by a background
//! Tokio task, with wakers for the async socket types in [`crate::socket`].
//!
//! Locking rule: the core mutex is a `std::sync::Mutex` and is never held
//! across an `.await`. Socket calls lock, do their sans-IO operation, register
//! a waker if they must wait, unlock, and poke the driver with a `Notify` so
//! anything they queued (data, FIN, SYN) is transmitted.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Waker;
use std::time::Instant;

use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::device::Device;
use crate::iface::{Config, Interface, SocketHandle};
use crate::impair::{Direction, Impairer, Impairment};

/// Tasks waiting on sockets, keyed by what they wait for.
#[derive(Debug, Default)]
pub(crate) struct Wakers {
    pub read: HashMap<SocketHandle, Waker>,
    pub write: HashMap<SocketHandle, Waker>,
    pub accept: HashMap<u16, Waker>,
}

#[derive(Debug)]
pub(crate) struct Core {
    pub iface: Interface,
    pub wakers: Wakers,
}

impl Core {
    /// Wakers of every socket the core reports as changed.
    fn take_ready_wakers(&mut self) -> Vec<Waker> {
        let ev = self.iface.tcp_take_events();
        let mut out = Vec::new();
        for h in ev.conns {
            out.extend(self.wakers.read.remove(&h));
            out.extend(self.wakers.write.remove(&h));
        }
        for port in ev.listeners {
            out.extend(self.wakers.accept.remove(&port));
        }
        out
    }
}

#[derive(Debug)]
pub(crate) struct Shared {
    core: Mutex<Core>,
    /// Pokes the driver: something was queued for transmission.
    notify: Notify,
}

impl Shared {
    pub fn lock(&self) -> MutexGuard<'_, Core> {
        self.core
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn kick(&self) {
        self.notify.notify_one();
    }
}

#[derive(Debug)]
struct Inner {
    shared: Arc<Shared>,
    driver: JoinHandle<()>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// A userspace TCP/IP stack running on a [`Device`]. Cheap to clone; the
/// driver task stops when the last clone (including sockets) is dropped.
#[derive(Debug, Clone)]
pub struct Stack {
    inner: Arc<Inner>,
}

impl Stack {
    /// Start a stack on `device`. Must be called inside a Tokio runtime.
    pub fn new<D: Device>(device: D, config: Config) -> Stack {
        Stack::with_impairment(device, config, Impairment::default())
    }

    /// Like [`Stack::new`], with loss/delay/reordering applied in the driver.
    pub fn with_impairment<D: Device>(device: D, config: Config, impairment: Impairment) -> Stack {
        let shared = Arc::new(Shared {
            core: Mutex::new(Core {
                iface: Interface::new(config),
                wakers: Wakers::default(),
            }),
            notify: Notify::new(),
        });
        let driver = tokio::spawn({
            let shared = shared.clone();
            async move {
                if let Err(e) = drive(device, &shared, impairment).await {
                    tracing::error!("ustack driver stopped: {e}");
                }
            }
        });
        Stack {
            inner: Arc::new(Inner { shared, driver }),
        }
    }

    pub fn config(&self) -> Config {
        *self.shared().lock().iface.config()
    }

    /// Congestion control for connections opened from now on.
    pub fn set_congestion_control(&self, algo: crate::tcp::cc::Algorithm) {
        self.shared().lock().iface.set_congestion_control(algo);
    }

    /// A snapshot of the interface counters.
    pub fn stats(&self) -> crate::iface::Stats {
        self.shared().lock().iface.stats().clone()
    }

    pub(crate) fn shared(&self) -> &Shared {
        &self.inner.shared
    }
}

/// The driver loop: transmit what the core queued, wake ready tasks, then
/// wait for a frame, a timer, or a poke from a socket call.
async fn drive<D: Device>(device: D, shared: &Shared, impairment: Impairment) -> io::Result<()> {
    let mut buf = vec![0u8; 65536];
    let mut link = Impairer::new(impairment);
    loop {
        let (frames, wakers, poll_at) = {
            let mut core = shared.lock();
            let mut frames = Vec::new();
            while let Some(f) = core.iface.poll_transmit() {
                frames.push(f);
            }
            let wakers = core.take_ready_wakers();
            (frames, wakers, core.iface.poll_at())
        };
        wakers.into_iter().for_each(Waker::wake);
        let now = Instant::now();
        for frame in frames {
            if let Some(frame) = link.offer(Direction::Tx, frame, now) {
                device.send(&frame).await?;
            }
        }

        let deadline = [poll_at, link.next_at()]
            .into_iter()
            .flatten()
            .min()
            .map(tokio::time::Instant::from_std);
        tokio::select! {
            res = device.recv(&mut buf) => {
                let n = res?;
                let now = Instant::now();
                if let Some(frame) = link.offer(Direction::Rx, buf[..n].to_vec(), now) {
                    shared.lock().iface.receive(&frame, now);
                }
            }
            _ = crate::sleep_until(deadline) => {
                let now = Instant::now();
                for (dir, frame) in link.due(now) {
                    match dir {
                        Direction::Rx => shared.lock().iface.receive(&frame, now),
                        Direction::Tx => device.send(&frame).await?,
                    }
                }
                shared.lock().iface.poll(now);
            }
            _ = shared.notify.notified() => {}
        }
    }
}
