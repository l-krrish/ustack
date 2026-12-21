//! `ustack`: an async userspace TCP/IP stack on Linux TAP devices.
//!
//! Layout:
//! * [`tap`]: async TAP device (the only `unsafe` in the project)
//! * [`arp_cache`]: neighbor cache with expiry + parked packets
//! * [`iface`]: sans-IO core: `receive(frame, now)`,
//!   `poll_transmit()`, `poll_at()`
//! * [`tcp`]: connection state machine (TCB)
//! * [`impair`]: optional loss/delay/reordering in the driver (`USTACK_IMPAIR`)
//! * [`device`]: the `Device` trait (TAP, in-memory pair)
//! * [`stack`] + [`socket`]: a running `Stack` with async `TcpListener` / `TcpStream`

pub mod arp_cache;
pub mod device;
pub mod iface;
pub mod impair;
pub mod socket;
pub mod stack;
pub mod tap;
pub mod tcp;

pub use ustack_wire as wire;

pub use device::{Device, MemDevice};
pub use socket::{TcpListener, TcpStream};
pub use stack::Stack;

use std::io;
use std::ops::ControlFlow;
use std::time::Instant;

use crate::iface::Interface;
use crate::impair::{Direction, Impairer, Impairment};
use crate::tap::Tap;

/// Drive `iface` over `tap`: feed received frames in, run timers when
/// `poll_at` says so, and write out whatever the interface queued.
///
/// After every event, `app` runs with `&mut Interface` and the current time.
/// That is where application code accepts, reads and writes (anything it
/// queues is transmitted right after). Return `ControlFlow::Break(())` to
/// stop; `run` then returns `Ok(())`.
///
/// Inside the loop, `Tap::recv` is cancel-safe (a frame is only read inside
/// `try_io`), so a timer winning the `select!` never loses one. `run` itself
/// is **not** cancel-safe: dropping it mid-drain loses the frame being sent,
/// so don't race it against other futures. Put that logic in `app`.
pub async fn run(
    tap: &Tap,
    iface: &mut Interface,
    app: impl FnMut(&mut Interface, Instant) -> ControlFlow<()>,
) -> io::Result<()> {
    run_impaired(tap, iface, Impairment::default(), app).await
}

/// Like [`run`], but every frame in both directions first goes through an
/// [`Impairment`] (loss, delay, reordering).
pub async fn run_impaired(
    tap: &Tap,
    iface: &mut Interface,
    impairment: Impairment,
    mut app: impl FnMut(&mut Interface, Instant) -> ControlFlow<()>,
) -> io::Result<()> {
    let mut buf = vec![0u8; 65536];
    let mut link = Impairer::new(impairment);
    let mut stop = false;
    loop {
        // Drain first, so frames queued before `run` (e.g. a SYN from
        // `tcp_connect`) go out immediately.
        while let Some(frame) = iface.poll_transmit() {
            if let Some(frame) = link.offer(Direction::Tx, frame, Instant::now()) {
                tap.send(&frame).await?;
            }
        }
        if stop {
            return Ok(());
        }
        let deadline = [iface.poll_at(), link.next_at()]
            .into_iter()
            .flatten()
            .min()
            .map(tokio::time::Instant::from_std);
        tokio::select! {
            res = tap.recv(&mut buf) => {
                let n = res?;
                let now = Instant::now();
                if let Some(frame) = link.offer(Direction::Rx, buf[..n].to_vec(), now) {
                    iface.receive(&frame, now);
                }
            }
            _ = sleep_until(deadline) => {
                let now = Instant::now();
                for (dir, frame) in link.due(now) {
                    match dir {
                        Direction::Rx => iface.receive(&frame, now),
                        Direction::Tx => {
                            tap.send(&frame).await?;
                        }
                    }
                }
                iface.poll(now);
            }
        }
        stop = app(iface, Instant::now()).is_break();
    }
}

pub(crate) async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}
