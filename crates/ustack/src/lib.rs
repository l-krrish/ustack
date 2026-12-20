//! `ustack`: an async userspace TCP/IP stack on Linux TAP devices.
//!
//! Layout:
//! * [`tap`]: async TAP device (the only `unsafe` in the project)
//! * [`arp_cache`]: neighbor cache with expiry + parked packets
//! * [`iface`]: sans-IO core: `receive(frame, now)`,
//!   `poll_transmit()`, `poll_at()`
//! * [`tcp`]: connection state machine (TCB)
//! * `socket` (M4, TODO): async `TcpListener` / `TcpStream`

pub mod arp_cache;
pub mod iface;
pub mod tap;
pub mod tcp;

pub use ustack_wire as wire;

use std::io;
use std::ops::ControlFlow;
use std::time::Instant;

use crate::iface::Interface;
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
    mut app: impl FnMut(&mut Interface, Instant) -> ControlFlow<()>,
) -> io::Result<()> {
    let mut buf = vec![0u8; 65536];
    let mut stop = false;
    loop {
        // Drain first, so frames queued before `run` (e.g. a SYN from
        // `tcp_connect`) go out immediately.
        while let Some(frame) = iface.poll_transmit() {
            tap.send(&frame).await?;
        }
        if stop {
            return Ok(());
        }
        let deadline = iface.poll_at().map(tokio::time::Instant::from_std);
        tokio::select! {
            res = tap.recv(&mut buf) => {
                let n = res?;
                iface.receive(&buf[..n], Instant::now());
            }
            _ = sleep_until(deadline) => iface.poll(Instant::now()),
        }
        stop = app(iface, Instant::now()).is_break();
    }
}

async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}
