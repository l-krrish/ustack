//! `ustack`: an async userspace TCP/IP stack on Linux TAP devices.
//!
//! Layout (see PLAN.md):
//! * [`tap`]: async TAP device (the only `unsafe` in the project)
//! * [`arp_cache`]: neighbor cache with expiry + parked packets
//! * [`iface`]: sans-IO core: `receive(frame, now)`,
//!   `poll_transmit()`, `poll_at()`
//! * `tcp` (M2–M3, TODO): connection state machine + buffers
//! * `socket` (M4, TODO): async `TcpListener` / `TcpStream`

pub mod arp_cache;
pub mod iface;
pub mod tap;

pub use ustack_wire as wire;

use std::io;

use crate::iface::Interface;
use crate::tap::Tap;

/// Drive `iface` over `tap` forever: feed received frames in, run timers
/// when `poll_at` says so, and write out whatever the interface queued.
/// `on_event` runs after each event is fully processed (e.g. to log stats).
///
/// Inside the loop, `Tap::recv` is cancel-safe (a frame is only read inside
/// `try_io`), so a timer winning the `select!` never loses one. `run` itself
/// is **not** cancel-safe: dropping it mid-drain loses the frame being sent,
/// so don't race it against other futures. Use `on_event` instead.
pub async fn run(
    tap: &Tap,
    iface: &mut Interface,
    mut on_event: impl FnMut(&Interface),
) -> io::Result<()> {
    let mut buf = vec![0u8; 65536];
    loop {
        let deadline = iface.poll_at().map(tokio::time::Instant::from_std);
        tokio::select! {
            res = tap.recv(&mut buf) => {
                let n = res?;
                iface.receive(&buf[..n], std::time::Instant::now());
            }
            _ = sleep_until(deadline) => iface.poll(std::time::Instant::now()),
        }
        while let Some(frame) = iface.poll_transmit() {
            tap.send(&frame).await?;
        }
        on_event(iface);
    }
}

async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}
