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
