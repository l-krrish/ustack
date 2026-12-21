//! TCP socket table: listeners, connections, demultiplexing and the
//! sans-IO socket API on [`Interface`].
//!
//! Handles are plain integers. The async `TcpListener`/`TcpStream` types in
//! M4 will wrap them; for now callers drive these methods directly.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::BuildHasher;
use std::net::SocketAddrV4;
use std::time::Instant;

use ustack_wire::ipv4::{Ipv4Repr, Protocol};
use ustack_wire::tcp::{Flags, TcpRepr};

use super::{Interface, is_unicast};
use crate::tcp::cc::Algorithm;
use crate::tcp::{CloseReason, IsnGenerator, Segment, State, Tcb};

const EPHEMERAL_FIRST: u16 = 49152;
const EPHEMERAL_COUNT: u32 = 16384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SocketHandle(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpError {
    InvalidHandle,
    AddrInUse,
    /// No free ephemeral port for this destination.
    NoPorts,
    /// Destination is off-link and no gateway is configured.
    NoRoute,
    /// Our sending side is closed, or the connection is not established yet
    /// in a way that allows queueing.
    NotWritable,
    /// The peer closed its side and all data has been read (EOF).
    Finished,
    /// The connection is closed (reset, refused, aborted).
    Closed(CloseReason),
}

impl fmt::Display for TcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TcpError::InvalidHandle => f.write_str("invalid socket handle"),
            TcpError::AddrInUse => f.write_str("address in use"),
            TcpError::NoPorts => f.write_str("no free ephemeral port"),
            TcpError::NoRoute => f.write_str("no route to host"),
            TcpError::NotWritable => f.write_str("connection not writable"),
            TcpError::Finished => f.write_str("connection finished"),
            TcpError::Closed(r) => write!(f, "connection closed: {r:?}"),
        }
    }
}

impl std::error::Error for TcpError {}

#[derive(Debug)]
struct Conn {
    tcb: Tcb,
    /// Port of the listener that created it (passive opens only).
    listener: Option<u16>,
    /// Handed to the user (always true for active opens).
    accepted: bool,
    /// The user dropped its handle; reap once CLOSED.
    released: bool,
}

#[derive(Debug)]
struct Listener {
    backlog: usize,
    /// Established connections waiting for `tcp_accept`.
    queue: VecDeque<SocketHandle>,
}

#[derive(Debug, Default)]
pub(super) struct TcpTable {
    // Keyed by our own handles, so a fast non-keyed hash is safe here.
    // (`by_tuple` keeps SipHash: remote peers choose those keys.)
    conns: HashMap<SocketHandle, Conn, HandleHash>,
    /// Live (non-CLOSED) connections by (local, remote).
    by_tuple: HashMap<(SocketAddrV4, SocketAddrV4), SocketHandle>,
    listeners: HashMap<u16, Listener>,
    next_handle: u32,
    next_ephemeral: Option<u16>,
    isn: IsnGenerator,
    /// Connections touched since the last `tcp_take_events` (may repeat).
    changed: Vec<SocketHandle>,
    /// Listeners whose accept queue grew since the last `tcp_take_events`.
    accept_ready: Vec<u16>,
    /// Congestion control for new connections.
    cc: Algorithm,
}

/// Which sockets may have become readable, writable, connected, closed or
/// acceptable. The async layer wakes exactly the tasks waiting on these.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TcpEvents {
    pub conns: Vec<SocketHandle>,
    pub listeners: Vec<u16>,
}

impl TcpEvents {
    pub fn is_empty(&self) -> bool {
        self.conns.is_empty() && self.listeners.is_empty()
    }
}

impl Interface {
    // ---- public socket API ----------------------------------------------

    /// Start accepting connections on `port`. `backlog` bounds connections
    /// that are handshaking or waiting in the accept queue.
    pub fn tcp_listen(&mut self, port: u16, backlog: usize) -> Result<(), TcpError> {
        if self.tcp.listeners.contains_key(&port) {
            return Err(TcpError::AddrInUse);
        }
        self.tcp.listeners.insert(
            port,
            Listener {
                backlog: backlog.max(1),
                queue: VecDeque::new(),
            },
        );
        Ok(())
    }

    /// Stop listening. Connections not yet accepted are aborted.
    pub fn tcp_unlisten(&mut self, port: u16, now: Instant) {
        if self.tcp.listeners.remove(&port).is_none() {
            return;
        }
        let pending: Vec<SocketHandle> = self
            .tcp
            .conns
            .iter()
            .filter(|(_, c)| c.listener == Some(port) && !c.accepted)
            .map(|(h, _)| *h)
            .collect();
        for h in pending {
            let _ = self.with_tcb(h, now, |t| t.abort());
        }
    }

    /// Take the next established connection from `port`'s accept queue.
    pub fn tcp_accept(&mut self, port: u16) -> Option<SocketHandle> {
        let h = self.tcp.listeners.get_mut(&port)?.queue.pop_front()?;
        if let Some(c) = self.tcp.conns.get_mut(&h) {
            c.accepted = true;
        }
        Some(h)
    }

    /// Active open to `remote` from an ephemeral port.
    pub fn tcp_connect(
        &mut self,
        remote: SocketAddrV4,
        now: Instant,
    ) -> Result<SocketHandle, TcpError> {
        let port = self.ephemeral_port(remote)?;
        self.tcp_connect_from(port, remote, now)
    }

    /// Active open to `remote` from a specific local port.
    pub fn tcp_connect_from(
        &mut self,
        local_port: u16,
        remote: SocketAddrV4,
        now: Instant,
    ) -> Result<SocketHandle, TcpError> {
        if self.next_hop(*remote.ip()).is_none() {
            return Err(TcpError::NoRoute);
        }
        let local = SocketAddrV4::new(self.cfg.ip, local_port);
        if self.tcp.by_tuple.contains_key(&(local, remote)) {
            return Err(TcpError::AddrInUse);
        }
        let iss = self.tcp.isn.isn(local, remote, now);
        let mut tcb = Tcb::connect(local, remote, iss, now);
        tcb.set_congestion_control(self.tcp.cc);
        let h = self.insert_conn(tcb, None);
        self.flush_tcp(h, State::Closed, now);
        Ok(h)
    }

    pub fn tcp_state(&self, h: SocketHandle) -> Option<State> {
        self.tcp.conns.get(&h).map(|c| c.tcb.state())
    }

    /// (local, remote) addresses of a connection.
    pub fn tcp_endpoints(&self, h: SocketHandle) -> Option<(SocketAddrV4, SocketAddrV4)> {
        self.tcp
            .conns
            .get(&h)
            .map(|c| (c.tcb.local(), c.tcb.remote()))
    }

    /// Queue data for sending. Returns how many bytes fit in the send buffer.
    pub fn tcp_send(
        &mut self,
        h: SocketHandle,
        data: &[u8],
        now: Instant,
    ) -> Result<usize, TcpError> {
        let tcb = &self.tcp.conns.get(&h).ok_or(TcpError::InvalidHandle)?.tcb;
        if tcb.state() == State::Closed {
            return Err(TcpError::Closed(
                tcb.close_reason().unwrap_or(CloseReason::Normal),
            ));
        }
        self.with_tcb(h, now, |t| t.send(data, now))?
            .map_err(|_| TcpError::NotWritable)
    }

    /// Read received data. `Ok(0)` means nothing is available yet;
    /// `Err(Finished)` means EOF.
    pub fn tcp_recv(
        &mut self,
        h: SocketHandle,
        buf: &mut [u8],
        now: Instant,
    ) -> Result<usize, TcpError> {
        let n = self.with_tcb(h, now, |t| t.recv(buf, now))?;
        let tcb = &self.tcp.conns.get(&h).ok_or(TcpError::InvalidHandle)?.tcb;
        if n > 0 || buf.is_empty() {
            Ok(n)
        } else if tcb.at_eof() {
            Err(TcpError::Finished)
        } else if tcb.state() == State::Closed {
            match tcb.close_reason() {
                Some(CloseReason::Normal) | None => Err(TcpError::Finished),
                Some(r) => Err(TcpError::Closed(r)),
            }
        } else {
            Ok(0)
        }
    }

    /// Close our sending side; a FIN follows any queued data.
    pub fn tcp_close(&mut self, h: SocketHandle, now: Instant) -> Result<(), TcpError> {
        self.with_tcb(h, now, |t| t.close(now))
    }

    /// Reset the connection immediately.
    pub fn tcp_abort(&mut self, h: SocketHandle, now: Instant) -> Result<(), TcpError> {
        self.with_tcb(h, now, |t| t.abort())
    }

    /// The user is done with `h`. The connection closes gracefully if it
    /// has not already, and is freed once it reaches CLOSED.
    pub fn tcp_release(&mut self, h: SocketHandle, now: Instant) {
        let Some(c) = self.tcp.conns.get_mut(&h) else {
            return;
        };
        c.released = true;
        let _ = self.with_tcb(h, now, |t| t.close(now));
    }

    /// Congestion control algorithm for connections opened from now on.
    pub fn set_congestion_control(&mut self, algo: Algorithm) {
        self.tcp.cc = algo;
    }

    pub fn congestion_control(&self) -> Algorithm {
        self.tcp.cc
    }

    /// Run `f` on a connection's TCB for inspection (cwnd, SACK, ...).
    pub fn tcp_inspect<R>(&self, h: SocketHandle, f: impl FnOnce(&Tcb) -> R) -> Option<R> {
        self.tcp.conns.get(&h).map(|c| f(&c.tcb))
    }

    /// Check every connection's invariants and the socket table's own
    /// consistency (for fuzzing and property tests).
    #[doc(hidden)]
    pub fn tcp_check_invariants(&self) -> Result<(), String> {
        for (h, c) in &self.tcp.conns {
            c.tcb
                .check_invariants()
                .map_err(|e| format!("{h:?}: {e}"))?;
            let key = (c.tcb.local(), c.tcb.remote());
            let indexed = self.tcp.by_tuple.get(&key) == Some(h);
            if indexed != (c.tcb.state() != State::Closed) {
                return Err(format!(
                    "{h:?}: tuple index out of sync in {:?}",
                    c.tcb.state()
                ));
            }
        }
        if self.tcp.by_tuple.len() > self.tcp.conns.len() {
            return Err("tuple index has stale entries".into());
        }
        Ok(())
    }

    /// Connections in the table (including ones in TIME-WAIT).
    pub fn tcp_connection_count(&self) -> usize {
        self.tcp.conns.len()
    }

    /// Why the connection closed, once it has.
    pub fn tcp_close_reason(&self, h: SocketHandle) -> Option<CloseReason> {
        self.tcp.conns.get(&h).and_then(|c| c.tcb.close_reason())
    }

    /// Bytes queued for sending that the peer has not acknowledged yet.
    pub fn tcp_send_queued(&self, h: SocketHandle) -> Option<usize> {
        self.tcp.conns.get(&h).map(|c| c.tcb.send_queued())
    }

    /// Sockets whose state may have changed since the last call (deduplicated).
    pub fn tcp_take_events(&mut self) -> TcpEvents {
        let mut conns = std::mem::take(&mut self.tcp.changed);
        conns.sort_unstable();
        conns.dedup();
        let mut listeners = std::mem::take(&mut self.tcp.accept_ready);
        listeners.sort_unstable();
        listeners.dedup();
        TcpEvents { conns, listeners }
    }

    // ---- crate-internal: input, timers --------------------------------------

    /// Deliver a parsed segment. Returns `false` if nothing wants it, in
    /// which case the caller answers with a RST.
    pub(super) fn tcp_input(&mut self, ip: &Ipv4Repr, seg: &TcpRepr, now: Instant) -> bool {
        let local = SocketAddrV4::new(ip.dst, seg.dst_port);
        let remote = SocketAddrV4::new(ip.src, seg.src_port);
        if let Some(&h) = self.tcp.by_tuple.get(&(local, remote)) {
            let _ = self.with_tcb(h, now, |t| t.on_segment(seg, now));
            return true;
        }
        if !self.tcp.listeners.contains_key(&seg.dst_port) {
            return false;
        }

        // LISTEN (RFC 9293 §3.10.7.2).
        if seg.flags.contains(Flags::RST) {
            return true;
        }
        if seg.ack.is_some() {
            return false; // <SEQ=SEG.ACK><CTL=RST>
        }
        if !seg.flags.contains(Flags::SYN) || !is_unicast(ip.src) {
            return true;
        }
        let port = seg.dst_port;
        let in_progress = self
            .tcp
            .conns
            .values()
            .filter(|c| c.listener == Some(port) && !c.accepted && c.tcb.state() != State::Closed)
            .count();
        if in_progress >= self.tcp.listeners[&port].backlog {
            self.stats.tcp_syn_dropped += 1;
            return true;
        }
        let iss = self.tcp.isn.isn(local, remote, now);
        let mut tcb = Tcb::accept_syn(local, remote, seg, iss, now);
        tcb.set_congestion_control(self.tcp.cc);
        let h = self.insert_conn(tcb, Some(port));
        self.flush_tcp(h, State::Listen, now);
        true
    }

    pub(super) fn tcp_poll_at(&self) -> Option<Instant> {
        self.tcp
            .conns
            .values()
            .filter_map(|c| c.tcb.poll_at())
            .min()
    }

    pub(super) fn tcp_poll(&mut self, now: Instant) {
        let due: Vec<SocketHandle> = self
            .tcp
            .conns
            .iter()
            .filter(|(_, c)| c.tcb.poll_at().is_some_and(|t| t <= now))
            .map(|(h, _)| *h)
            .collect();
        for h in due {
            let _ = self.with_tcb(h, now, |t| t.poll(now));
        }
    }

    // ---- helpers -------------------------------------------------------------

    fn insert_conn(&mut self, tcb: Tcb, listener: Option<u16>) -> SocketHandle {
        let h = SocketHandle(self.tcp.next_handle);
        self.tcp.next_handle = self.tcp.next_handle.wrapping_add(1);
        self.tcp.by_tuple.insert((tcb.local(), tcb.remote()), h);
        self.tcp.conns.insert(
            h,
            Conn {
                tcb,
                listener,
                accepted: listener.is_none(),
                released: false,
            },
        );
        h
    }

    /// Run `f` on a connection's TCB, then send its output and update
    /// bookkeeping (accept queue, stats, reaping).
    fn with_tcb<R>(
        &mut self,
        h: SocketHandle,
        now: Instant,
        f: impl FnOnce(&mut Tcb) -> R,
    ) -> Result<R, TcpError> {
        let c = self.tcp.conns.get_mut(&h).ok_or(TcpError::InvalidHandle)?;
        let before = c.tcb.state();
        let r = f(&mut c.tcb);
        self.flush_tcp(h, before, now);
        Ok(r)
    }

    fn flush_tcp(&mut self, h: SocketHandle, before: State, now: Instant) {
        let Some(c) = self.tcp.conns.get_mut(&h) else {
            return;
        };
        let segments = c.tcb.take_output();
        let (local, remote, after) = (c.tcb.local(), c.tcb.remote(), c.tcb.state());
        self.tcp.changed.push(h);

        let handshaking =
            |s: State| matches!(s, State::SynSent | State::SynReceived | State::Listen);
        if handshaking(before) && !handshaking(after) && after != State::Closed {
            self.stats.tcp_conns_established += 1;
            if let Some(port) = c.listener
                && !c.accepted
                && let Some(l) = self.tcp.listeners.get_mut(&port)
            {
                l.queue.push_back(h);
                self.tcp.accept_ready.push(port);
            }
        }

        for seg in &segments {
            self.emit_tcp(local, remote, seg, now);
        }

        if after == State::Closed {
            // Only unindex if the entry is still ours: a dead handle the app
            // has not released yet can share its 4-tuple with a newer
            // connection (e.g. the peer reconnected after we aborted).
            if self.tcp.by_tuple.get(&(local, remote)) == Some(&h) {
                self.tcp.by_tuple.remove(&(local, remote));
            }
            let c = &self.tcp.conns[&h];
            let unaccepted = c.listener.is_some() && !c.accepted;
            if c.released || unaccepted {
                if let Some(l) = c.listener.and_then(|p| self.tcp.listeners.get_mut(&p)) {
                    l.queue.retain(|x| *x != h);
                }
                self.tcp.conns.remove(&h);
            }
        }
    }

    fn emit_tcp(&mut self, local: SocketAddrV4, remote: SocketAddrV4, seg: &Segment, now: Instant) {
        let repr = seg.repr(local.port(), remote.port());
        let (src, dst) = (*local.ip(), *remote.ip());
        if seg.flags.contains(Flags::RST) {
            self.stats.tcp_rst_sent += 1;
        }
        self.send_ipv4(
            dst,
            Protocol::Tcp,
            repr.buffer_len(),
            |b| repr.emit(b, src, dst),
            now,
        );
    }

    fn ephemeral_port(&mut self, remote: SocketAddrV4) -> Result<u16, TcpError> {
        let start = *self.tcp.next_ephemeral.get_or_insert_with(|| {
            let r = std::collections::hash_map::RandomState::new().hash_one(0u8);
            EPHEMERAL_FIRST + (r % EPHEMERAL_COUNT as u64) as u16
        });
        for i in 0..EPHEMERAL_COUNT {
            let off = ((start - EPHEMERAL_FIRST) as u32 + i) % EPHEMERAL_COUNT;
            let port = EPHEMERAL_FIRST + off as u16;
            let local = SocketAddrV4::new(self.cfg.ip, port);
            if !self.tcp.by_tuple.contains_key(&(local, remote))
                && !self.tcp.listeners.contains_key(&port)
            {
                self.tcp.next_ephemeral =
                    Some(EPHEMERAL_FIRST + ((off + 1) % EPHEMERAL_COUNT) as u16);
                return Ok(port);
            }
        }
        Err(TcpError::NoPorts)
    }
}

/// Hasher for [`SocketHandle`]s: handles are small sequential integers we
/// assign, so one multiply (Fibonacci hashing) spreads them well.
#[derive(Default, Clone, Copy)]
struct HandleHash;

impl std::hash::BuildHasher for HandleHash {
    type Hasher = HandleHasher;
    fn build_hasher(&self) -> HandleHasher {
        HandleHasher(0)
    }
}

#[derive(Default)]
struct HandleHasher(u64);

impl std::hash::Hasher for HandleHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(8) ^ b as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }
    fn write_u32(&mut self, n: u32) {
        self.0 = (self.0 ^ n as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod proptests;
