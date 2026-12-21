//! Two full stacks wired back-to-back in memory: ARP, IPv4 and TCP running
//! end to end with no TAP device and a fake clock.

use super::*;
use crate::iface::Config;
use crate::tcp::cc::Algorithm;
use std::net::Ipv4Addr;
use std::time::Duration;
use ustack_wire::ethernet::MacAddr;

const A_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

struct Net {
    a: Interface,
    b: Interface,
    now: Instant,
}

impl Net {
    fn new() -> Net {
        let mk = |ip: Ipv4Addr| {
            let o = ip.octets();
            Interface::new(Config {
                mac: MacAddr([0x02, 0, o[0], o[1], o[2], o[3]]),
                ip,
                prefix_len: 24,
                gateway: None,
            })
        };
        Net {
            a: mk(A_IP),
            b: mk(B_IP),
            now: Instant::now(),
        }
    }

    /// Deliver frames both ways until the wire is quiet.
    fn pump(&mut self) {
        for _ in 0..10_000 {
            let mut moved = false;
            while let Some(f) = self.a.poll_transmit() {
                self.b.receive(&f, self.now);
                moved = true;
            }
            while let Some(f) = self.b.poll_transmit() {
                self.a.receive(&f, self.now);
                moved = true;
            }
            if !moved {
                return;
            }
        }
        panic!("network never went quiet");
    }

    fn advance(&mut self, d: Duration) {
        self.now += d;
        self.a.poll(self.now);
        self.b.poll(self.now);
        self.pump();
    }

    /// A connects to B:80; returns (A's handle, B's accepted handle).
    fn connected(&mut self) -> (SocketHandle, SocketHandle) {
        self.b.tcp_listen(80, 8).unwrap();
        let ha = self
            .a
            .tcp_connect(SocketAddrV4::new(B_IP, 80), self.now)
            .unwrap();
        self.pump();
        let hb = self.b.tcp_accept(80).expect("accepted connection");
        assert_eq!(self.a.tcp_state(ha), Some(State::Established));
        assert_eq!(self.b.tcp_state(hb), Some(State::Established));
        (ha, hb)
    }
}

fn read_all(i: &mut Interface, h: SocketHandle, now: Instant) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match i.tcp_recv(h, &mut buf, now) {
            Ok(0) | Err(_) => return out,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
}

#[test]
fn full_lifecycle_handshake_bulk_transfer_and_close() {
    let mut net = Net::new();
    let (ha, hb) = net.connected();
    let (la, ra) = net.a.tcp_endpoints(ha).unwrap();
    assert_eq!(ra, SocketAddrV4::new(B_IP, 80));
    assert!((EPHEMERAL_FIRST..=u16::MAX).contains(&la.port()));
    assert_eq!(net.b.tcp_endpoints(hb).unwrap(), (ra, la));

    // 1 MB A→B, bigger than both the send buffer and the receive window, so
    // flow control and window updates have to work.
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let mut sent = 0;
    let mut got = Vec::new();
    while got.len() < data.len() {
        if sent < data.len() {
            sent += net.a.tcp_send(ha, &data[sent..], net.now).unwrap();
        }
        net.pump();
        got.extend(read_all(&mut net.b, hb, net.now));
        net.pump();
    }
    assert_eq!(got, data);

    // B answers, then A closes first (active close), B second.
    net.b.tcp_send(hb, b"thanks", net.now).unwrap();
    net.pump();
    assert_eq!(read_all(&mut net.a, ha, net.now), b"thanks");

    net.a.tcp_close(ha, net.now).unwrap();
    net.pump();
    assert_eq!(net.a.tcp_state(ha), Some(State::FinWait2));
    assert_eq!(net.b.tcp_state(hb), Some(State::CloseWait));
    let mut buf = [0u8; 8];
    assert_eq!(
        net.b.tcp_recv(hb, &mut buf, net.now),
        Err(TcpError::Finished)
    );

    net.b.tcp_release(hb, net.now); // close + free
    net.pump();
    assert_eq!(net.a.tcp_state(ha), Some(State::TimeWait));
    assert_eq!(net.b.tcp_state(hb), None, "B freed after LAST-ACK");
    assert_eq!(net.b.tcp_connection_count(), 0);

    // TIME-WAIT holds the tuple for 2 MSL, then the connection is gone.
    net.a.tcp_release(ha, net.now);
    assert_eq!(net.a.poll_at(), Some(net.now + crate::tcp::TIME_WAIT));
    net.advance(crate::tcp::TIME_WAIT);
    assert_eq!(net.a.tcp_connection_count(), 0);
    assert_eq!(net.a.stats().tcp_conns_established, 1);
    assert_eq!(net.b.stats().tcp_conns_established, 1);
}

#[test]
fn events_report_touched_connections_and_ready_listeners() {
    let mut net = Net::new();
    net.b.tcp_listen(80, 8).unwrap();
    let ha = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    net.pump();
    let ev = net.b.tcp_take_events();
    assert_eq!(ev.listeners, [80]);
    assert_eq!(ev.conns.len(), 1);
    assert!(net.b.tcp_take_events().is_empty(), "drained");
    assert!(net.a.tcp_take_events().conns.contains(&ha));

    let hb = net.b.tcp_accept(80).unwrap();
    net.a.tcp_send(ha, b"hi", net.now).unwrap();
    assert_eq!(net.a.tcp_send_queued(ha), Some(2));
    net.pump();
    assert_eq!(net.b.tcp_take_events().conns, [hb]);
}

#[test]
fn simultaneous_open_both_sides_connect() {
    let mut net = Net::new();
    let ha = net
        .a
        .tcp_connect_from(5000, SocketAddrV4::new(B_IP, 6000), net.now)
        .unwrap();
    let hb = net
        .b
        .tcp_connect_from(6000, SocketAddrV4::new(A_IP, 5000), net.now)
        .unwrap();
    net.pump();
    assert_eq!(net.a.tcp_state(ha), Some(State::Established));
    assert_eq!(net.b.tcp_state(hb), Some(State::Established));

    net.a.tcp_send(ha, b"ping", net.now).unwrap();
    net.pump();
    assert_eq!(read_all(&mut net.b, hb, net.now), b"ping");
}

#[test]
fn simultaneous_close_both_reach_time_wait() {
    let mut net = Net::new();
    let (ha, hb) = net.connected();
    net.a.tcp_close(ha, net.now).unwrap();
    net.b.tcp_close(hb, net.now).unwrap(); // FINs cross on the wire
    net.pump();
    assert_eq!(net.a.tcp_state(ha), Some(State::TimeWait));
    assert_eq!(net.b.tcp_state(hb), Some(State::TimeWait));
}

#[test]
fn connect_to_closed_port_is_refused() {
    let mut net = Net::new();
    let h = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 81), net.now)
        .unwrap();
    net.pump();
    assert_eq!(net.a.tcp_state(h), Some(State::Closed));
    let mut buf = [0u8; 4];
    assert_eq!(
        net.a.tcp_recv(h, &mut buf, net.now),
        Err(TcpError::Closed(CloseReason::Refused))
    );
    assert_eq!(
        net.a.tcp_send(h, b"x", net.now),
        Err(TcpError::Closed(CloseReason::Refused))
    );
    net.a.tcp_release(h, net.now);
    assert_eq!(net.a.tcp_connection_count(), 0);
}

#[test]
fn abort_resets_the_peer() {
    let mut net = Net::new();
    let (ha, hb) = net.connected();
    net.a.tcp_abort(ha, net.now).unwrap();
    net.pump();
    let mut buf = [0u8; 4];
    assert_eq!(
        net.b.tcp_recv(hb, &mut buf, net.now),
        Err(TcpError::Closed(CloseReason::Reset))
    );
}

#[test]
fn a_dead_handle_does_not_unindex_a_newer_connection_on_the_same_tuple() {
    // Found by the property tests. B aborts, the peer's SYN is replayed
    // (a duplicate) and opens a fresh connection on the same 4-tuple; a
    // later call on B's old, unreleased handle must not orphan the new one.
    let mut net = Net::new();
    net.b.tcp_listen(80, 8).unwrap();
    net.a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    // Let ARP resolve and capture A's SYN on the way.
    let mut syn = None;
    for _ in 0..4 {
        while let Some(f) = net.a.poll_transmit() {
            // IPv4 (no options) carrying a TCP segment with only SYN set.
            if f[12..14] == [0x08, 0x00] && f[23] == 6 && f[47] == 0x02 {
                syn = Some(f.clone());
            }
            net.b.receive(&f, net.now);
        }
        while let Some(f) = net.b.poll_transmit() {
            net.a.receive(&f, net.now);
        }
    }
    net.pump();
    let old = net.b.tcp_accept(80).unwrap();
    net.b.tcp_abort(old, net.now).unwrap();
    // Replay the SYN straight to B (A never sees the result).
    let syn = syn.unwrap();
    net.b.receive(&syn, net.now);
    while net.b.poll_transmit().is_some() {}
    assert_eq!(
        net.b.tcp_connection_count(),
        2,
        "replayed SYN opened a new connection"
    );
    net.b.tcp_check_invariants().unwrap();
    let _ = net.b.tcp_close(old, net.now);
    net.b.tcp_check_invariants().unwrap();
}

#[test]
fn backlog_full_drops_syn() {
    let mut net = Net::new();
    net.b.tcp_listen(80, 1).unwrap();
    let h1 = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    net.pump();
    let h2 = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    net.pump();
    assert_eq!(net.a.tcp_state(h1), Some(State::Established));
    assert_eq!(net.a.tcp_state(h2), Some(State::SynSent)); // dropped, no RST
    assert_eq!(net.b.stats().tcp_syn_dropped, 1);

    // Accepting frees a backlog slot.
    net.b.tcp_accept(80).unwrap();
    let h3 = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    net.pump();
    assert_eq!(net.a.tcp_state(h3), Some(State::Established));
}

#[test]
fn reset_before_accept_removes_from_queue() {
    let mut net = Net::new();
    net.b.tcp_listen(80, 4).unwrap();
    let ha = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    net.pump();
    net.a.tcp_abort(ha, net.now).unwrap();
    net.pump();
    assert_eq!(net.b.tcp_accept(80), None);
    assert_eq!(net.b.tcp_connection_count(), 0);
}

#[test]
fn listen_twice_is_addr_in_use_and_unlisten_aborts_pending() {
    let mut net = Net::new();
    net.b.tcp_listen(80, 4).unwrap();
    assert_eq!(net.b.tcp_listen(80, 4), Err(TcpError::AddrInUse));
    let ha = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    net.pump();
    net.b.tcp_unlisten(80, net.now);
    net.pump();
    assert_eq!(net.a.tcp_state(ha), Some(State::Closed));
    assert_eq!(net.b.tcp_connection_count(), 0);
}

#[test]
fn connect_without_route_fails() {
    let mut net = Net::new();
    assert_eq!(
        net.a
            .tcp_connect(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53), net.now),
        Err(TcpError::NoRoute)
    );
}

// ---- lossy network simulation (M3) ------------------------------------------

use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// Link impairments, applied independently to every frame in each direction.
#[derive(Clone, Copy, Debug)]
struct Faults {
    loss: f64,
    dup: f64,
    /// Probability a frame gets extra random delay (so later frames overtake it).
    reorder: f64,
    delay: Duration,
    jitter: Duration,
    /// Bottleneck rate in bytes/s per direction (None = infinitely fast).
    rate: Option<f64>,
    /// Drop-tail queue in front of the bottleneck, in full-size packets.
    queue_pkts: usize,
}

const BAD_LINK: Faults = Faults {
    loss: 0.05,
    dup: 0.02,
    reorder: 0.10,
    delay: Duration::from_millis(10),
    jitter: Duration::from_millis(30),
    rate: None,
    queue_pkts: 0,
};

/// A frame on the wire: (arrival time, tiebreak, to_b, bytes).
type InFlight = (Instant, u64, bool, Vec<u8>);

/// Two stacks joined by an impaired link, driven by a discrete-event loop:
/// virtual time jumps straight to the next frame arrival or timer.
struct LossyNet {
    a: Interface,
    b: Interface,
    now: Instant,
    faults: Faults,
    rng: u64,
    wire: BinaryHeap<Reverse<InFlight>>,
    seq: u64,
    sent: u64,
    dropped: u64,
    /// When each direction's bottleneck finishes its current backlog (to A, to B).
    busy_until: [Instant; 2],
    queue_drops: u64,
}

impl LossyNet {
    fn new(seed: u64, faults: Faults) -> LossyNet {
        let Net { a, b, now } = Net::new();
        LossyNet {
            a,
            b,
            now,
            faults,
            rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            wire: BinaryHeap::new(),
            seq: 0,
            sent: 0,
            dropped: 0,
            busy_until: [now; 2],
            queue_drops: 0,
        }
    }

    fn rand(&mut self) -> f64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Move everything both stacks queued onto the wire, applying faults.
    fn launch(&mut self) {
        let mut frames = Vec::new();
        while let Some(f) = self.a.poll_transmit() {
            frames.push((true, f));
        }
        while let Some(f) = self.b.poll_transmit() {
            frames.push((false, f));
        }
        for (to_b, f) in frames {
            self.sent += 1;
            if self.rand() < self.faults.loss {
                self.dropped += 1;
                continue;
            }
            // Bottleneck: serialize at `rate` behind a drop-tail queue.
            let mut depart = self.now;
            if let Some(rate) = self.faults.rate {
                let dir = to_b as usize;
                let start = self.busy_until[dir].max(self.now);
                let backlog = start.saturating_duration_since(self.now);
                let capacity =
                    Duration::from_secs_f64(self.faults.queue_pkts as f64 * 1514.0 / rate);
                if backlog > capacity {
                    self.queue_drops += 1;
                    continue;
                }
                depart = start + Duration::from_secs_f64(f.len() as f64 / rate);
                self.busy_until[dir] = depart;
            }
            let copies = if self.rand() < self.faults.dup { 2 } else { 1 };
            for _ in 0..copies {
                let mut d = depart.saturating_duration_since(self.now) + self.faults.delay;
                if self.rand() < self.faults.reorder {
                    d += self.faults.jitter.mul_f64(self.rand());
                }
                self.seq += 1;
                self.wire
                    .push(Reverse((self.now + d, self.seq, to_b, f.clone())));
            }
        }
    }

    /// Advance to the next event. Returns false if nothing will ever happen.
    fn step(&mut self) -> bool {
        self.launch();
        let next_frame = self.wire.peek().map(|Reverse((t, ..))| *t);
        let Some(next) = [next_frame, self.a.poll_at(), self.b.poll_at()]
            .into_iter()
            .flatten()
            .min()
        else {
            return false;
        };
        self.now = self.now.max(next);
        while let Some(Reverse((t, ..))) = self.wire.peek()
            && *t <= self.now
        {
            let Reverse((_, _, to_b, f)) = self.wire.pop().unwrap();
            let dst = if to_b { &mut self.b } else { &mut self.a };
            dst.receive(&f, self.now);
        }
        self.a.poll(self.now);
        self.b.poll(self.now);
        for (name, i) in [("A", &self.a), ("B", &self.b)] {
            if let Err(e) = i.tcp_check_invariants() {
                panic!("{name} invariant violated at {:?}: {e}", self.now);
            }
        }
        true
    }

    /// Run `app` before every event until it returns true or `limit` of
    /// virtual time passes.
    fn run_until(&mut self, limit: Duration, mut app: impl FnMut(&mut LossyNet) -> bool) -> bool {
        let deadline = self.now + limit;
        loop {
            if app(self) {
                self.launch();
                return true;
            }
            if !self.step() || self.now > deadline {
                return false;
            }
        }
    }
}

/// One side of a bidirectional transfer: send `out`, then close; read to EOF.
struct Peer {
    h: Option<SocketHandle>,
    out: Vec<u8>,
    sent: usize,
    closed: bool,
    got: Vec<u8>,
    eof: bool,
}

impl Peer {
    fn new(h: Option<SocketHandle>, out: Vec<u8>) -> Peer {
        Peer {
            h,
            out,
            sent: 0,
            closed: false,
            got: Vec::new(),
            eof: false,
        }
    }

    fn drive(&mut self, i: &mut Interface, now: Instant) {
        let Some(h) = self.h else { return };
        if self.sent < self.out.len()
            && let Ok(n) = i.tcp_send(h, &self.out[self.sent..], now)
        {
            self.sent += n;
        }
        if self.sent == self.out.len() && !self.closed {
            i.tcp_close(h, now).unwrap();
            self.closed = true;
        }
        let mut buf = [0u8; 8192];
        while !self.eof {
            match i.tcp_recv(h, &mut buf, now) {
                Ok(0) => break,
                Ok(n) => self.got.extend_from_slice(&buf[..n]),
                Err(TcpError::Finished) => self.eof = true,
                Err(e) => panic!(
                    "connection failed: {e} (timeouts {:?}, state {:?}, sent {}, got {})",
                    i.tcp_inspect(h, |t| (t.timeouts(), t.fast_retransmits())),
                    i.tcp_state(h),
                    self.sent,
                    self.got.len()
                ),
            }
        }
    }
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    (0..len as u64)
        .map(|i| (i.wrapping_mul(31).wrapping_add(seed * 7) % 251) as u8)
        .collect()
}

/// Connect A→B over an impaired link, send `len` bytes each way at once,
/// close both sides, and check everything arrived intact and both
/// connections are fully torn down after TIME-WAIT.
fn lossy_bidirectional(seed: u64, faults: Faults, len: usize) -> (u64, u64) {
    let mut net = LossyNet::new(seed, faults);
    net.b.tcp_listen(80, 4).unwrap();
    let ha = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    let mut a = Peer::new(Some(ha), pattern(seed, len));
    let mut b = Peer::new(None, pattern(seed + 1, len));

    let done = net.run_until(Duration::from_secs(1800), |n| {
        if b.h.is_none() {
            b.h = n.b.tcp_accept(80);
        }
        a.drive(&mut n.a, n.now);
        b.drive(&mut n.b, n.now);
        a.eof && b.eof && a.got.len() == len && b.got.len() == len
    });
    assert!(
        done,
        "seed {seed}: stalled at {:?}: A sent {} got {} {:?}; B {:?} sent {} got {} {:?}; wire {}",
        net.now,
        a.sent,
        a.got.len(),
        net.a.tcp_state(ha),
        b.h,
        b.sent,
        b.got.len(),
        b.h.and_then(|h| net.b.tcp_state(h)),
        net.wire.len()
    );
    assert!(
        a.got == b.out && b.got == a.out,
        "seed {seed}: data corrupted"
    );

    net.a.tcp_release(ha, net.now);
    net.b.tcp_release(b.h.unwrap(), net.now);
    let gone = net.run_until(Duration::from_secs(600), |n| {
        n.a.tcp_connection_count() == 0 && n.b.tcp_connection_count() == 0
    });
    assert!(gone, "seed {seed}: connections never torn down");
    (net.sent, net.dropped)
}

#[test]
fn lossy_link_many_seeds_bidirectional_transfer_and_close() {
    let (mut sent, mut dropped) = (0, 0);
    for seed in 0..40 {
        let (s, d) = lossy_bidirectional(seed, BAD_LINK, 100_000);
        sent += s;
        dropped += d;
    }
    // Sanity check that the link really was lossy.
    assert!(
        dropped * 100 / sent >= 3,
        "only {dropped}/{sent} frames dropped"
    );
}

#[test]
fn lossy_link_one_megabyte() {
    lossy_bidirectional(1234, BAD_LINK, 1_000_000);
}

#[test]
fn very_bad_link_still_delivers() {
    let awful = Faults {
        loss: 0.25,
        dup: 0.10,
        reorder: 0.30,
        ..BAD_LINK
    };
    for seed in 100..110 {
        lossy_bidirectional(seed, awful, 30_000);
    }
}

// ---- congestion control on a bottleneck (M5) ----------------------------------

const BOTTLENECK: Faults = Faults {
    loss: 0.0,
    dup: 0.0,
    reorder: 0.0,
    delay: Duration::from_millis(10),
    jitter: Duration::ZERO,
    rate: Some(1_250_000.0), // 10 Mbit/s
    queue_pkts: 30,
};

struct BottleneckRun {
    goodput: f64,
    queue_drops: u64,
    fast_retransmits: u32,
    timeouts: u32,
}

/// Send `len` bytes A→B through `faults` with `algo`; goodput in bytes/s.
fn bottleneck_transfer(
    algo: Algorithm,
    faults: Faults,
    seed: u64,
    len: usize,
    limit: Duration,
) -> BottleneckRun {
    let mut net = LossyNet::new(seed, faults);
    net.a.set_congestion_control(algo);
    net.b.set_congestion_control(algo);
    net.b.tcp_listen(80, 4).unwrap();
    let start = net.now;
    let ha = net
        .a
        .tcp_connect(SocketAddrV4::new(B_IP, 80), net.now)
        .unwrap();
    let mut a = Peer::new(Some(ha), pattern(seed, len));
    let mut b = Peer::new(None, Vec::new());
    let done = net.run_until(limit, |n| {
        if b.h.is_none() {
            b.h = n.b.tcp_accept(80);
        }
        a.drive(&mut n.a, n.now);
        b.drive(&mut n.b, n.now);
        b.got.len() == len
    });
    assert!(
        done || algo == Algorithm::None,
        "{algo:?} seed {seed}: stalled at {} of {len} bytes",
        b.got.len()
    );
    assert!(a.out.starts_with(&b.got), "{algo:?} seed {seed}: corrupted");
    let secs = (net.now - start).as_secs_f64();
    let (fast_retransmits, timeouts) = net
        .a
        .tcp_inspect(ha, |t| (t.fast_retransmits(), t.timeouts()))
        .unwrap_or((0, 0));
    BottleneckRun {
        goodput: b.got.len() as f64 / secs,
        queue_drops: net.queue_drops,
        fast_retransmits,
        timeouts,
    }
}

const LINK_RATE: f64 = 1_250_000.0;

#[test]
fn congestion_control_fills_a_bottleneck() {
    // 10 Mbit/s, 20 ms RTT, 30-packet drop-tail queue (~1.8 BDP).
    for (algo, min_share) in [(Algorithm::Reno, 0.85), (Algorithm::Cubic, 0.70)] {
        let r = bottleneck_transfer(algo, BOTTLENECK, 1, 6_000_000, Duration::from_secs(120));
        let share = r.goodput / LINK_RATE;
        assert!(
            share >= min_share,
            "{algo:?}: {:.0}% of the link ({} queue drops, {} fast retransmits, {} timeouts)",
            share * 100.0,
            r.queue_drops,
            r.fast_retransmits,
            r.timeouts
        );
        assert!(
            r.fast_retransmits > 0,
            "{algo:?}: losses were repaired by fast retransmit"
        );
    }
}

#[test]
fn without_congestion_control_a_bottleneck_collapses() {
    let r = bottleneck_transfer(
        Algorithm::None,
        BOTTLENECK,
        1,
        500_000,
        Duration::from_secs(30),
    );
    assert!(
        r.goodput < 0.2 * LINK_RATE,
        "no CC got {:.0}% of the link",
        100.0 * r.goodput / LINK_RATE
    );
    assert!(
        r.queue_drops > 200,
        "it floods the queue ({} drops)",
        r.queue_drops
    );
}

#[test]
fn congestion_control_survives_random_loss_on_a_bottleneck() {
    let lossy_bottleneck = Faults {
        loss: 0.01,
        reorder: 0.05,
        jitter: Duration::from_millis(5),
        ..BOTTLENECK
    };
    for algo in [Algorithm::Reno, Algorithm::Cubic] {
        for seed in 0..5 {
            bottleneck_transfer(
                algo,
                lossy_bottleneck,
                seed,
                1_000_000,
                Duration::from_secs(300),
            );
        }
    }
}
