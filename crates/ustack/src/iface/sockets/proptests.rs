//! Model-based property tests: random application calls interleaved with
//! random network behaviour (deliver, drop, duplicate, reorder, time passing)
//! between two full stacks, with invariants checked after every action and
//! end-to-end guarantees checked once the network is healed.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use proptest::prelude::*;

use super::*;
use crate::iface::Config;
use crate::tcp::cc::Algorithm;

const B_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    A,
    B,
}

#[derive(Debug, Clone)]
enum Action {
    Send(Side, usize),
    Recv(Side),
    Close(Side),
    Abort(Side),
    /// Network: what happens to the next frame heading towards `Side`.
    Deliver(Side),
    Drop(Side),
    Duplicate(Side),
    Reorder(Side),
    /// Let `ms` milliseconds pass and run timers.
    Wait(u64),
}

fn side() -> impl Strategy<Value = Side> {
    prop_oneof![Just(Side::A), Just(Side::B)]
}

fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        15 => (side(), 1usize..20_000).prop_map(|(s, n)| Action::Send(s, n)),
        15 => side().prop_map(Action::Recv),
        5 => side().prop_map(Action::Close),
        1 => side().prop_map(Action::Abort),
        60 => side().prop_map(Action::Deliver),
        10 => side().prop_map(Action::Drop),
        5 => side().prop_map(Action::Duplicate),
        5 => side().prop_map(Action::Reorder),
        10 => (1u64..3_000).prop_map(Action::Wait),
    ]
}

fn algorithm() -> impl Strategy<Value = Algorithm> {
    prop_oneof![
        Just(Algorithm::Reno),
        Just(Algorithm::Cubic),
        Just(Algorithm::None)
    ]
}

/// Every pair (from, to) such that `to` is reachable from `from` in the
/// RFC 9293 state diagram (several transitions can happen in one action).
fn legal_transitions() -> HashSet<(State, State)> {
    use State::*;
    let edges: &[(State, &[State])] = &[
        (SynSent, &[SynReceived, Established, Closed]),
        (SynReceived, &[Established, Closed]),
        (Established, &[FinWait1, CloseWait, Closed]),
        (FinWait1, &[FinWait2, Closing, TimeWait, Closed]),
        (FinWait2, &[TimeWait, Closed]),
        (CloseWait, &[LastAck, Closed]),
        (Closing, &[TimeWait, Closed]),
        (LastAck, &[Closed]),
        (TimeWait, &[Closed]),
    ];
    let mut legal = HashSet::new();
    for &(from, _) in edges {
        let mut stack = vec![from];
        let mut seen = HashSet::from([from]);
        while let Some(s) = stack.pop() {
            legal.insert((from, s));
            for &(f, tos) in edges {
                if f == s {
                    for &t in tos {
                        if seen.insert(t) {
                            stack.push(t);
                        }
                    }
                }
            }
        }
    }
    legal.insert((Closed, Closed));
    legal
}

struct Peer {
    iface: Interface,
    h: Option<SocketHandle>,
    sent: Vec<u8>,
    got: Vec<u8>,
    eof: bool,
    closed: bool,
    aborted: bool,
    reset_seen: bool,
    last_state: Option<State>,
    /// Frames on their way *to* this peer.
    inbound: VecDeque<Vec<u8>>,
}

impl Peer {
    fn new(ip: Ipv4Addr, algo: Algorithm) -> Peer {
        let o = ip.octets();
        let mut iface = Interface::new(Config {
            mac: ustack_wire::ethernet::MacAddr([0x02, 0, o[0], o[1], o[2], o[3]]),
            ip,
            prefix_len: 24,
            gateway: None,
        });
        iface.set_congestion_control(algo);
        Peer {
            iface,
            h: None,
            sent: Vec::new(),
            got: Vec::new(),
            eof: false,
            closed: false,
            aborted: false,
            reset_seen: false,
            last_state: None,
            inbound: VecDeque::new(),
        }
    }

    fn recv_all(&mut self, now: Instant) {
        let Some(h) = self.h else { return };
        let mut buf = [0u8; 8192];
        while !self.eof && !self.reset_seen {
            match self.iface.tcp_recv(h, &mut buf, now) {
                Ok(0) => break,
                Ok(n) => self.got.extend_from_slice(&buf[..n]),
                Err(TcpError::Finished) => self.eof = true,
                Err(TcpError::Closed(_)) | Err(TcpError::InvalidHandle) => self.reset_seen = true,
                Err(e) => panic!("unexpected recv error {e}"),
            }
        }
    }
}

struct World {
    a: Peer,
    b: Peer,
    now: Instant,
    legal: HashSet<(State, State)>,
    pattern: u8,
    trace: bool,
}

impl World {
    fn new(algo: Algorithm) -> World {
        let mut a = Peer::new(Ipv4Addr::new(10, 0, 0, 1), algo);
        let mut b = Peer::new(B_IP, algo);
        let now = Instant::now();
        b.iface.tcp_listen(80, 4).unwrap();
        a.h = Some(
            a.iface
                .tcp_connect(SocketAddrV4::new(B_IP, 80), now)
                .unwrap(),
        );
        let mut w = World {
            a,
            b,
            now,
            legal: legal_transitions(),
            pattern: 0,
            trace: false,
        };
        w.collect();
        w
    }

    fn peer(&mut self, s: Side) -> &mut Peer {
        match s {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }

    /// Move each stack's output onto the other's inbound queue.
    fn collect(&mut self) {
        while let Some(f) = self.a.iface.poll_transmit() {
            self.b.inbound.push_back(f);
        }
        while let Some(f) = self.b.iface.poll_transmit() {
            self.a.inbound.push_back(f);
        }
    }

    fn deliver(&mut self, to: Side) {
        let now = self.now;
        let trace = self.trace;
        let p = self.peer(to);
        if let Some(f) = p.inbound.pop_front() {
            if trace && f.len() >= 54 && f[23] == 6 {
                let be = |o: usize| u32::from_be_bytes([f[o], f[o + 1], f[o + 2], f[o + 3]]);
                let len =
                    u16::from_be_bytes([f[16], f[17]]) as usize - 20 - (f[46] >> 4) as usize * 4;
                eprintln!(
                    "-> {to:?} flags={:02x} seq={} ack={} len={len}",
                    f[47],
                    be(38),
                    be(42)
                );
            }
            p.iface.receive(&f, now);
        }
    }

    fn apply(&mut self, action: &Action) {
        let now = self.now;
        match *action {
            Action::Send(s, n) => {
                let byte = self.pattern;
                self.pattern = self.pattern.wrapping_add(1);
                let p = self.peer(s);
                if let Some(h) = p.h
                    && !p.closed
                    && !p.aborted
                {
                    let data: Vec<u8> = (0..n).map(|i| byte.wrapping_add(i as u8)).collect();
                    if let Ok(k) = p.iface.tcp_send(h, &data, now) {
                        p.sent.extend_from_slice(&data[..k]);
                    }
                }
            }
            Action::Recv(s) => self.peer(s).recv_all(now),
            Action::Close(s) => {
                let p = self.peer(s);
                if let Some(h) = p.h {
                    let _ = p.iface.tcp_close(h, now);
                    p.closed = true;
                }
            }
            Action::Abort(s) => {
                let p = self.peer(s);
                if let Some(h) = p.h
                    && !p.aborted
                {
                    let _ = p.iface.tcp_abort(h, now);
                    p.aborted = true;
                }
            }
            Action::Deliver(s) => self.deliver(s),
            Action::Drop(s) => {
                self.peer(s).inbound.pop_front();
            }
            Action::Duplicate(s) => {
                let p = self.peer(s);
                if let Some(f) = p.inbound.front().cloned() {
                    p.inbound.push_back(f);
                }
            }
            Action::Reorder(s) => {
                let p = self.peer(s);
                if p.inbound.len() >= 2 {
                    p.inbound.swap(0, 1);
                }
            }
            Action::Wait(ms) => {
                self.now += Duration::from_millis(ms);
                self.a.iface.poll(self.now);
                self.b.iface.poll(self.now);
            }
        }
        if self.b.h.is_none() {
            self.b.h = self.b.iface.tcp_accept(80);
        }
        self.collect();
        self.check();
    }

    /// Invariants that must hold after every single action.
    fn check(&mut self) {
        check_peer("A", &mut self.a, &self.b.sent, &self.legal);
        check_peer("B", &mut self.b, &self.a.sent, &self.legal);
    }

    /// Heal the network: deliver everything, run timers, finish the
    /// application's work, until both sides are done or time runs out.
    fn heal_and_finish(&mut self) {
        let deadline = self.now + Duration::from_secs(3600);
        // The application is done writing: close whatever is still open.
        let now = self.now;
        for p in [&mut self.a, &mut self.b] {
            if let Some(h) = p.h
                && !p.closed
                && !p.aborted
            {
                let _ = p.iface.tcp_close(h, now);
                p.closed = true;
            }
        }
        self.collect();
        for i in 0..50_000 {
            self.trace = i > 49_970;
            if self.b.h.is_none() {
                self.b.h = self.b.iface.tcp_accept(80);
            }
            let now = self.now;
            for p in [&mut self.a, &mut self.b] {
                p.recv_all(now);
                if let Some(h) = p.h
                    && (p.eof || p.reset_seen)
                    && !p.closed
                    && !p.aborted
                {
                    let _ = p.iface.tcp_close(h, now);
                    p.closed = true;
                }
            }
            let done = |p: &Peer| {
                p.h.is_some_and(|h| {
                    matches!(
                        p.iface.tcp_state(h),
                        Some(State::Closed | State::TimeWait) | None
                    )
                })
            };
            if done(&self.a)
                && done(&self.b)
                && self.a.inbound.is_empty()
                && self.b.inbound.is_empty()
            {
                return;
            }
            if !self.a.inbound.is_empty() || !self.b.inbound.is_empty() {
                self.deliver(Side::A);
                self.deliver(Side::B);
            } else {
                // Quiet network: jump to the next timer.
                let next = [self.a.iface.poll_at(), self.b.iface.poll_at()]
                    .into_iter()
                    .flatten()
                    .min();
                match next {
                    Some(t) if t <= deadline => {
                        self.now = self.now.max(t);
                        self.a.iface.poll(self.now);
                        self.b.iface.poll(self.now);
                    }
                    _ => return,
                }
            }
            self.collect();
            self.check();
        }
        let st = |p: &Peer| {
            p.h.and_then(|h| p.iface.tcp_inspect(h, |t| t.debug_summary()))
        };
        panic!(
            "did not settle: A {:?} B {:?}; A sent {} got {}, B sent {} got {}; in flight to A {} to B {}",
            st(&self.a),
            st(&self.b),
            self.a.sent.len(),
            self.a.got.len(),
            self.b.sent.len(),
            self.b.got.len(),
            self.a.inbound.len(),
            self.b.inbound.len()
        );
    }
}

fn check_peer(name: &str, p: &mut Peer, other_sent: &[u8], legal: &HashSet<(State, State)>) {
    if let Err(e) = p.iface.tcp_check_invariants() {
        panic!("{name}: {e}");
    }
    assert!(
        other_sent.starts_with(&p.got),
        "{name} received bytes that were never sent ({} received, {} sent)",
        p.got.len(),
        other_sent.len()
    );
    if let Some(h) = p.h {
        let state = p.iface.tcp_state(h);
        if let (Some(from), Some(to)) = (p.last_state, state) {
            assert!(
                legal.contains(&(from, to)),
                "{name}: illegal transition {from:?} -> {to:?}"
            );
        }
        if state.is_some() {
            p.last_state = state;
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|c| c.parse().ok()).unwrap_or(128),
        ..ProptestConfig::default()
    })]

    #[test]
    fn tcp_survives_any_interleaving(
        algo in algorithm(),
        // Only about one case in five may abort, so most run a full graceful lifetime.
        may_abort in prop::bool::weighted(0.2),
        actions in prop::collection::vec(action(), 1..250),
    ) {
        let mut w = World::new(algo);
        for a in &actions {
            if !may_abort && matches!(a, Action::Abort(_)) {
                continue;
            }
            w.apply(a);
        }
        w.heal_and_finish();

        let aborted = w.a.aborted || w.b.aborted;
        if aborted {
            // Whoever did not abort must not believe it received everything
            // and saw a clean EOF *unless* that is actually true.
            for (p, other) in [(&w.a, &w.b), (&w.b, &w.a)] {
                if p.eof && !p.aborted {
                    prop_assert_eq!(&p.got, &other.sent);
                }
            }
        } else if w.b.h.is_some() {
            // No abort, network healed: every byte arrives, in order, and
            // both sides see a clean end of stream.
            prop_assert_eq!(&w.b.got, &w.a.sent, "A→B data");
            prop_assert_eq!(&w.a.got, &w.b.sent, "B→A data");
            prop_assert!(w.a.eof && w.b.eof, "both sides see EOF");
        }
    }
}
