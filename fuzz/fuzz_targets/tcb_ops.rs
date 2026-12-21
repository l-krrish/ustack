//! A single TCB driven by arbitrary segments, user calls and timer ticks.
//! Sequence numbers are generated near the values a real peer would use, so
//! the fuzzer explores the interesting edges instead of only rejected segments.
//! After every step the TCB's invariants must hold.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use ustack::tcp::Tcb;
use ustack::tcp::cc::Algorithm;
use ustack_wire::tcp::{Flags, Sack, SeqNum, TcpRepr};

const L: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 80);
const R: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 40000);
const ISS: SeqNum = SeqNum(0xffff_ff00); // wraps soon: exercises serial arithmetic
const IRS: SeqNum = SeqNum(0x7fff_fff0);

#[derive(Arbitrary, Debug)]
enum Op {
    Segment {
        seq_off: i16,
        ack_off: Option<i16>,
        flags: u8,
        window: u16,
        len: u8,
        sack: Vec<(i16, u8)>,
    },
    Send(u16),
    Recv(u16),
    Close,
    Abort,
    Tick(u16),
    FireTimer,
}

#[derive(Arbitrary, Debug)]
struct Input {
    passive: bool,
    peer_mss: Option<u16>,
    wscale: Option<u8>,
    sack: bool,
    algo: u8,
    ops: Vec<Op>,
}

fn t0() -> Instant {
    static T: OnceLock<Instant> = OnceLock::new();
    *T.get_or_init(Instant::now)
}

fn check(t: &Tcb, step: usize) {
    if let Err(e) = t.check_invariants() {
        panic!("step {step}: {e}");
    }
}

fuzz_target!(|input: Input| {
    let mut now = t0();
    let algo = [Algorithm::Reno, Algorithm::Cubic, Algorithm::None][input.algo as usize % 3];
    let syn = TcpRepr {
        src_port: R.port(),
        dst_port: L.port(),
        seq: IRS,
        ack: None,
        flags: Flags::SYN,
        window: 65535,
        mss: input.peer_mss,
        window_scale: input.wscale,
        sack_permitted: input.sack,
        sack: Sack::default(),
        payload: &[],
    };
    let mut t = if input.passive {
        Tcb::accept_syn(L, R, &syn, ISS, now)
    } else {
        Tcb::connect(L, R, ISS, now)
    };
    t.set_congestion_control(algo);
    let mut peer_nxt = IRS + 1u32; // next sequence number the peer sends
    let mut our_max = ISS + 1u32; // highest sequence number we have emitted
    let payload = [0x5au8; 255];
    let mut buf = [0u8; 4096];

    for (step, op) in input.ops.iter().enumerate().take(512) {
        match *op {
            Op::Segment {
                seq_off,
                ack_off,
                flags,
                window,
                len,
                ref sack,
            } => {
                let mut blocks = Sack::default();
                for &(off, l) in sack.iter().take(4) {
                    let left = SeqNum(our_max.0.wrapping_add(off as i32 as u32));
                    blocks.push(left, left + l as u32);
                }
                let seg = TcpRepr {
                    src_port: R.port(),
                    dst_port: L.port(),
                    seq: SeqNum(peer_nxt.0.wrapping_add(seq_off as i32 as u32)),
                    ack: ack_off.map(|o| SeqNum(our_max.0.wrapping_add(o as i32 as u32))),
                    flags: Flags::from_bits(
                        flags & (Flags::SYN | Flags::FIN | Flags::RST | Flags::PSH).bits(),
                    ),
                    window,
                    mss: None,
                    window_scale: None,
                    sack_permitted: false,
                    sack: blocks,
                    payload: &payload[..len as usize],
                };
                t.on_segment(&seg, now);
                if seq_off == 0 {
                    peer_nxt = peer_nxt + seg.segment_len();
                }
            }
            Op::Send(n) => {
                let data = vec![0xa5u8; n as usize];
                let _ = t.send(&data, now);
            }
            Op::Recv(n) => {
                t.recv(&mut buf[..(n as usize).min(4096)], now);
            }
            Op::Close => t.close(now),
            Op::Abort => t.abort(),
            Op::Tick(ms) => {
                now += Duration::from_millis(ms as u64);
                t.poll(now);
            }
            Op::FireTimer => {
                if let Some(d) = t.poll_at() {
                    now = now.max(d);
                    t.poll(now);
                }
            }
        }
        for s in t.take_output() {
            let end = s.seq + s.len();
            if end.diff(our_max) > 0 {
                our_max = end;
            }
            assert!(s.payload.len() <= 1460, "oversized segment");
        }
        check(&t, step);
    }
});
