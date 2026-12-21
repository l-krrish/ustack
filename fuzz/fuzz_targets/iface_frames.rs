//! A whole `Interface` fed arbitrary but *well-formed* frames (correct
//! checksums, so the fuzzer gets past validation into ARP, ICMP and TCP
//! logic), mixed with raw garbage, application calls and timer ticks.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use ustack::iface::{Config, Interface, SocketHandle};
use ustack_wire::arp::{self, ArpRepr, Operation};
use ustack_wire::ethernet::{self, EtherType, Frame, MacAddr};
use ustack_wire::icmp::IcmpRepr;
use ustack_wire::ipv4::{Ipv4Repr, Protocol};
use ustack_wire::tcp::{Flags, Sack, SeqNum, TcpRepr};

const US: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const PEER_MAC: MacAddr = MacAddr([0x7e, 1, 2, 3, 4, 5]);

#[derive(Arbitrary, Debug)]
enum Op {
    Arp {
        reply: bool,
        target_us: bool,
    },
    Ping {
        ident: u16,
        len: u8,
    },
    Tcp {
        port: u8,
        seq: u32,
        ack: Option<u32>,
        flags: u8,
        window: u16,
        len: u8,
        mss: Option<u16>,
        ws: Option<u8>,
        sack_ok: bool,
    },
    Raw(Vec<u8>),
    Accept,
    Connect {
        port: u8,
    },
    Send {
        which: u8,
        len: u16,
    },
    Recv {
        which: u8,
    },
    Close {
        which: u8,
    },
    Release {
        which: u8,
    },
    Tick(u16),
}

fn t0() -> Instant {
    static T: OnceLock<Instant> = OnceLock::new();
    *T.get_or_init(Instant::now)
}

fn frame(ethertype: EtherType, body: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; ethernet::HEADER_LEN + body.len()];
    let mut f = Frame::new_unchecked(&mut b[..]);
    f.set_dst(MacAddr([0x02, 0, 10, 0, 0, 2]));
    f.set_src(PEER_MAC);
    f.set_ethertype(ethertype);
    f.payload_mut().copy_from_slice(body);
    b
}

fn ipv4(proto: Protocol, payload: &[u8]) -> Vec<u8> {
    let r = Ipv4Repr {
        src: PEER,
        dst: US,
        protocol: proto,
        payload_len: payload.len(),
        ttl: 64,
    };
    let mut b = vec![0u8; r.total_len()];
    r.emit(&mut b);
    b[20..].copy_from_slice(payload);
    frame(EtherType::Ipv4, &b)
}

fuzz_target!(|ops: Vec<Op>| {
    let mut now = t0();
    let mut i = Interface::new(Config::from_cidr("10.0.0.2/24", Some(PEER)).unwrap());
    i.tcp_listen(80, 4).unwrap();
    let mut handles: Vec<SocketHandle> = Vec::new();
    let pick = |hs: &Vec<SocketHandle>, w: u8| (!hs.is_empty()).then(|| hs[w as usize % hs.len()]);
    let data = [0x42u8; 1024];
    let mut buf = [0u8; 2048];

    for (step, op) in ops.iter().enumerate().take(256) {
        match op {
            Op::Arp { reply, target_us } => {
                let mut b = [0u8; arp::PACKET_LEN];
                ArpRepr {
                    op: if *reply {
                        Operation::Reply
                    } else {
                        Operation::Request
                    },
                    sender_mac: PEER_MAC,
                    sender_ip: PEER,
                    target_mac: MacAddr::ZERO,
                    target_ip: if *target_us {
                        US
                    } else {
                        Ipv4Addr::new(10, 0, 0, 9)
                    },
                }
                .emit(&mut b);
                i.receive(&frame(EtherType::Arp, &b), now);
            }
            Op::Ping { ident, len } => {
                let r = IcmpRepr::EchoRequest {
                    ident: *ident,
                    seq_no: 1,
                    data: &data[..*len as usize],
                };
                let mut b = vec![0u8; r.buffer_len()];
                r.emit(&mut b);
                i.receive(&ipv4(Protocol::Icmp, &b), now);
            }
            Op::Tcp {
                port,
                seq,
                ack,
                flags,
                window,
                len,
                mss,
                ws,
                sack_ok,
            } => {
                let seg = TcpRepr {
                    src_port: 40000 + (*port % 4) as u16,
                    dst_port: if port & 0x80 != 0 { 81 } else { 80 },
                    seq: SeqNum(*seq),
                    ack: ack.map(SeqNum),
                    flags: Flags::from_bits(
                        flags & (Flags::SYN | Flags::FIN | Flags::RST | Flags::PSH).bits(),
                    ),
                    window: *window,
                    mss: *mss,
                    window_scale: *ws,
                    sack_permitted: *sack_ok,
                    sack: Sack::default(),
                    payload: &data[..*len as usize],
                };
                let mut b = vec![0u8; seg.buffer_len()];
                seg.emit(&mut b, PEER, US);
                i.receive(&ipv4(Protocol::Tcp, &b), now);
            }
            Op::Raw(bytes) => i.receive(bytes, now),
            Op::Accept => {
                if let Some(h) = i.tcp_accept(80) {
                    handles.push(h);
                }
            }
            Op::Connect { port } => {
                if let Ok(h) = i.tcp_connect(SocketAddrV4::new(PEER, *port as u16 + 1), now) {
                    handles.push(h);
                }
            }
            Op::Send { which, len } => {
                if let Some(h) = pick(&handles, *which) {
                    let _ = i.tcp_send(h, &data[..(*len as usize).min(1024)], now);
                }
            }
            Op::Recv { which } => {
                if let Some(h) = pick(&handles, *which) {
                    let _ = i.tcp_recv(h, &mut buf, now);
                }
            }
            Op::Close { which } => {
                if let Some(h) = pick(&handles, *which) {
                    let _ = i.tcp_close(h, now);
                }
            }
            Op::Release { which } => {
                if let Some(h) = pick(&handles, *which) {
                    i.tcp_release(h, now);
                    handles.retain(|x| *x != h);
                }
            }
            Op::Tick(ms) => {
                now += Duration::from_millis(*ms as u64 * 10);
                i.poll(now);
            }
        }
        while i.poll_transmit().is_some() {}
        let _ = i.tcp_take_events();
        if let Err(e) = i.tcp_check_invariants() {
            panic!("step {step}: {e}");
        }
    }
});
