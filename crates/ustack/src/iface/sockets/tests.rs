//! Two full stacks wired back-to-back in memory: ARP, IPv4 and TCP running
//! end to end with no TAP device and a fake clock.

use super::*;
use crate::iface::Config;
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
