//! The sans-IO interface: everything between "an Ethernet frame arrived" and
//! "these frames should go out".
//!
//! `Interface` never touches a file descriptor or reads a clock. The driver
//! feeds it frames with [`Interface::receive`], drains output with
//! [`Interface::poll_transmit`], and runs timers via [`Interface::poll_at`] /
//! [`Interface::poll`]. That makes every behaviour here deterministic and
//! unit-testable.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::Instant;

use ustack_wire::Error;
use ustack_wire::arp::{self, ArpRepr, Operation};
use ustack_wire::ethernet::{self, EtherType, Frame, MacAddr};
use ustack_wire::icmp::{self, IcmpRepr};
use ustack_wire::ipv4::{self, Ipv4Repr, Protocol};
use ustack_wire::tcp::{Flags, SeqNum, TcpRepr};

use crate::arp_cache::{ArpCache, Resolve};

mod sockets;
pub use sockets::{SocketHandle, TcpError, TcpEvents};

/// Static configuration of the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
}

impl Config {
    /// Build a config from `"10.0.0.2/24"`, with a stable locally
    /// administered MAC derived from the address (`02:00:` + the 4 octets).
    pub fn from_cidr(cidr: &str, gateway: Option<Ipv4Addr>) -> Result<Config, String> {
        let (ip, prefix) = cidr
            .split_once('/')
            .ok_or_else(|| format!("{cidr:?}: expected CIDR form like 10.0.0.2/24"))?;
        let ip: Ipv4Addr = ip.parse().map_err(|e| format!("{ip:?}: {e}"))?;
        let prefix_len: u8 = prefix
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| format!("{prefix:?}: prefix must be 0..=32"))?;
        let o = ip.octets();
        Ok(Config {
            mac: MacAddr([0x02, 0x00, o[0], o[1], o[2], o[3]]),
            ip,
            prefix_len,
            gateway,
        })
    }
}

/// Counters for everything the interface does, including every drop reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    /// Frame or packet addressed to someone else.
    pub rx_not_for_us: u64,
    /// Failed to parse (truncated, bad lengths, ...).
    pub rx_malformed: u64,
    /// Ethertype/protocol we do not handle.
    pub rx_unsupported: u64,
    pub rx_checksum: u64,
    /// IPv4 fragments (reassembly is not implemented).
    pub rx_fragments: u64,
    pub icmp_echo_replies: u64,
    pub icmp_unreachable_sent: u64,
    pub tcp_rst_sent: u64,
    /// Connections that completed the three-way handshake (either direction).
    pub tcp_conns_established: u64,
    /// SYNs dropped because the listener's backlog was full.
    pub tcp_syn_dropped: u64,
    /// Destination off-link and no gateway configured.
    pub tx_no_route: u64,
    pub arp_requests_sent: u64,
    pub arp_replies_sent: u64,
    /// Outgoing packets dropped because ARP never resolved or the queue was full.
    pub tx_unresolved: u64,
}

#[derive(Debug)]
pub struct Interface {
    cfg: Config,
    arp: ArpCache,
    tx: VecDeque<Vec<u8>>,
    stats: Stats,
    tcp: sockets::TcpTable,
}

impl Interface {
    pub fn new(cfg: Config) -> Self {
        assert!(cfg.prefix_len <= 32, "prefix length must be 0..=32");
        Interface {
            cfg,
            arp: ArpCache::default(),
            tx: VecDeque::new(),
            stats: Stats::default(),
            tcp: sockets::TcpTable::default(),
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Process one received Ethernet frame. Never panics, whatever the input.
    pub fn receive(&mut self, frame: &[u8], now: Instant) {
        self.stats.rx_frames += 1;
        let Ok(frame) = Frame::new_checked(frame) else {
            self.stats.rx_malformed += 1;
            return;
        };
        let dst = frame.dst();
        if dst != self.cfg.mac && !dst.is_broadcast() {
            self.stats.rx_not_for_us += 1;
            return;
        }
        match frame.ethertype() {
            EtherType::Arp => self.receive_arp(frame.payload(), now),
            EtherType::Ipv4 => self.receive_ipv4(frame.payload(), now),
            _ => self.stats.rx_unsupported += 1,
        }
    }

    /// Next frame to put on the wire, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    /// Earliest instant at which [`Interface::poll`] has work to do.
    pub fn poll_at(&self) -> Option<Instant> {
        [self.arp.next_deadline(), self.tcp_poll_at()]
            .into_iter()
            .flatten()
            .min()
    }

    /// Run timers that are due at `now`.
    pub fn poll(&mut self, now: Instant) {
        let (resend, dropped) = self.arp.poll(now);
        for ip in resend {
            self.send_arp_request(ip);
        }
        self.stats.tx_unresolved += dropped as u64;
        self.arp.expire(now);
        self.tcp_poll(now);
    }

    // ---- ARP -------------------------------------------------------------

    fn receive_arp(&mut self, payload: &[u8], now: Instant) {
        let repr = match ArpRepr::parse(payload) {
            Ok(r) => r,
            Err(ustack_wire::Error::Unsupported) => {
                self.stats.rx_unsupported += 1;
                return;
            }
            Err(_) => {
                self.stats.rx_malformed += 1;
                return;
            }
        };
        let for_us = repr.target_ip == self.cfg.ip;

        // RFC 826 merge: update an existing entry, or add one if we are the
        // target (they are about to talk to us, so we will need it).
        if (for_us || self.arp.contains(repr.sender_ip))
            && is_valid_neighbor(repr.sender_ip, repr.sender_mac)
        {
            let parked = self.arp.insert(repr.sender_ip, repr.sender_mac, now);
            for packet in parked {
                self.push_frame(repr.sender_mac, EtherType::Ipv4, &packet);
            }
        }

        if !for_us {
            self.stats.rx_not_for_us += 1;
            return;
        }
        if repr.op == Operation::Request {
            let reply = ArpRepr {
                op: Operation::Reply,
                sender_mac: self.cfg.mac,
                sender_ip: self.cfg.ip,
                target_mac: repr.sender_mac,
                target_ip: repr.sender_ip,
            };
            self.push_arp(repr.sender_mac, &reply);
            self.stats.arp_replies_sent += 1;
        }
    }

    fn send_arp_request(&mut self, target_ip: Ipv4Addr) {
        let req = ArpRepr {
            op: Operation::Request,
            sender_mac: self.cfg.mac,
            sender_ip: self.cfg.ip,
            target_mac: MacAddr::ZERO,
            target_ip,
        };
        self.push_arp(MacAddr::BROADCAST, &req);
        self.stats.arp_requests_sent += 1;
    }

    fn push_arp(&mut self, dst: MacAddr, repr: &ArpRepr) {
        let mut body = [0u8; arp::PACKET_LEN];
        repr.emit(&mut body);
        self.push_frame(dst, EtherType::Arp, &body);
    }

    // ---- IPv4 ------------------------------------------------------------

    fn receive_ipv4(&mut self, buf: &[u8], now: Instant) {
        let Ok(packet) = ipv4::Packet::new_checked(buf) else {
            self.stats.rx_malformed += 1;
            return;
        };
        let ip = match Ipv4Repr::parse(&packet) {
            Ok(r) => r,
            Err(Error::Checksum) => {
                self.stats.rx_checksum += 1;
                return;
            }
            Err(Error::Unsupported) => {
                self.stats.rx_fragments += 1;
                return;
            }
            Err(_) => {
                self.stats.rx_malformed += 1;
                return;
            }
        };
        if ip.dst != self.cfg.ip {
            self.stats.rx_not_for_us += 1;
            return;
        }
        let payload = packet.payload();
        // RFC 792: an ICMP error quotes the IP header + first 8 payload bytes.
        let quoted = &buf[..packet.header_len() + payload.len().min(8)];
        match ip.protocol {
            Protocol::Icmp => self.receive_icmp(&ip, payload, now),
            Protocol::Tcp => self.receive_tcp(&ip, payload, now),
            Protocol::Udp => {
                // No UDP sockets: every port is closed.
                self.stats.rx_unsupported += 1;
                self.send_unreachable(&ip, quoted, icmp::unreachable::PORT, now);
            }
            Protocol::Unknown(_) => {
                self.stats.rx_unsupported += 1;
                self.send_unreachable(&ip, quoted, icmp::unreachable::PROTOCOL, now);
            }
        }
    }

    /// Build an IPv4 packet to `dst` whose `payload_len`-byte payload is
    /// written by `fill`, then route it: on-link or via the gateway, resolving
    /// the next hop with ARP (parking the packet on a miss).
    fn send_ipv4(
        &mut self,
        dst: Ipv4Addr,
        protocol: Protocol,
        payload_len: usize,
        fill: impl FnOnce(&mut [u8]),
        now: Instant,
    ) {
        let Some(next_hop) = self.next_hop(dst) else {
            self.stats.tx_no_route += 1;
            return;
        };
        let repr = Ipv4Repr {
            src: self.cfg.ip,
            dst,
            protocol,
            payload_len,
            ttl: ipv4::DEFAULT_TTL,
        };
        let mut packet = vec![0u8; repr.total_len()];
        repr.emit(&mut packet);
        fill(&mut packet[repr.header_len()..]);

        match self.arp.resolve_or_park(next_hop, packet, now) {
            (Resolve::Hit(mac), Some(packet)) => self.push_frame(mac, EtherType::Ipv4, &packet),
            (Resolve::SendRequest, _) => self.send_arp_request(next_hop),
            (Resolve::Dropped, _) => self.stats.tx_unresolved += 1,
            _ => {} // Waiting: an ARP request is already outstanding
        }
    }

    fn next_hop(&self, dst: Ipv4Addr) -> Option<Ipv4Addr> {
        if self.on_link(dst) {
            Some(dst)
        } else {
            self.cfg.gateway
        }
    }

    fn on_link(&self, addr: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - self.cfg.prefix_len as u32)
            .unwrap_or(0);
        u32::from(addr) & mask == u32::from(self.cfg.ip) & mask
    }

    // ---- ICMP ------------------------------------------------------------

    fn receive_icmp(&mut self, ip: &Ipv4Repr, payload: &[u8], now: Instant) {
        match IcmpRepr::parse(payload) {
            Ok(IcmpRepr::EchoRequest {
                ident,
                seq_no,
                data,
            }) => {
                let reply = IcmpRepr::EchoReply {
                    ident,
                    seq_no,
                    data,
                };
                self.send_ipv4(
                    ip.src,
                    Protocol::Icmp,
                    reply.buffer_len(),
                    |b| reply.emit(b),
                    now,
                );
                self.stats.icmp_echo_replies += 1;
            }
            Ok(_) => {} // replies and errors: nothing listens for them yet
            Err(Error::Checksum) => self.stats.rx_checksum += 1,
            Err(_) => self.stats.rx_malformed += 1,
        }
    }

    fn send_unreachable(&mut self, ip: &Ipv4Repr, quoted: &[u8], code: u8, now: Instant) {
        // RFC 1122 §3.2.2: never send ICMP errors to non-unicast sources.
        if !is_unicast(ip.src) {
            return;
        }
        let msg = IcmpRepr::DstUnreachable { code, data: quoted };
        self.send_ipv4(
            ip.src,
            Protocol::Icmp,
            msg.buffer_len(),
            |b| msg.emit(b),
            now,
        );
        self.stats.icmp_unreachable_sent += 1;
    }

    // ---- TCP -------------------------------------------------------------

    fn receive_tcp(&mut self, ip: &Ipv4Repr, payload: &[u8], now: Instant) {
        let seg = match TcpRepr::parse(payload, ip.src, ip.dst) {
            Ok(s) => s,
            Err(Error::Checksum) => {
                self.stats.rx_checksum += 1;
                return;
            }
            Err(_) => {
                self.stats.rx_malformed += 1;
                return;
            }
        };
        if self.tcp_input(ip, &seg, now) {
            return;
        }
        self.reply_rst(ip, &seg, now);
    }

    /// Answer a segment for which no connection or listener exists
    /// (RFC 9293 §3.10.7.1, CLOSED state).
    fn reply_rst(&mut self, ip: &Ipv4Repr, seg: &TcpRepr, now: Instant) {
        // Never answer a RST with a RST; never RST a non-unicast source.
        if seg.flags.contains(Flags::RST) || !is_unicast(ip.src) {
            return;
        }
        let (seq, ack) = match seg.ack {
            // <SEQ=SEG.ACK><CTL=RST>
            Some(ack) => (ack, None),
            // <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
            None => (SeqNum(0), Some(seg.seq + seg.segment_len())),
        };
        let rst = TcpRepr {
            src_port: seg.dst_port,
            dst_port: seg.src_port,
            seq,
            ack,
            flags: Flags::RST,
            window: 0,
            mss: None,
            window_scale: None,
            sack_permitted: false,
            sack: Default::default(),
            payload: &[],
        };
        let (src, dst) = (self.cfg.ip, ip.src);
        self.send_ipv4(
            dst,
            Protocol::Tcp,
            rst.buffer_len(),
            |b| rst.emit(b, src, dst),
            now,
        );
        self.stats.tcp_rst_sent += 1;
    }

    // ---- Ethernet --------------------------------------------------------

    fn push_frame(&mut self, dst: MacAddr, ethertype: EtherType, payload: &[u8]) {
        let mut buf = vec![0u8; ethernet::HEADER_LEN + payload.len()];
        let mut f = Frame::new_unchecked(&mut buf[..]);
        f.set_dst(dst);
        f.set_src(self.cfg.mac);
        f.set_ethertype(ethertype);
        f.payload_mut().copy_from_slice(payload);
        self.tx.push_back(buf);
        self.stats.tx_frames += 1;
    }
}

fn is_unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast()
}

/// Never learn broadcast/multicast MACs or unspecified/broadcast IPs.
fn is_valid_neighbor(ip: Ipv4Addr, mac: MacAddr) -> bool {
    !mac.is_multicast() && mac != MacAddr::ZERO && !ip.is_unspecified() && !ip.is_broadcast()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const US_MAC: MacAddr = MacAddr([0x02, 0, 10, 0, 0, 2]);
    pub const US_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    pub const PEER_MAC: MacAddr = MacAddr([0x7e, 1, 2, 3, 4, 5]);
    pub const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    pub fn iface() -> Interface {
        Interface::new(Config {
            mac: US_MAC,
            ip: US_IP,
            prefix_len: 24,
            gateway: Some(PEER_IP),
        })
    }

    pub fn eth(dst: MacAddr, src: MacAddr, t: EtherType, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; ethernet::HEADER_LEN + payload.len()];
        let mut f = Frame::new_unchecked(&mut buf[..]);
        f.set_dst(dst);
        f.set_src(src);
        f.set_ethertype(t);
        f.payload_mut().copy_from_slice(payload);
        buf
    }

    pub fn arp_frame(
        op: Operation,
        sender: (MacAddr, Ipv4Addr),
        target: (MacAddr, Ipv4Addr),
        dst: MacAddr,
    ) -> Vec<u8> {
        let mut b = [0u8; arp::PACKET_LEN];
        ArpRepr {
            op,
            sender_mac: sender.0,
            sender_ip: sender.1,
            target_mac: target.0,
            target_ip: target.1,
        }
        .emit(&mut b);
        eth(dst, sender.0, EtherType::Arp, &b)
    }

    /// Parse an outgoing frame as ARP.
    pub fn as_arp(frame: &[u8]) -> (Frame<&[u8]>, ArpRepr) {
        let f = Frame::new_checked(frame).unwrap();
        assert_eq!(f.ethertype(), EtherType::Arp);
        let r = ArpRepr::parse(f.payload()).unwrap();
        (f, r)
    }

    /// The kernel learning our MAC, as happens before every first ping.
    pub fn who_has_us() -> Vec<u8> {
        arp_frame(
            Operation::Request,
            (PEER_MAC, PEER_IP),
            (MacAddr::ZERO, US_IP),
            MacAddr::BROADCAST,
        )
    }

    pub fn ipv4_frame(src: Ipv4Addr, dst: Ipv4Addr, proto: Protocol, payload: &[u8]) -> Vec<u8> {
        let repr = Ipv4Repr {
            src,
            dst,
            protocol: proto,
            payload_len: payload.len(),
            ttl: 64,
        };
        let mut p = vec![0u8; repr.total_len()];
        repr.emit(&mut p);
        p[repr.header_len()..].copy_from_slice(payload);
        eth(US_MAC, PEER_MAC, EtherType::Ipv4, &p)
    }

    pub fn ping(seq_no: u16) -> Vec<u8> {
        let r = IcmpRepr::EchoRequest {
            ident: 0xbeef,
            seq_no,
            data: b"abcdefgh",
        };
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b);
        ipv4_frame(PEER_IP, US_IP, Protocol::Icmp, &b)
    }

    /// Parse an outgoing frame as IPv4, returning (eth dst, header, payload).
    pub fn as_ipv4(frame: &[u8]) -> (MacAddr, Ipv4Repr, Vec<u8>) {
        let f = Frame::new_checked(frame).unwrap();
        assert_eq!(f.ethertype(), EtherType::Ipv4);
        let p = ipv4::Packet::new_checked(f.payload()).unwrap();
        let r = Ipv4Repr::parse(&p).expect("valid IPv4 header + checksum");
        (f.dst(), r, p.payload().to_vec())
    }

    #[test]
    fn answers_arp_request_for_us_and_learns_sender() {
        let mut i = iface();
        let now = Instant::now();
        i.receive(&who_has_us(), now);

        let out = i.poll_transmit().expect("ARP reply");
        let (f, r) = as_arp(&out);
        assert_eq!(f.dst(), PEER_MAC);
        assert_eq!(f.src(), US_MAC);
        assert_eq!(r.op, Operation::Reply);
        assert_eq!((r.sender_mac, r.sender_ip), (US_MAC, US_IP));
        assert_eq!((r.target_mac, r.target_ip), (PEER_MAC, PEER_IP));
        assert!(i.poll_transmit().is_none());
        assert_eq!(i.arp.lookup(PEER_IP, now), Some(PEER_MAC));
        assert_eq!(i.stats().arp_replies_sent, 1);
    }

    #[test]
    fn ignores_arp_for_someone_else() {
        let mut i = iface();
        let f = arp_frame(
            Operation::Request,
            (PEER_MAC, PEER_IP),
            (MacAddr::ZERO, Ipv4Addr::new(10, 0, 0, 99)),
            MacAddr::BROADCAST,
        );
        i.receive(&f, Instant::now());
        assert!(i.poll_transmit().is_none());
        // Not the target and not already known: must not learn (RFC 826).
        assert!(!i.arp.contains(PEER_IP));
    }

    #[test]
    fn drops_unicast_frames_for_other_macs() {
        let mut i = iface();
        let mut f = who_has_us();
        f[..6].copy_from_slice(&[0x02, 9, 9, 9, 9, 9]);
        i.receive(&f, Instant::now());
        assert!(i.poll_transmit().is_none());
        assert_eq!(i.stats().rx_not_for_us, 1);
    }

    #[test]
    fn never_learns_broadcast_sender() {
        let mut i = iface();
        let f = arp_frame(
            Operation::Request,
            (MacAddr::BROADCAST, PEER_IP),
            (MacAddr::ZERO, US_IP),
            MacAddr::BROADCAST,
        );
        i.receive(&f, Instant::now());
        assert!(!i.arp.contains(PEER_IP));
    }

    #[test]
    fn answers_ping_after_arp() {
        let mut i = iface();
        let now = Instant::now();
        i.receive(&who_has_us(), now);
        i.poll_transmit(); // ARP reply

        i.receive(&ping(7), now);
        let (dst, ip, payload) = as_ipv4(&i.poll_transmit().expect("echo reply"));
        assert_eq!(dst, PEER_MAC);
        assert_eq!(
            (ip.src, ip.dst, ip.protocol),
            (US_IP, PEER_IP, Protocol::Icmp)
        );
        assert_eq!(
            IcmpRepr::parse(&payload).unwrap(),
            IcmpRepr::EchoReply {
                ident: 0xbeef,
                seq_no: 7,
                data: b"abcdefgh"
            }
        );
        assert_eq!(i.stats().icmp_echo_replies, 1);
    }

    #[test]
    fn ping_from_unknown_host_resolves_then_replies() {
        let mut i = iface();
        let now = Instant::now();
        i.receive(&ping(1), now);

        // Reply is parked; we ask who PEER_IP is first.
        let out = i.poll_transmit().expect("ARP request");
        let (f, req) = as_arp(&out);
        assert!(f.dst().is_broadcast());
        assert_eq!((req.op, req.target_ip), (Operation::Request, PEER_IP));
        assert!(i.poll_transmit().is_none());
        assert!(i.poll_at().is_some());

        // Peer answers; the parked echo reply goes out.
        i.receive(
            &arp_frame(
                Operation::Reply,
                (PEER_MAC, PEER_IP),
                (US_MAC, US_IP),
                US_MAC,
            ),
            now,
        );
        let (dst, ip, _) = as_ipv4(&i.poll_transmit().expect("parked echo reply"));
        assert_eq!((dst, ip.dst), (PEER_MAC, PEER_IP));
        assert!(i.poll_at().is_none());
    }

    #[test]
    fn arp_retry_fires_from_poll_at() {
        let mut i = iface();
        let now = Instant::now();
        i.receive(&ping(1), now);
        i.poll_transmit();

        let due = i.poll_at().unwrap();
        i.poll(due - std::time::Duration::from_millis(1));
        assert!(i.poll_transmit().is_none());
        i.poll(due);
        let (_, req) = as_arp(&i.poll_transmit().expect("retried ARP request"));
        assert_eq!(req.target_ip, PEER_IP);
        assert_eq!(i.stats().arp_requests_sent, 2);
    }

    #[test]
    fn off_link_goes_via_gateway() {
        let mut i = iface();
        let now = Instant::now();
        i.receive(&who_has_us(), now); // learn the gateway (PEER)
        i.poll_transmit();

        let far = Ipv4Addr::new(1, 1, 1, 1);
        i.send_ipv4(far, Protocol::Icmp, 0, |_| {}, now);
        let (dst, ip, _) = as_ipv4(&i.poll_transmit().unwrap());
        assert_eq!(dst, PEER_MAC); // gateway's MAC
        assert_eq!(ip.dst, far); // but the final IP destination

        i.cfg.gateway = None;
        i.send_ipv4(far, Protocol::Icmp, 0, |_| {}, now);
        assert!(i.poll_transmit().is_none());
        assert_eq!(i.stats().tx_no_route, 1);
    }

    #[test]
    fn drops_corrupted_ipv4_and_icmp() {
        let mut i = iface();
        let now = Instant::now();
        let mut bad_ip = ping(1);
        bad_ip[ethernet::HEADER_LEN + 8] ^= 1; // TTL, header checksum now wrong
        i.receive(&bad_ip, now);
        let mut bad_icmp = ping(2);
        let last = bad_icmp.len() - 1;
        bad_icmp[last] ^= 0xff; // echo data, ICMP checksum now wrong
        i.receive(&bad_icmp, now);
        assert!(i.poll_transmit().is_none());
        assert_eq!(i.stats().rx_checksum, 2);
    }

    #[test]
    fn drops_ipv4_for_other_hosts_and_fragments() {
        let mut i = iface();
        let now = Instant::now();
        i.receive(
            &ipv4_frame(PEER_IP, Ipv4Addr::new(10, 0, 0, 3), Protocol::Icmp, &[0; 8]),
            now,
        );
        assert_eq!(i.stats().rx_not_for_us, 1);

        let mut frag = ping(1);
        let ip = &mut frag[ethernet::HEADER_LEN..];
        ip[6] = 0x20; // MF set, DF clear
        ip[10..12].fill(0);
        let c = ustack_wire::checksum::checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        i.receive(&frag, now);
        assert_eq!(i.stats().rx_fragments, 1);
        assert!(i.poll_transmit().is_none());
    }

    fn learned() -> (Interface, Instant) {
        let mut i = iface();
        let now = Instant::now();
        i.receive(&who_has_us(), now);
        i.poll_transmit();
        (i, now)
    }

    fn tcp_frame(seg: &TcpRepr) -> Vec<u8> {
        let mut b = vec![0u8; seg.buffer_len()];
        seg.emit(&mut b, PEER_IP, US_IP);
        ipv4_frame(PEER_IP, US_IP, Protocol::Tcp, &b)
    }

    fn syn() -> TcpRepr<'static> {
        TcpRepr {
            src_port: 40000,
            dst_port: 80,
            seq: SeqNum(1000),
            ack: None,
            flags: Flags::SYN,
            window: 64240,
            mss: Some(1460),
            window_scale: Some(7),
            sack_permitted: true,
            sack: Default::default(),
            payload: &[],
        }
    }

    /// Bytes of the next outgoing TCP segment (parse with `TcpRepr::parse`).
    fn sent_tcp(i: &mut Interface) -> Vec<u8> {
        let (_, ip, payload) = as_ipv4(&i.poll_transmit().expect("TCP segment"));
        assert_eq!(
            (ip.src, ip.dst, ip.protocol),
            (US_IP, PEER_IP, Protocol::Tcp)
        );
        payload
    }

    #[test]
    fn syn_to_closed_port_gets_rst_ack() {
        let (mut i, now) = learned();
        i.receive(&tcp_frame(&syn()), now);
        let bytes = sent_tcp(&mut i);
        let rst = TcpRepr::parse(&bytes, US_IP, PEER_IP).unwrap();
        assert_eq!((rst.src_port, rst.dst_port), (80, 40000));
        assert_eq!(rst.flags, Flags::RST);
        assert_eq!(rst.seq, SeqNum(0));
        assert_eq!(rst.ack, Some(SeqNum(1001))); // SYN consumes one
    }

    #[test]
    fn ack_segment_gets_rst_with_seq_from_ack() {
        let (mut i, now) = learned();
        let seg = TcpRepr {
            ack: Some(SeqNum(5555)),
            flags: Flags::PSH,
            mss: None,
            window_scale: None,
            sack_permitted: false,
            sack: Default::default(),
            payload: b"GET / HTTP/1.1\r\n",
            ..syn()
        };
        i.receive(&tcp_frame(&seg), now);
        let bytes = sent_tcp(&mut i);
        let rst = TcpRepr::parse(&bytes, US_IP, PEER_IP).unwrap();
        assert_eq!(
            (rst.seq, rst.ack, rst.flags),
            (SeqNum(5555), None, Flags::RST)
        );
    }

    #[test]
    fn never_rsts_a_rst() {
        let (mut i, now) = learned();
        let seg = TcpRepr {
            flags: Flags::RST,
            ..syn()
        };
        i.receive(&tcp_frame(&seg), now);
        assert!(i.poll_transmit().is_none());
    }

    #[test]
    fn udp_gets_port_unreachable_quoting_header() {
        let (mut i, now) = learned();
        let udp = [
            0x9c, 0x40, 0x00, 0x35, 0x00, 0x0c, 0x00, 0x00, b'd', b'n', b's', b'!',
        ];
        let frame = ipv4_frame(PEER_IP, US_IP, Protocol::Udp, &udp);
        i.receive(&frame, now);

        let (_, ip, payload) = as_ipv4(&i.poll_transmit().unwrap());
        assert_eq!(ip.protocol, Protocol::Icmp);
        let original = &frame[ethernet::HEADER_LEN..ethernet::HEADER_LEN + 20 + 8];
        assert_eq!(
            IcmpRepr::parse(&payload).unwrap(),
            IcmpRepr::DstUnreachable {
                code: icmp::unreachable::PORT,
                data: original
            }
        );
    }

    #[test]
    fn unknown_protocol_gets_protocol_unreachable() {
        let (mut i, now) = learned();
        i.receive(
            &ipv4_frame(PEER_IP, US_IP, Protocol::Unknown(253), &[1, 2, 3]),
            now,
        );
        let (_, _, payload) = as_ipv4(&i.poll_transmit().unwrap());
        assert!(matches!(
            IcmpRepr::parse(&payload).unwrap(),
            IcmpRepr::DstUnreachable {
                code: icmp::unreachable::PROTOCOL,
                ..
            }
        ));
    }

    /// Cheap deterministic fuzzing: random frames and single-byte mutations
    /// of valid ones must never panic. (Real fuzzing with cargo-fuzz is M6.)
    #[test]
    fn random_and_mutated_frames_never_panic() {
        let mut rng = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let seeds = [who_has_us(), ping(1), tcp_frame(&syn())];
        let (mut i, mut now) = learned();
        for round in 0..200_000u32 {
            let frame = if round % 2 == 0 {
                let len = (next() % 120) as usize;
                let mut f: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                if f.len() >= 14 {
                    f[..6].copy_from_slice(&US_MAC.0); // get past the MAC filter
                    f[12] = 0x08; // IPv4 (0x0800) or ARP (0x0806)
                    f[13] = if next() % 2 == 0 { 0x00 } else { 0x06 };
                }
                f
            } else {
                let mut f = seeds[(next() % 3) as usize].clone();
                let at = (next() as usize) % f.len();
                f[at] = next() as u8;
                if next() % 4 == 0 {
                    f.truncate((next() as usize) % (f.len() + 1));
                }
                f
            };
            i.receive(&frame, now);
            while i.poll_transmit().is_some() {}
            if round % 1000 == 0 {
                now += std::time::Duration::from_secs(1);
                i.poll(now);
            }
        }
        assert_eq!(i.stats().rx_frames, 200_001);
    }

    #[test]
    fn syn_to_listener_gets_syn_ack_with_mss() {
        let (mut i, now) = learned();
        i.tcp_listen(80, 4).unwrap();
        i.receive(&tcp_frame(&syn()), now);
        let bytes = sent_tcp(&mut i);
        let s = TcpRepr::parse(&bytes, US_IP, PEER_IP).unwrap();
        assert_eq!(s.flags, Flags::SYN);
        assert_eq!(s.ack, Some(SeqNum(1001)));
        assert_eq!(s.mss, Some(crate::tcp::MSS));
        assert_eq!((s.src_port, s.dst_port), (80, 40000));
    }

    #[test]
    fn ack_to_listener_without_connection_gets_rst() {
        let (mut i, now) = learned();
        i.tcp_listen(80, 4).unwrap();
        let stray = TcpRepr {
            ack: Some(SeqNum(777)),
            flags: Flags::empty(),
            mss: None,
            window_scale: None,
            sack_permitted: false,
            sack: Default::default(),
            ..syn()
        };
        i.receive(&tcp_frame(&stray), now);
        let bytes = sent_tcp(&mut i);
        let rst = TcpRepr::parse(&bytes, US_IP, PEER_IP).unwrap();
        assert_eq!(
            (rst.seq, rst.ack, rst.flags),
            (SeqNum(777), None, Flags::RST)
        );
    }

    #[test]
    fn rst_to_listener_is_ignored() {
        let (mut i, now) = learned();
        i.tcp_listen(80, 4).unwrap();
        i.receive(
            &tcp_frame(&TcpRepr {
                flags: Flags::RST,
                ..syn()
            }),
            now,
        );
        assert!(i.poll_transmit().is_none());
    }

    #[test]
    fn config_from_cidr() {
        let c = Config::from_cidr("10.0.0.2/24", None).unwrap();
        assert_eq!((c.ip, c.prefix_len, c.mac), (US_IP, 24, US_MAC));
        assert!(Config::from_cidr("10.0.0.2", None).is_err());
        assert!(Config::from_cidr("10.0.0.2/33", None).is_err());
        assert!(Config::from_cidr("10.0.0.300/24", None).is_err());
    }
}
