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

use ustack_wire::arp::{self, ArpRepr, Operation};
use ustack_wire::ethernet::{self, EtherType, Frame, MacAddr};

use crate::arp_cache::ArpCache;

/// Static configuration of the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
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
    pub arp_requests_sent: u64,
    pub arp_replies_sent: u64,
    /// Outgoing packets dropped because ARP never resolved or the queue was full.
    pub tx_unresolved: u64,
}

pub struct Interface {
    cfg: Config,
    arp: ArpCache,
    tx: VecDeque<Vec<u8>>,
    stats: Stats,
}

impl Interface {
    pub fn new(cfg: Config) -> Self {
        assert!(cfg.prefix_len <= 32, "prefix length must be 0..=32");
        Interface {
            cfg,
            arp: ArpCache::default(),
            tx: VecDeque::new(),
            stats: Stats::default(),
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
            _ => self.stats.rx_unsupported += 1,
        }
    }

    /// Next frame to put on the wire, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    /// Earliest instant at which [`Interface::poll`] has work to do.
    pub fn poll_at(&self) -> Option<Instant> {
        self.arp.next_deadline()
    }

    /// Run timers that are due at `now`.
    pub fn poll(&mut self, now: Instant) {
        let (resend, dropped) = self.arp.poll(now);
        for ip in resend {
            self.send_arp_request(ip);
        }
        self.stats.tx_unresolved += dropped as u64;
        self.arp.expire(now);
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
}
