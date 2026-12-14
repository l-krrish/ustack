//! Neighbor (ARP) cache with expiry and a bounded queue of packets waiting
//! for resolution.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use ustack_wire::ethernet::MacAddr;

/// Linux's default `base_reachable_time` is 30 s; we use a simpler fixed TTL.
pub const ENTRY_TTL: Duration = Duration::from_secs(60);
/// How long to wait before re-sending an unanswered ARP request.
pub const REQUEST_RETRY: Duration = Duration::from_secs(1);
/// Max IP packets parked per unresolved neighbor (Linux: `unres_qlen`).
pub const MAX_PENDING: usize = 16;

#[derive(Debug)]
struct Pending {
    packets: Vec<Vec<u8>>,
    last_request: Instant,
}

#[derive(Debug, Default)]
pub struct ArpCache {
    entries: HashMap<Ipv4Addr, (MacAddr, Instant)>,
    pending: HashMap<Ipv4Addr, Pending>,
}

/// What the caller should do after asking to send to a neighbor.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolve {
    Hit(MacAddr),
    /// Unknown: packet parked; an ARP request must be sent.
    SendRequest,
    /// Unknown: packet parked; a request is already outstanding.
    Waiting,
    /// Unknown and the pending queue is full; packet dropped.
    Dropped,
}

impl ArpCache {
    pub fn lookup(&self, ip: Ipv4Addr, now: Instant) -> Option<MacAddr> {
        self.entries
            .get(&ip)
            .filter(|(_, exp)| *exp > now)
            .map(|(m, _)| *m)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.entries.contains_key(&ip)
    }

    /// Insert/refresh a mapping. Returns any packets that were waiting on it.
    pub fn insert(&mut self, ip: Ipv4Addr, mac: MacAddr, now: Instant) -> Vec<Vec<u8>> {
        self.entries.insert(ip, (mac, now + ENTRY_TTL));
        self.pending
            .remove(&ip)
            .map(|p| p.packets)
            .unwrap_or_default()
    }

    /// Resolve `ip`, parking `packet` (an IPv4 packet without Ethernet header) on a miss.
    pub fn resolve_or_park(
        &mut self,
        ip: Ipv4Addr,
        packet: Vec<u8>,
        now: Instant,
    ) -> (Resolve, Option<Vec<u8>>) {
        if let Some(mac) = self.lookup(ip, now) {
            return (Resolve::Hit(mac), Some(packet));
        }
        match self.pending.get_mut(&ip) {
            Some(p) if p.packets.len() >= MAX_PENDING => (Resolve::Dropped, None),
            Some(p) => {
                p.packets.push(packet);
                (Resolve::Waiting, None)
            }
            None => {
                self.pending.insert(
                    ip,
                    Pending {
                        packets: vec![packet],
                        last_request: now,
                    },
                );
                (Resolve::SendRequest, None)
            }
        }
    }

    /// Neighbors whose request should be re-sent now.
    pub fn due_retries(&mut self, now: Instant) -> Vec<Ipv4Addr> {
        let mut due = Vec::new();
        for (ip, p) in self.pending.iter_mut() {
            if now.duration_since(p.last_request) >= REQUEST_RETRY {
                p.last_request = now;
                due.push(*ip);
            }
        }
        due
    }

    /// Earliest instant at which `due_retries` might return something.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending
            .values()
            .map(|p| p.last_request + REQUEST_RETRY)
            .min()
    }

    pub fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, (_, exp)| *exp > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);

    #[test]
    fn miss_parks_then_insert_flushes() {
        let mut c = ArpCache::default();
        let t = Instant::now();
        assert_eq!(c.resolve_or_park(IP, vec![1], t).0, Resolve::SendRequest);
        assert_eq!(c.resolve_or_park(IP, vec![2], t).0, Resolve::Waiting);
        assert_eq!(c.insert(IP, MAC, t), vec![vec![1], vec![2]]);
        assert_eq!(c.resolve_or_park(IP, vec![3], t).0, Resolve::Hit(MAC));
    }

    #[test]
    fn pending_queue_is_bounded() {
        let mut c = ArpCache::default();
        let t = Instant::now();
        for _ in 0..MAX_PENDING {
            c.resolve_or_park(IP, vec![], t);
        }
        assert_eq!(c.resolve_or_park(IP, vec![], t).0, Resolve::Dropped);
    }

    #[test]
    fn entries_expire_and_retries_fire() {
        let mut c = ArpCache::default();
        let t = Instant::now();
        c.insert(IP, MAC, t);
        assert!(c.lookup(IP, t + ENTRY_TTL).is_none());

        let other = Ipv4Addr::new(10, 0, 0, 9);
        c.resolve_or_park(other, vec![], t);
        assert!(c.due_retries(t).is_empty());
        assert_eq!(c.due_retries(t + REQUEST_RETRY), vec![other]);
    }
}
