//! ARP for IPv4 over Ethernet (RFC 826).

use crate::ethernet::MacAddr;
use crate::{Error, Result, read_u16, write_u16};
use core::net::Ipv4Addr;

/// Length of an Ethernet/IPv4 ARP packet.
pub const PACKET_LEN: usize = 28;

const HTYPE_ETHERNET: u16 = 1;
const PTYPE_IPV4: u16 = 0x0800;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Request,
    Reply,
    Unknown(u16),
}

impl From<u16> for Operation {
    fn from(v: u16) -> Self {
        match v {
            1 => Operation::Request,
            2 => Operation::Reply,
            o => Operation::Unknown(o),
        }
    }
}

impl From<Operation> for u16 {
    fn from(o: Operation) -> u16 {
        match o {
            Operation::Request => 1,
            Operation::Reply => 2,
            Operation::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpRepr {
    pub op: Operation,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

impl ArpRepr {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < PACKET_LEN {
            return Err(Error::Truncated);
        }
        if read_u16(b, 0) != HTYPE_ETHERNET || read_u16(b, 2) != PTYPE_IPV4 {
            return Err(Error::Unsupported);
        }
        if b[4] != 6 || b[5] != 4 {
            return Err(Error::Malformed);
        }
        Ok(ArpRepr {
            op: read_u16(b, 6).into(),
            sender_mac: MacAddr::from_slice(&b[8..14]),
            sender_ip: ip(&b[14..18]),
            target_mac: MacAddr::from_slice(&b[18..24]),
            target_ip: ip(&b[24..28]),
        })
    }

    /// Write the packet into `b[..PACKET_LEN]`.
    pub fn emit(&self, b: &mut [u8]) {
        write_u16(b, 0, HTYPE_ETHERNET);
        write_u16(b, 2, PTYPE_IPV4);
        b[4] = 6;
        b[5] = 4;
        write_u16(b, 6, self.op.into());
        b[8..14].copy_from_slice(&self.sender_mac.0);
        b[14..18].copy_from_slice(&self.sender_ip.octets());
        b[18..24].copy_from_slice(&self.target_mac.0);
        b[24..28].copy_from_slice(&self.target_ip.octets());
    }
}

fn ip(b: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(b[0], b[1], b[2], b[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let r = ArpRepr {
            op: Operation::Request,
            sender_mac: MacAddr([2, 0, 0, 0, 0, 1]),
            sender_ip: Ipv4Addr::new(10, 0, 0, 1),
            target_mac: MacAddr::ZERO,
            target_ip: Ipv4Addr::new(10, 0, 0, 2),
        };
        let mut b = [0u8; PACKET_LEN];
        r.emit(&mut b);
        assert_eq!(ArpRepr::parse(&b).unwrap(), r);
    }

    #[test]
    fn rejects_non_ethernet() {
        let mut b = [0u8; PACKET_LEN];
        write_u16(&mut b, 0, 6); // IEEE 802
        write_u16(&mut b, 2, PTYPE_IPV4);
        assert_eq!(ArpRepr::parse(&b).unwrap_err(), Error::Unsupported);
    }
}
