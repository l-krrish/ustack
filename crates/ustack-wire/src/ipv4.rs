//! IPv4 (RFC 791).

use crate::checksum;
use crate::{Error, Result, read_u16, write_u16};
use core::net::Ipv4Addr;

pub const MIN_HEADER_LEN: usize = 20;
pub const DEFAULT_TTL: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Icmp,
    Tcp,
    Udp,
    Unknown(u8),
}

impl From<u8> for Protocol {
    fn from(v: u8) -> Self {
        match v {
            1 => Protocol::Icmp,
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            o => Protocol::Unknown(o),
        }
    }
}

impl From<Protocol> for u8 {
    fn from(p: Protocol) -> u8 {
        match p {
            Protocol::Icmp => 1,
            Protocol::Tcp => 6,
            Protocol::Udp => 17,
            Protocol::Unknown(v) => v,
        }
    }
}

/// A view over an IPv4 packet.
#[derive(Debug, Clone)]
pub struct Packet<T: AsRef<[u8]>> {
    buf: T,
}

impl<T: AsRef<[u8]>> Packet<T> {
    pub fn new_unchecked(buf: T) -> Self {
        Packet { buf }
    }

    /// Validate version and all length fields against the buffer, so that
    /// every accessor below is guaranteed in-bounds.
    pub fn new_checked(buf: T) -> Result<Self> {
        let p = Packet { buf };
        let b = p.buf.as_ref();
        if b.len() < MIN_HEADER_LEN {
            return Err(Error::Truncated);
        }
        if p.version() != 4 {
            return Err(Error::Malformed);
        }
        let hl = p.header_len();
        let tl = p.total_len() as usize;
        if hl < MIN_HEADER_LEN || tl < hl {
            return Err(Error::Malformed);
        }
        if b.len() < hl || b.len() < tl {
            return Err(Error::Truncated);
        }
        Ok(p)
    }

    pub fn version(&self) -> u8 {
        self.buf.as_ref()[0] >> 4
    }

    /// Header length in bytes (IHL * 4).
    pub fn header_len(&self) -> usize {
        ((self.buf.as_ref()[0] & 0x0f) as usize) * 4
    }

    pub fn dscp_ecn(&self) -> u8 {
        self.buf.as_ref()[1]
    }

    pub fn total_len(&self) -> u16 {
        read_u16(self.buf.as_ref(), 2)
    }

    pub fn ident(&self) -> u16 {
        read_u16(self.buf.as_ref(), 4)
    }

    pub fn dont_frag(&self) -> bool {
        self.buf.as_ref()[6] & 0x40 != 0
    }

    pub fn more_frags(&self) -> bool {
        self.buf.as_ref()[6] & 0x20 != 0
    }

    /// Fragment offset in bytes.
    pub fn frag_offset(&self) -> u16 {
        (read_u16(self.buf.as_ref(), 6) & 0x1fff) * 8
    }

    pub fn is_fragment(&self) -> bool {
        self.more_frags() || self.frag_offset() != 0
    }

    pub fn ttl(&self) -> u8 {
        self.buf.as_ref()[8]
    }

    pub fn protocol(&self) -> Protocol {
        self.buf.as_ref()[9].into()
    }

    pub fn checksum(&self) -> u16 {
        read_u16(self.buf.as_ref(), 10)
    }

    pub fn src(&self) -> Ipv4Addr {
        let b = self.buf.as_ref();
        Ipv4Addr::new(b[12], b[13], b[14], b[15])
    }

    pub fn dst(&self) -> Ipv4Addr {
        let b = self.buf.as_ref();
        Ipv4Addr::new(b[16], b[17], b[18], b[19])
    }

    pub fn verify_checksum(&self) -> bool {
        checksum::checksum(&self.buf.as_ref()[..self.header_len()]) == 0
    }

    /// The payload, bounded by `total_len` (Ethernet may pad short frames).
    pub fn payload(&self) -> &[u8] {
        &self.buf.as_ref()[self.header_len()..self.total_len() as usize]
    }
}

/// The validated, high-level meaning of an IPv4 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Repr {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: Protocol,
    pub payload_len: usize,
    pub ttl: u8,
}

impl Ipv4Repr {
    /// Parse and verify a packet. Fragments are reported as `Unsupported`;
    /// reassembly is a later milestone.
    pub fn parse<T: AsRef<[u8]>>(p: &Packet<T>) -> Result<Self> {
        if !p.verify_checksum() {
            return Err(Error::Checksum);
        }
        if p.is_fragment() {
            return Err(Error::Unsupported);
        }
        Ok(Ipv4Repr {
            src: p.src(),
            dst: p.dst(),
            protocol: p.protocol(),
            payload_len: p.payload().len(),
            ttl: p.ttl(),
        })
    }

    pub const fn header_len(&self) -> usize {
        MIN_HEADER_LEN
    }

    pub fn total_len(&self) -> usize {
        MIN_HEADER_LEN + self.payload_len
    }

    /// Write a 20-byte header (no options, DF set) into `b[..20]`,
    /// including the header checksum.
    pub fn emit(&self, b: &mut [u8]) {
        let total = self.total_len();
        assert!(total <= u16::MAX as usize, "IPv4 packet too large");
        b[0] = 0x45;
        b[1] = 0;
        write_u16(b, 2, total as u16);
        write_u16(b, 4, 0); // ident: fine to be 0 for atomic (DF) datagrams, RFC 6864
        write_u16(b, 6, 0x4000); // DF
        b[8] = self.ttl;
        b[9] = self.protocol.into();
        write_u16(b, 10, 0);
        b[12..16].copy_from_slice(&self.src.octets());
        b[16..20].copy_from_slice(&self.dst.octets());
        let c = checksum::checksum(&b[..MIN_HEADER_LEN]);
        write_u16(b, 10, c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repr() -> Ipv4Repr {
        Ipv4Repr {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            protocol: Protocol::Icmp,
            payload_len: 4,
            ttl: 64,
        }
    }

    #[test]
    fn roundtrip() {
        let r = repr();
        let mut b = vec![0u8; r.total_len() + 6]; // + Ethernet-style padding
        r.emit(&mut b);
        b[20..24].copy_from_slice(b"ping");
        let p = Packet::new_checked(&b[..]).unwrap();
        assert!(p.dont_frag());
        assert_eq!(p.payload(), b"ping"); // padding excluded
        assert_eq!(Ipv4Repr::parse(&p).unwrap(), r);
    }

    #[test]
    fn bad_checksum() {
        let r = repr();
        let mut b = vec![0u8; r.total_len()];
        r.emit(&mut b);
        b[8] = 1; // change TTL without fixing checksum
        let p = Packet::new_checked(&b[..]).unwrap();
        assert_eq!(Ipv4Repr::parse(&p).unwrap_err(), Error::Checksum);
    }

    #[test]
    fn total_len_beyond_buffer() {
        let r = repr();
        let mut b = vec![0u8; r.total_len()];
        r.emit(&mut b);
        assert_eq!(Packet::new_checked(&b[..22]).unwrap_err(), Error::Truncated);
    }

    #[test]
    fn rejects_ihl_below_five() {
        let mut b = [0u8; 20];
        b[0] = 0x44;
        write_u16(&mut b, 2, 20);
        assert_eq!(Packet::new_checked(&b[..]).unwrap_err(), Error::Malformed);
    }
}
