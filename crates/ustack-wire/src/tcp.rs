//! TCP segment format (RFC 9293) and sequence-number arithmetic.

use crate::checksum;
use crate::{Error, Result, read_u16, read_u32, write_u16, write_u32};
use core::cmp::Ordering;
use core::fmt;
use core::net::Ipv4Addr;
use core::ops::{Add, Sub};

pub const MIN_HEADER_LEN: usize = 20;
const PROTO_TCP: u8 = 6;

/// A 32-bit TCP sequence number with wrap-around (serial number) ordering:
/// `a < b` iff `(b - a) as i32 > 0`. This is only a valid order for numbers
/// less than 2^31 apart, which TCP's window rules guarantee.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SeqNum(pub u32);

impl SeqNum {
    /// Signed distance from `other` to `self`.
    pub fn diff(self, other: SeqNum) -> i32 {
        self.0.wrapping_sub(other.0) as i32
    }

    /// `lo <= self < hi` in sequence space.
    pub fn in_window(self, lo: SeqNum, len: u32) -> bool {
        self.0.wrapping_sub(lo.0) < len
    }
}

impl PartialOrd for SeqNum {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.diff(*other).cmp(&0))
    }
}

impl Add<u32> for SeqNum {
    type Output = SeqNum;
    fn add(self, n: u32) -> SeqNum {
        SeqNum(self.0.wrapping_add(n))
    }
}

impl Add<usize> for SeqNum {
    type Output = SeqNum;
    fn add(self, n: usize) -> SeqNum {
        SeqNum(self.0.wrapping_add(n as u32))
    }
}

impl Sub for SeqNum {
    type Output = i32;
    fn sub(self, rhs: SeqNum) -> i32 {
        self.diff(rhs)
    }
}

impl fmt::Debug for SeqNum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// Control flags we care about.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags(u8);

impl Flags {
    pub const FIN: Flags = Flags(0x01);
    pub const SYN: Flags = Flags(0x02);
    pub const RST: Flags = Flags(0x04);
    pub const PSH: Flags = Flags(0x08);
    pub const ACK: Flags = Flags(0x10);
    pub const URG: Flags = Flags(0x20);

    pub const fn empty() -> Flags {
        Flags(0)
    }
    pub const fn bits(self) -> u8 {
        self.0
    }
    pub const fn from_bits(b: u8) -> Flags {
        Flags(b & 0x3f)
    }
    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for Flags {
    type Output = Flags;
    fn bitor(self, rhs: Flags) -> Flags {
        Flags(self.0 | rhs.0)
    }
}

impl fmt::Debug for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = [
            (Self::SYN, "SYN"),
            (Self::ACK, "ACK"),
            (Self::FIN, "FIN"),
            (Self::RST, "RST"),
            (Self::PSH, "PSH"),
            (Self::URG, "URG"),
        ];
        let set: Vec<&str> = names
            .iter()
            .filter(|(fl, _)| self.contains(*fl))
            .map(|(_, n)| *n)
            .collect();
        write!(f, "[{}]", set.join("|"))
    }
}

/// SACK blocks (RFC 2018): up to 4 `[left, right)` ranges of data the
/// receiver holds beyond the cumulative ACK. Four is the most that fit in
/// the 40 bytes of TCP options.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Sack {
    blocks: [(SeqNum, SeqNum); Sack::MAX],
    len: u8,
}

impl Sack {
    pub const MAX: usize = 4;

    /// Add a block; returns false (and ignores it) if already full.
    pub fn push(&mut self, left: SeqNum, right: SeqNum) -> bool {
        if self.len as usize == Self::MAX {
            return false;
        }
        self.blocks[self.len as usize] = (left, right);
        self.len += 1;
        true
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = (SeqNum, SeqNum)> + '_ {
        self.blocks[..self.len as usize].iter().copied()
    }

    /// Bytes this option takes on the wire (0 if empty).
    fn wire_len(&self) -> usize {
        if self.is_empty() {
            0
        } else {
            2 + 8 * self.len()
        }
    }
}

impl fmt::Debug for Sack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.iter().map(|(l, r)| l.0..r.0))
            .finish()
    }
}

/// The high-level meaning of a TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRepr<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: SeqNum,
    /// Acknowledgement number; `Some` iff the ACK flag is set.
    pub ack: Option<SeqNum>,
    /// SYN/FIN/RST/PSH (ACK is derived from `ack`).
    pub flags: Flags,
    /// Raw (unscaled) window field.
    pub window: u16,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    /// SACK blocks carried by this segment.
    pub sack: Sack,
    pub payload: &'a [u8],
}

impl<'a> TcpRepr<'a> {
    /// Parse and checksum-verify a segment carried between `src` and `dst`.
    pub fn parse(b: &'a [u8], src: Ipv4Addr, dst: Ipv4Addr) -> Result<Self> {
        if b.len() < MIN_HEADER_LEN {
            return Err(Error::Truncated);
        }
        let hl = ((b[12] >> 4) as usize) * 4;
        if hl < MIN_HEADER_LEN {
            return Err(Error::Malformed);
        }
        if b.len() < hl {
            return Err(Error::Truncated);
        }
        let len = u16::try_from(b.len()).map_err(|_| Error::Malformed)?;
        let acc = checksum::pseudo_header_v4(src, dst, PROTO_TCP, len);
        if checksum::fold(checksum::accumulate(acc, b)) != 0xffff {
            return Err(Error::Checksum);
        }

        let raw_flags = Flags::from_bits(b[13]);
        if raw_flags.contains(Flags::SYN) && raw_flags.contains(Flags::FIN) {
            return Err(Error::Malformed);
        }
        let ack = raw_flags
            .contains(Flags::ACK)
            .then(|| SeqNum(read_u32(b, 8)));

        let mut repr = TcpRepr {
            src_port: read_u16(b, 0),
            dst_port: read_u16(b, 2),
            seq: SeqNum(read_u32(b, 4)),
            ack,
            flags: Flags::from_bits(raw_flags.bits() & !Flags::ACK.bits()),
            window: read_u16(b, 14),
            mss: None,
            window_scale: None,
            sack_permitted: false,
            sack: Sack::default(),
            payload: &b[hl..],
        };
        parse_options(&b[MIN_HEADER_LEN..hl], &mut repr)?;
        Ok(repr)
    }

    fn options_len(&self) -> usize {
        let mut n = 0;
        if self.mss.is_some() {
            n += 4;
        }
        if self.window_scale.is_some() {
            n += 3;
        }
        if self.sack_permitted {
            n += 2;
        }
        n += self.sack.wire_len();
        debug_assert!(n <= 40, "TCP options exceed 40 bytes");
        (n + 3) & !3 // pad to a 32-bit boundary
    }

    pub fn header_len(&self) -> usize {
        MIN_HEADER_LEN + self.options_len()
    }

    pub fn buffer_len(&self) -> usize {
        self.header_len() + self.payload.len()
    }

    /// Sequence space consumed by this segment (SYN and FIN count as one each).
    pub fn segment_len(&self) -> usize {
        self.payload.len()
            + self.flags.contains(Flags::SYN) as usize
            + self.flags.contains(Flags::FIN) as usize
    }

    /// Write the segment (with checksum) into `b[..self.buffer_len()]`.
    pub fn emit(&self, b: &mut [u8], src: Ipv4Addr, dst: Ipv4Addr) {
        let hl = self.header_len();
        let b = &mut b[..self.buffer_len()];
        write_u16(b, 0, self.src_port);
        write_u16(b, 2, self.dst_port);
        write_u32(b, 4, self.seq.0);
        write_u32(b, 8, self.ack.map_or(0, |a| a.0));
        b[12] = ((hl / 4) as u8) << 4;
        let mut flags = self.flags;
        if self.ack.is_some() {
            flags = flags | Flags::ACK;
        }
        b[13] = flags.bits();
        write_u16(b, 14, self.window);
        write_u16(b, 16, 0);
        write_u16(b, 18, 0);

        let opts = &mut b[MIN_HEADER_LEN..hl];
        opts.fill(1); // NOP padding
        let mut i = 0;
        if let Some(mss) = self.mss {
            opts[i] = 2;
            opts[i + 1] = 4;
            write_u16(opts, i + 2, mss);
            i += 4;
        }
        if let Some(ws) = self.window_scale {
            opts[i] = 3;
            opts[i + 1] = 3;
            opts[i + 2] = ws;
            i += 3;
        }
        if self.sack_permitted {
            opts[i] = 4;
            opts[i + 1] = 2;
            i += 2;
        }
        if !self.sack.is_empty() {
            opts[i] = 5;
            opts[i + 1] = self.sack.wire_len() as u8;
            i += 2;
            for (l, r) in self.sack.iter() {
                write_u32(opts, i, l.0);
                write_u32(opts, i + 4, r.0);
                i += 8;
            }
        }
        if i < opts.len() {
            opts[i] = 0; // End of option list
        }

        b[hl..].copy_from_slice(self.payload);

        let acc = checksum::pseudo_header_v4(src, dst, PROTO_TCP, b.len() as u16);
        let c = !checksum::fold(checksum::accumulate(acc, b));
        write_u16(b, 16, c);
    }
}

fn parse_options(mut o: &[u8], r: &mut TcpRepr<'_>) -> Result<()> {
    while let Some(&kind) = o.first() {
        match kind {
            0 => break,
            1 => {
                o = &o[1..];
                continue;
            }
            _ => {}
        }
        let len = *o.get(1).ok_or(Error::Malformed)? as usize;
        if len < 2 || len > o.len() {
            return Err(Error::Malformed);
        }
        let body = &o[2..len];
        match (kind, body.len()) {
            (2, 2) => r.mss = Some(read_u16(body, 0)),
            (3, 1) => r.window_scale = Some(body[0].min(14)), // RFC 7323 §2.3
            (4, 0) => r.sack_permitted = true,
            (5, n) if n > 0 && n % 8 == 0 => {
                for blk in body.as_chunks::<8>().0 {
                    r.sack
                        .push(SeqNum(read_u32(blk, 0)), SeqNum(read_u32(blk, 4)));
                }
            }
            _ => {} // unknown or unsupported (e.g. timestamps): skip
        }
        o = &o[len..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    #[test]
    fn seq_wraps() {
        let a = SeqNum(u32::MAX - 1);
        let b = a + 4u32;
        assert_eq!(b.0, 2);
        assert!(a < b);
        assert_eq!(b - a, 4);
        assert!(SeqNum(1).in_window(a, 10));
        assert!(!SeqNum(10).in_window(a, 10));
    }

    #[test]
    fn syn_with_options_roundtrip() {
        let r = TcpRepr {
            src_port: 40000,
            dst_port: 80,
            seq: SeqNum(0xdead_beef),
            ack: None,
            flags: Flags::SYN,
            window: 64240,
            mss: Some(1460),
            window_scale: Some(7),
            sack_permitted: true,
            sack: Sack::default(),
            payload: &[],
        };
        assert_eq!(r.header_len(), 32);
        assert_eq!(r.segment_len(), 1);
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b, A, B);
        assert_eq!(TcpRepr::parse(&b, A, B).unwrap(), r);
        // Pseudo-header is part of the checksum: wrong addresses must fail.
        assert_eq!(TcpRepr::parse(&b, A, A).unwrap_err(), Error::Checksum);
    }

    #[test]
    fn data_ack_roundtrip_odd_payload() {
        let r = TcpRepr {
            src_port: 80,
            dst_port: 40000,
            seq: SeqNum(1),
            ack: Some(SeqNum(2)),
            flags: Flags::PSH,
            window: 1024,
            mss: None,
            window_scale: None,
            sack_permitted: false,
            sack: Sack::default(),
            payload: b"hello",
        };
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b, B, A);
        assert_eq!(TcpRepr::parse(&b, B, A).unwrap(), r);
    }

    #[test]
    fn sack_blocks_roundtrip() {
        let mut sack = Sack::default();
        for i in 0..4u32 {
            assert!(sack.push(SeqNum(1000 + i * 100), SeqNum(1050 + i * 100)));
        }
        assert!(!sack.push(SeqNum(1), SeqNum(2)), "at most 4 blocks");
        let r = TcpRepr {
            src_port: 1,
            dst_port: 2,
            seq: SeqNum(7),
            ack: Some(SeqNum(1000)),
            flags: Flags::empty(),
            window: 100,
            mss: None,
            window_scale: None,
            sack_permitted: false,
            sack,
            payload: b"x",
        };
        assert_eq!(r.header_len(), 20 + 36); // 34 bytes of SACK, padded
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b, A, B);
        let p = TcpRepr::parse(&b, A, B).unwrap();
        assert_eq!(p, r);
        assert_eq!(p.sack.iter().nth(2), Some((SeqNum(1200), SeqNum(1250))));
    }

    #[test]
    fn malformed_option_length() {
        let r = TcpRepr {
            src_port: 1,
            dst_port: 2,
            seq: SeqNum(0),
            ack: None,
            flags: Flags::SYN,
            window: 0,
            mss: Some(536),
            window_scale: None,
            sack_permitted: false,
            sack: Sack::default(),
            payload: &[],
        };
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b, A, B);
        b[21] = 40; // option length runs past the header
        // fix up checksum so we exercise the option parser, not the checksum
        write_u16(&mut b, 16, 0);
        let acc = checksum::pseudo_header_v4(A, B, PROTO_TCP, b.len() as u16);
        let c = !checksum::fold(checksum::accumulate(acc, &b));
        write_u16(&mut b, 16, c);
        assert_eq!(TcpRepr::parse(&b, A, B).unwrap_err(), Error::Malformed);
    }
}
