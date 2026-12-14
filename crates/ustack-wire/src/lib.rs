//! Zero-copy wire formats for `ustack`.
//!
//! Every protocol follows the same two-layer pattern:
//!
//! * a **view** type (`ethernet::Frame<T>`, `ipv4::Packet<T>`, ...) wrapping a
//!   byte buffer, with bounds-checked accessors and setters that read/write
//!   fields in place, and
//! * a **repr** type (`ArpRepr`, `Ipv4Repr`, `TcpRepr`, ...) that is the
//!   high-level, validated meaning of a header, with `parse` and `emit`.
//!
//! Nothing here allocates or does I/O, so it can be fuzzed and unit-tested in
//! isolation.

#![forbid(unsafe_code)]

pub mod arp;
pub mod checksum;
pub mod ethernet;
pub mod icmp;
pub mod ipv4;
pub mod tcp;

use core::fmt;

/// Errors produced while parsing a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The buffer is shorter than the header (or the header's length fields) claim.
    Truncated,
    /// A field has a value that makes the packet invalid (bad version, IHL < 5, ...).
    Malformed,
    /// The checksum did not verify.
    Checksum,
    /// Valid, but a variant we deliberately do not handle (e.g. non-Ethernet ARP).
    Unsupported,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::Truncated => "truncated packet",
            Error::Malformed => "malformed packet",
            Error::Checksum => "checksum mismatch",
            Error::Unsupported => "unsupported packet",
        };
        f.write_str(s)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;

#[inline]
pub(crate) fn read_u16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

#[inline]
pub(crate) fn read_u32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[inline]
pub(crate) fn write_u16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

#[inline]
pub(crate) fn write_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
