//! ICMPv4 (RFC 792): echo request/reply and destination unreachable.

use crate::checksum;
use crate::{Error, Result, read_u16, write_u16};

pub const HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpRepr<'a> {
    EchoRequest {
        ident: u16,
        seq_no: u16,
        data: &'a [u8],
    },
    EchoReply {
        ident: u16,
        seq_no: u16,
        data: &'a [u8],
    },
    /// `data` is the offending IP header + first 8 bytes of its payload.
    DstUnreachable {
        code: u8,
        data: &'a [u8],
    },
    Other {
        msg_type: u8,
        code: u8,
    },
}

pub mod unreachable {
    pub const PROTOCOL: u8 = 2;
    pub const PORT: u8 = 3;
}

impl<'a> IcmpRepr<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        if b.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        if checksum::checksum(b) != 0 {
            return Err(Error::Checksum);
        }
        let (t, code) = (b[0], b[1]);
        Ok(match (t, code) {
            (8, 0) => IcmpRepr::EchoRequest {
                ident: read_u16(b, 4),
                seq_no: read_u16(b, 6),
                data: &b[HEADER_LEN..],
            },
            (0, 0) => IcmpRepr::EchoReply {
                ident: read_u16(b, 4),
                seq_no: read_u16(b, 6),
                data: &b[HEADER_LEN..],
            },
            (3, code) => IcmpRepr::DstUnreachable {
                code,
                data: &b[HEADER_LEN..],
            },
            (msg_type, code) => IcmpRepr::Other { msg_type, code },
        })
    }

    pub fn buffer_len(&self) -> usize {
        HEADER_LEN
            + match self {
                IcmpRepr::EchoRequest { data, .. }
                | IcmpRepr::EchoReply { data, .. }
                | IcmpRepr::DstUnreachable { data, .. } => data.len(),
                IcmpRepr::Other { .. } => 0,
            }
    }

    /// Write the message (with checksum) into `b[..self.buffer_len()]`.
    pub fn emit(&self, b: &mut [u8]) {
        let b = &mut b[..self.buffer_len()];
        b[..HEADER_LEN].fill(0);
        match *self {
            IcmpRepr::EchoRequest {
                ident,
                seq_no,
                data,
            }
            | IcmpRepr::EchoReply {
                ident,
                seq_no,
                data,
            } => {
                b[0] = if matches!(self, IcmpRepr::EchoRequest { .. }) {
                    8
                } else {
                    0
                };
                write_u16(b, 4, ident);
                write_u16(b, 6, seq_no);
                b[HEADER_LEN..].copy_from_slice(data);
            }
            IcmpRepr::DstUnreachable { code, data } => {
                b[0] = 3;
                b[1] = code;
                b[HEADER_LEN..].copy_from_slice(data);
            }
            IcmpRepr::Other { msg_type, code } => {
                b[0] = msg_type;
                b[1] = code;
            }
        }
        let c = checksum::checksum(b);
        write_u16(b, 2, c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_roundtrip() {
        let r = IcmpRepr::EchoRequest {
            ident: 0x1234,
            seq_no: 7,
            data: b"hello",
        };
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b);
        assert_eq!(IcmpRepr::parse(&b).unwrap(), r);
    }

    #[test]
    fn corrupted() {
        let r = IcmpRepr::EchoReply {
            ident: 1,
            seq_no: 2,
            data: b"abc",
        };
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b);
        b[9] ^= 0xff;
        assert_eq!(IcmpRepr::parse(&b).unwrap_err(), Error::Checksum);
    }
}
