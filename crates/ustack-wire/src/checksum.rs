//! RFC 1071 Internet checksum.
//!
//! The checksum is the 16-bit ones'-complement of the ones'-complement sum of
//! the data taken as big-endian 16-bit words. We accumulate into a `u32` and
//! fold the carries at the end, which is both simple and fast.

use core::net::Ipv4Addr;

/// Accumulate `data` into a running (unfolded) 32-bit sum.
pub fn accumulate(mut acc: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc = acc.wrapping_add(u16::from_be_bytes([c[0], c[1]]) as u32);
    }
    if let [last] = chunks.remainder() {
        // Odd length: pad with a zero byte on the right.
        acc = acc.wrapping_add((*last as u32) << 8);
    }
    acc
}

/// Fold carries into the low 16 bits.
pub fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// Final checksum over a single buffer (the value to write into the header).
pub fn checksum(data: &[u8]) -> u16 {
    !fold(accumulate(0, data))
}

/// Partial sum of the IPv4 pseudo-header used by TCP and UDP (RFC 793 §3.1).
pub fn pseudo_header_v4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, len: u16) -> u32 {
    let mut acc = accumulate(0, &src.octets());
    acc = accumulate(acc, &dst.octets());
    acc = acc.wrapping_add(protocol as u32);
    acc.wrapping_add(len as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // Example from RFC 1071 §3: sum of these words is 0xddf2.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold(accumulate(0, &data)), 0xddf2);
        assert_eq!(checksum(&data), !0xddf2);
    }

    #[test]
    fn odd_length_pads_right() {
        assert_eq!(fold(accumulate(0, &[0xab])), 0xab00);
    }

    #[test]
    fn checksum_of_buffer_with_its_checksum_is_zero() {
        let mut data = vec![
            0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x00, 0x00, 0x40, 0x01, 0, 0,
        ];
        data.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        let c = checksum(&data);
        data[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(checksum(&data), 0);
    }
}
