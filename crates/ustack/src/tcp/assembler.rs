//! Out-of-order reassembly buffer.
//!
//! Holds received bytes that lie beyond `rcv_nxt` as sorted, non-overlapping,
//! non-adjacent ranges. Everything is clipped to the receive window on the
//! way in, so memory is bounded by the window we advertised.

use ustack_wire::tcp::SeqNum;

#[derive(Debug, Default)]
pub(crate) struct Assembler {
    /// (start sequence number, bytes), sorted by distance from `rcv_nxt`.
    ranges: Vec<(SeqNum, Vec<u8>)>,
}

impl Assembler {
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// The buffered `[start, end)` ranges, in order.
    pub fn ranges(&self) -> impl Iterator<Item = (SeqNum, SeqNum)> + '_ {
        self.ranges.iter().map(|(s, d)| (*s, *s + d.len()))
    }

    /// Total bytes buffered out of order.
    pub fn buffered(&self) -> usize {
        self.ranges.iter().map(|(_, d)| d.len()).sum()
    }

    /// Store `data` (starting at `seq`), clipped to `[rcv_nxt, rcv_nxt + wnd)`
    /// and merged with whatever overlaps or touches it.
    pub fn insert(&mut self, seq: SeqNum, data: &[u8], rcv_nxt: SeqNum, wnd: u32) {
        // Clip the front to rcv_nxt.
        let (mut start, mut data) = (seq, data);
        let old = rcv_nxt.diff(start);
        if old > 0 {
            if old as usize >= data.len() {
                return;
            }
            data = &data[old as usize..];
            start = rcv_nxt;
        }
        // Clip the back to the window.
        let off = start.diff(rcv_nxt) as u32;
        if off >= wnd {
            return;
        }
        data = &data[..data.len().min((wnd - off) as usize)];
        if data.is_empty() {
            return;
        }

        // Merge, working in offsets from rcv_nxt.
        let (mut lo, mut hi) = (off as usize, off as usize + data.len());
        let mut buf = data.to_vec();
        let mut kept = Vec::with_capacity(self.ranges.len() + 1);
        for (s, d) in self.ranges.drain(..) {
            let so = s.diff(rcv_nxt) as usize;
            let eo = so + d.len();
            if eo < lo || so > hi {
                kept.push((s, d));
                continue;
            }
            let (clo, chi) = (lo.min(so), hi.max(eo));
            let mut joined = vec![0u8; chi - clo];
            joined[so - clo..eo - clo].copy_from_slice(&d);
            joined[lo - clo..hi - clo].copy_from_slice(&buf);
            (lo, hi, buf) = (clo, chi, joined);
        }
        kept.push((rcv_nxt + lo, buf));
        kept.sort_by_key(|(s, _)| s.diff(rcv_nxt));
        self.ranges = kept;
    }

    /// Remove and return the range starting exactly at `rcv_nxt`, if any.
    pub fn pop_front(&mut self, rcv_nxt: SeqNum) -> Option<Vec<u8>> {
        if self.ranges.first()?.0 == rcv_nxt {
            Some(self.ranges.remove(0).1)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: SeqNum = SeqNum(u32::MAX - 5); // exercises wrap-around

    fn ranges(a: &Assembler) -> Vec<(i32, Vec<u8>)> {
        a.ranges
            .iter()
            .map(|(s, d)| (s.diff(N), d.clone()))
            .collect()
    }

    #[test]
    fn keeps_disjoint_ranges_sorted() {
        let mut a = Assembler::default();
        a.insert(N + 10u32, b"kl", N, 100);
        a.insert(N + 2u32, b"cd", N, 100);
        assert_eq!(ranges(&a), [(2, b"cd".to_vec()), (10, b"kl".to_vec())]);
        assert_eq!(a.buffered(), 4);
    }

    #[test]
    fn merges_overlapping_and_adjacent() {
        let mut a = Assembler::default();
        a.insert(N + 2u32, b"cde", N, 100);
        a.insert(N + 6u32, b"gh", N, 100);
        a.insert(N + 4u32, b"ef", N, 100); // overlaps the first, touches the second
        assert_eq!(ranges(&a), [(2, b"cdefgh".to_vec())]);
    }

    #[test]
    fn swallows_contained_and_containing() {
        let mut a = Assembler::default();
        a.insert(N + 3u32, b"d", N, 100);
        a.insert(N + 1u32, b"bcdef", N, 100);
        a.insert(N + 2u32, b"cd", N, 100);
        assert_eq!(ranges(&a), [(1, b"bcdef".to_vec())]);
    }

    #[test]
    fn clips_old_bytes_and_window() {
        let mut a = Assembler::default();
        a.insert(SeqNum(N.0.wrapping_sub(2)), b"xxab", N, 100);
        // "xx" lie before rcv_nxt (N-2, N-1) and are dropped.
        a.insert(N + 8u32, b"0123456789", N, 10); // only 2 bytes fit
        assert_eq!(ranges(&a), [(0, b"ab".to_vec()), (8, b"01".to_vec())]);
        a.insert(N + 10u32, b"zz", N, 10); // entirely outside
        a.insert(SeqNum(N.0.wrapping_sub(9)), b"old", N, 10); // entirely old
        assert_eq!(a.buffered(), 4);
    }

    #[test]
    fn pop_front_only_at_rcv_nxt() {
        let mut a = Assembler::default();
        a.insert(N + 3u32, b"de", N, 100);
        assert_eq!(a.pop_front(N), None);
        a.insert(N, b"abc", N, 100);
        assert_eq!(a.pop_front(N), Some(b"abcde".to_vec()));
        assert!(a.is_empty());
    }
}
