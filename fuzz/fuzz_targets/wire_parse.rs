//! Every parser must reject or accept any byte string without panicking, and
//! whatever parses must re-emit to something that parses back identically.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::net::Ipv4Addr;
use ustack_wire::arp::{self, ArpRepr};
use ustack_wire::ethernet::Frame;
use ustack_wire::icmp::IcmpRepr;
use ustack_wire::ipv4::{Ipv4Repr, Packet};
use ustack_wire::tcp::TcpRepr;

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fuzz_target!(|data: &[u8]| {
    if let Ok(f) = Frame::new_checked(data) {
        let _ = (f.src(), f.dst(), f.ethertype(), f.payload().len());
    }

    if let Ok(r) = ArpRepr::parse(data) {
        let mut b = [0u8; arp::PACKET_LEN];
        r.emit(&mut b);
        assert_eq!(ArpRepr::parse(&b).unwrap(), r);
    }

    if let Ok(p) = Packet::new_checked(data) {
        let _ = (
            p.ident(),
            p.dont_frag(),
            p.frag_offset(),
            p.ttl(),
            p.payload().len(),
        );
        if let Ok(r) = Ipv4Repr::parse(&p) {
            let mut b = vec![0u8; r.total_len()];
            r.emit(&mut b);
            b[r.header_len()..].copy_from_slice(p.payload());
            assert_eq!(
                Ipv4Repr::parse(&Packet::new_checked(&b[..]).unwrap()).unwrap(),
                r
            );
        }
    }

    if let Ok(r) = IcmpRepr::parse(data) {
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b);
        let again = IcmpRepr::parse(&b).unwrap();
        // `Other` carries no body; everything else must match exactly.
        if !matches!(r, IcmpRepr::Other { .. }) {
            assert_eq!(again, r);
        }
    }

    if let Ok(r) = TcpRepr::parse(data, A, B) {
        let mut b = vec![0u8; r.buffer_len()];
        r.emit(&mut b, A, B);
        assert_eq!(TcpRepr::parse(&b, A, B).unwrap(), r);
    }
});
