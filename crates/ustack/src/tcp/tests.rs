//! One test per state transition (and the interesting non-transitions).

use super::*;
use std::net::Ipv4Addr;

const L: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 80);
const R: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 40000);
const ISS: SeqNum = SeqNum(1000);
const IRS: SeqNum = SeqNum(5000);

fn now() -> Instant {
    use std::sync::OnceLock;
    static T: OnceLock<Instant> = OnceLock::new();
    *T.get_or_init(Instant::now)
}

fn seg(seq: SeqNum, ack: Option<SeqNum>, flags: Flags, payload: &[u8]) -> TcpRepr<'_> {
    TcpRepr {
        src_port: R.port(),
        dst_port: L.port(),
        seq,
        ack,
        flags,
        window: 65535,
        mss: None,
        window_scale: None,
        sack_permitted: false,
        payload,
    }
}

fn syn(mss: Option<u16>, window: u16) -> TcpRepr<'static> {
    TcpRepr {
        mss,
        window,
        ..seg(IRS, None, Flags::SYN, &[])
    }
}

fn one(t: &mut Tcb) -> Segment {
    let mut out = t.take_output();
    assert_eq!(out.len(), 1, "expected exactly one segment, got {out:?}");
    out.pop().unwrap()
}

fn none(t: &mut Tcb) {
    let out = t.take_output();
    assert!(out.is_empty(), "expected no output, got {out:?}");
}

fn assert_ack(s: &Segment, seq: SeqNum, ack: SeqNum) {
    assert_eq!(
        (s.seq, s.ack, s.flags),
        (seq, Some(ack), Flags::empty()),
        "{s:?}"
    );
    assert!(s.payload.is_empty());
}

/// Passive side in ESTABLISHED. Peer's next seq is IRS+1, ours ISS+1.
fn established() -> Tcb {
    established_with(syn(Some(1460), 65535))
}

fn established_with(syn: TcpRepr) -> Tcb {
    let mut t = Tcb::accept_syn(L, R, &syn, ISS);
    t.take_output();
    t.on_segment(
        &TcpRepr {
            window: syn.window,
            ..seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), &[])
        },
        now(),
    );
    assert_eq!(t.state(), State::Established);
    none(&mut t);
    t
}

// ---- opening -----------------------------------------------------------

#[test]
fn passive_open_listen_to_syn_received_to_established() {
    let mut t = Tcb::accept_syn(L, R, &syn(Some(1400), 64000), ISS);
    assert_eq!(t.state(), State::SynReceived);
    let s = one(&mut t);
    assert_eq!(
        (s.seq, s.ack, s.flags, s.mss),
        (ISS, Some(IRS + 1u32), Flags::SYN, Some(MSS))
    );

    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), &[]),
        now(),
    );
    assert_eq!(t.state(), State::Established);
    none(&mut t);
}

#[test]
fn active_open_closed_to_syn_sent_to_established() {
    let mut t = Tcb::connect(L, R, ISS);
    assert_eq!(t.state(), State::SynSent);
    let s = one(&mut t);
    assert_eq!(
        (s.seq, s.ack, s.flags, s.mss),
        (ISS, None, Flags::SYN, Some(MSS))
    );

    t.on_segment(
        &TcpRepr {
            mss: Some(1460),
            ..seg(IRS, Some(ISS + 1u32), Flags::SYN, &[])
        },
        now(),
    );
    assert_eq!(t.state(), State::Established);
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32);
}

#[test]
fn simultaneous_open_syn_sent_to_syn_received_to_established() {
    let mut t = Tcb::connect(L, R, ISS);
    t.take_output();
    t.on_segment(&seg(IRS, None, Flags::SYN, &[]), now());
    assert_eq!(t.state(), State::SynReceived);
    let s = one(&mut t);
    assert_eq!((s.seq, s.ack, s.flags), (ISS, Some(IRS + 1u32), Flags::SYN));

    // The peer's own SYN-ACK (same SYN seq) acknowledges our SYN.
    t.on_segment(&seg(IRS, Some(ISS + 1u32), Flags::SYN, &[]), now());
    assert_eq!(t.state(), State::Established);
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32);
}

#[test]
fn syn_sent_rst_ack_means_refused() {
    let mut t = Tcb::connect(L, R, ISS);
    t.take_output();
    // A RST without an ACK of our SYN is not believed.
    t.on_segment(&seg(SeqNum(0), None, Flags::RST, &[]), now());
    assert_eq!(t.state(), State::SynSent);
    t.on_segment(&seg(SeqNum(0), Some(ISS + 1u32), Flags::RST, &[]), now());
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Refused));
    none(&mut t);
}

#[test]
fn syn_sent_bad_ack_gets_rst() {
    let mut t = Tcb::connect(L, R, ISS);
    t.take_output();
    t.on_segment(&seg(IRS, Some(ISS + 5u32), Flags::SYN, &[]), now());
    assert_eq!(t.state(), State::SynSent);
    let s = one(&mut t);
    assert_eq!((s.seq, s.ack, s.flags), (ISS + 5u32, None, Flags::RST));
}

#[test]
fn syn_received_bad_ack_gets_rst() {
    let mut t = Tcb::accept_syn(L, R, &syn(None, 65535), ISS);
    t.take_output();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 7u32), Flags::empty(), &[]),
        now(),
    );
    assert_eq!(t.state(), State::SynReceived);
    let s = one(&mut t);
    assert_eq!((s.seq, s.flags), (ISS + 7u32, Flags::RST));
}

#[test]
fn syn_received_rst_closes() {
    let mut t = Tcb::accept_syn(L, R, &syn(None, 65535), ISS);
    t.take_output();
    t.on_segment(&seg(IRS + 1u32, None, Flags::RST, &[]), now());
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Reset));
}

#[test]
fn syn_received_retransmitted_syn_resends_syn_ack() {
    let mut t = Tcb::accept_syn(L, R, &syn(None, 65535), ISS);
    t.take_output();
    t.on_segment(&syn(None, 65535), now());
    assert_eq!(t.state(), State::SynReceived);
    let s = one(&mut t);
    assert_eq!((s.seq, s.ack, s.flags), (ISS, Some(IRS + 1u32), Flags::SYN));
}

#[test]
fn missing_peer_mss_defaults_to_536() {
    let mut t = established_with(syn(None, 65535));
    t.send(&[7u8; 600]).unwrap();
    let out = t.take_output();
    assert_eq!(
        out.iter().map(|s| s.payload.len()).collect::<Vec<_>>(),
        [536, 64]
    );
}

// ---- data ----------------------------------------------------------------

#[test]
fn in_order_data_is_delivered_and_acked() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::PSH, b"hello"),
        now(),
    );
    let s = one(&mut t);
    assert_ack(&s, ISS + 1u32, IRS + 6u32);
    assert_eq!(s.window, (RECV_BUF - 5) as u16);
    let mut buf = [0u8; 16];
    assert_eq!(t.recv(&mut buf), 5);
    assert_eq!(&buf[..5], b"hello");
}

#[test]
fn out_of_order_data_is_dropped_with_dup_ack() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 10u32, Some(ISS + 1u32), Flags::empty(), b"later"),
        now(),
    );
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32);
    assert_eq!(t.recv_available(), 0);
}

#[test]
fn overlapping_data_delivers_only_new_bytes() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), b"abc"),
        now(),
    );
    t.take_output();
    // Retransmission of "abc" plus new "de".
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), b"abcde"),
        now(),
    );
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 6u32);
    let mut buf = [0u8; 8];
    let n = t.recv(&mut buf);
    assert_eq!(&buf[..n], b"abcde");
}

#[test]
fn old_duplicate_is_acked_not_redelivered() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), b"abc"),
        now(),
    );
    t.take_output();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), b"abc"),
        now(),
    );
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 4u32);
    assert_eq!(t.recv_available(), 3);
}

#[test]
fn send_respects_peer_mss_and_window() {
    let mut t = established_with(syn(Some(100), 250));
    assert_eq!(t.send(&[1u8; 400]).unwrap(), 400);
    let out = t.take_output();
    assert_eq!(
        out.iter().map(|s| s.payload.len()).collect::<Vec<_>>(),
        [100, 100, 50]
    );
    assert_eq!(out[0].seq, ISS + 1u32);
    assert_eq!(out[2].seq, ISS + 201u32);
    assert!(!out[2].flags.contains(Flags::PSH)); // more data is waiting

    // Peer acks 250 bytes and keeps a 250-byte window: the rest goes.
    t.on_segment(
        &TcpRepr {
            window: 250,
            ..seg(IRS + 1u32, Some(ISS + 251u32), Flags::empty(), &[])
        },
        now(),
    );
    let out = t.take_output();
    assert_eq!(
        out.iter().map(|s| s.payload.len()).collect::<Vec<_>>(),
        [100, 50]
    );
    assert!(out[1].flags.contains(Flags::PSH));
    assert_eq!(t.send_queued(), 150);
}

#[test]
fn ack_of_data_frees_send_buffer() {
    let mut t = established();
    t.send(b"abcdef").unwrap();
    t.take_output();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 4u32), Flags::empty(), &[]),
        now(),
    );
    assert_eq!(t.send_queued(), 3);
    none(&mut t); // pure ACKs are not answered
}

#[test]
fn zero_window_then_recv_sends_window_update() {
    let mut t = established();
    let mut seq = IRS + 1u32;
    let chunk = [9u8; 1460];
    while t.recv_available() < RECV_BUF {
        let n = chunk.len().min(RECV_BUF - t.recv_available());
        t.on_segment(
            &seg(seq, Some(ISS + 1u32), Flags::empty(), &chunk[..n]),
            now(),
        );
        seq = seq + n;
    }
    let last = t.take_output().pop().unwrap();
    assert_eq!(last.window, 0);

    // Data into a zero window is not accepted, just ACKed.
    t.on_segment(&seg(seq, Some(ISS + 1u32), Flags::empty(), b"x"), now());
    assert_ack(&one(&mut t), ISS + 1u32, seq);

    let mut buf = vec![0u8; 2000];
    t.recv(&mut buf);
    let s = one(&mut t);
    assert_eq!(s.window, 2000);
}

// ---- RST / SYN / bad segments in synchronized states -----------------------

#[test]
fn exact_rst_resets_established() {
    let mut t = established();
    t.on_segment(&seg(IRS + 1u32, None, Flags::RST, &[]), now());
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Reset));
    none(&mut t);
}

#[test]
fn in_window_inexact_rst_gets_challenge_ack() {
    let mut t = established();
    t.on_segment(&seg(IRS + 100u32, None, Flags::RST, &[]), now());
    assert_eq!(t.state(), State::Established);
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32);
}

#[test]
fn out_of_window_rst_is_ignored_silently() {
    let mut t = established();
    t.on_segment(&seg(IRS + 200_000u32, None, Flags::RST, &[]), now());
    assert_eq!(t.state(), State::Established);
    none(&mut t);
}

#[test]
fn syn_in_established_gets_challenge_ack() {
    let mut t = established();
    t.on_segment(&seg(IRS + 50u32, None, Flags::SYN, &[]), now());
    assert_eq!(t.state(), State::Established);
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32);
}

#[test]
fn unacceptable_sequence_gets_ack() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 100_000u32, Some(ISS + 1u32), Flags::empty(), b"zz"),
        now(),
    );
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32);
}

#[test]
fn ack_of_unsent_data_gets_ack_and_is_ignored() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 99u32), Flags::empty(), b"no"),
        now(),
    );
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32);
    assert_eq!(t.recv_available(), 0);
}

#[test]
fn segment_without_ack_is_dropped() {
    let mut t = established();
    t.on_segment(&seg(IRS + 1u32, None, Flags::empty(), b"data"), now());
    none(&mut t);
    assert_eq!(t.recv_available(), 0);
}

// ---- closing ---------------------------------------------------------------

#[test]
fn passive_close_established_close_wait_last_ack_closed() {
    let mut t = established();
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 1u32), Flags::FIN, &[]), now());
    assert_eq!(t.state(), State::CloseWait);
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 2u32);
    assert!(t.at_eof());

    t.close();
    assert_eq!(t.state(), State::LastAck);
    let s = one(&mut t);
    assert_eq!(
        (s.seq, s.ack, s.flags),
        (ISS + 1u32, Some(IRS + 2u32), Flags::FIN)
    );

    t.on_segment(
        &seg(IRS + 2u32, Some(ISS + 2u32), Flags::empty(), &[]),
        now(),
    );
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Normal));
}

#[test]
fn active_close_fin_wait_1_fin_wait_2_time_wait_closed() {
    let mut t = established();
    t.close();
    assert_eq!(t.state(), State::FinWait1);
    let s = one(&mut t);
    assert_eq!((s.seq, s.flags), (ISS + 1u32, Flags::FIN));

    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 2u32), Flags::empty(), &[]),
        now(),
    );
    assert_eq!(t.state(), State::FinWait2);
    none(&mut t);

    // Still receiving in FIN-WAIT-2 (half-close).
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 2u32), Flags::FIN, b"bye"),
        now(),
    );
    assert_eq!(t.state(), State::TimeWait);
    assert_ack(&one(&mut t), ISS + 2u32, IRS + 5u32);
    assert_eq!(t.recv_available(), 3);

    let deadline = t.poll_at().unwrap();
    assert_eq!(deadline, now() + TIME_WAIT);
    t.poll(deadline - Duration::from_millis(1));
    assert_eq!(t.state(), State::TimeWait);
    t.poll(deadline);
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Normal));
}

#[test]
fn simultaneous_close_fin_wait_1_closing_time_wait() {
    let mut t = established();
    t.close();
    t.take_output();
    // Peer's FIN crosses ours: it does not ack our FIN.
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 1u32), Flags::FIN, &[]), now());
    assert_eq!(t.state(), State::Closing);
    assert_ack(&one(&mut t), ISS + 2u32, IRS + 2u32);

    t.on_segment(
        &seg(IRS + 2u32, Some(ISS + 2u32), Flags::empty(), &[]),
        now(),
    );
    assert_eq!(t.state(), State::TimeWait);
}

#[test]
fn fin_wait_1_fin_ack_goes_straight_to_time_wait() {
    let mut t = established();
    t.close();
    t.take_output();
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 2u32), Flags::FIN, &[]), now());
    assert_eq!(t.state(), State::TimeWait);
    assert_ack(&one(&mut t), ISS + 2u32, IRS + 2u32);
}

#[test]
fn time_wait_reacks_retransmitted_fin_and_restarts_timer() {
    let mut t = established();
    t.close();
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 2u32), Flags::FIN, &[]), now());
    t.take_output();

    let later = now() + Duration::from_secs(10);
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 2u32), Flags::FIN, &[]), later);
    assert_eq!(t.state(), State::TimeWait);
    assert_ack(&one(&mut t), ISS + 2u32, IRS + 2u32);
    assert_eq!(t.poll_at(), Some(later + TIME_WAIT));
}

#[test]
fn last_ack_rst_closes() {
    let mut t = established();
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 1u32), Flags::FIN, &[]), now());
    t.close();
    t.take_output();
    t.on_segment(&seg(IRS + 2u32, None, Flags::RST, &[]), now());
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Normal));
}

#[test]
fn close_sends_fin_after_queued_data() {
    let mut t = established();
    t.send(b"abc").unwrap();
    t.close();
    let out = t.take_output();
    assert_eq!(out.len(), 2);
    assert_eq!(
        (out[0].seq, out[0].payload.as_slice()),
        (ISS + 1u32, &b"abc"[..])
    );
    assert_eq!((out[1].seq, out[1].flags), (ISS + 4u32, Flags::FIN));
    assert_eq!(t.send(b"more"), Err(NotWritable));
}

#[test]
fn fin_waits_for_window_to_send_remaining_data() {
    let mut t = established_with(syn(Some(1460), 2));
    t.send(b"abcd").unwrap();
    t.close();
    let out = t.take_output();
    assert_eq!(out.len(), 1); // "ab"; no FIN yet
    assert_eq!(t.state(), State::Established);

    t.on_segment(
        &TcpRepr {
            window: 10,
            ..seg(IRS + 1u32, Some(ISS + 3u32), Flags::empty(), &[])
        },
        now(),
    );
    let out = t.take_output();
    assert_eq!(out[0].payload, b"cd");
    assert_eq!(out[1].flags, Flags::FIN);
    assert_eq!(t.state(), State::FinWait1);
}

#[test]
fn data_and_fin_in_one_segment() {
    let mut t = established();
    t.on_segment(
        &seg(
            IRS + 1u32,
            Some(ISS + 1u32),
            Flags::FIN | Flags::PSH,
            b"last",
        ),
        now(),
    );
    assert_eq!(t.state(), State::CloseWait);
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 6u32);
    assert!(!t.at_eof());
    let mut buf = [0u8; 8];
    assert_eq!(t.recv(&mut buf), 4);
    assert!(t.at_eof());
}

#[test]
fn close_in_syn_sent_just_closes() {
    let mut t = Tcb::connect(L, R, ISS);
    t.take_output();
    t.close();
    assert_eq!(t.state(), State::Closed);
    none(&mut t);
}

#[test]
fn abort_sends_rst() {
    let mut t = established();
    t.abort();
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Aborted));
    let s = one(&mut t);
    assert_eq!((s.seq, s.flags, s.ack), (ISS + 1u32, Flags::RST, None));
}

// ---- ISN -------------------------------------------------------------------

#[test]
fn isn_depends_on_tuple_and_advances_with_time() {
    let mut g = IsnGenerator::default();
    let t0 = now();
    let a = g.isn(L, R, t0);
    let b = g.isn(L, SocketAddrV4::new(*R.ip(), R.port() + 1), t0);
    assert_ne!(a, b);
    // M ticks every 4 µs: one second later the ISN advanced by 250_000.
    let a2 = g.isn(L, R, t0 + Duration::from_secs(1));
    assert_eq!(a2 - a, 250_000);
}
