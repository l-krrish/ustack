//! One test per state transition (and the interesting non-transitions).

use super::*;
use std::net::Ipv4Addr;

use crate::tcp::cc::Algorithm;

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
        sack: Default::default(),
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
    let mut t = Tcb::accept_syn(L, R, &syn, ISS, now());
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
    let mut t = Tcb::accept_syn(L, R, &syn(Some(1400), 64000), ISS, now());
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
    let mut t = Tcb::connect(L, R, ISS, now());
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
    let mut t = Tcb::connect(L, R, ISS, now());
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
    let mut t = Tcb::connect(L, R, ISS, now());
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
    let mut t = Tcb::connect(L, R, ISS, now());
    t.take_output();
    t.on_segment(&seg(IRS, Some(ISS + 5u32), Flags::SYN, &[]), now());
    assert_eq!(t.state(), State::SynSent);
    let s = one(&mut t);
    assert_eq!((s.seq, s.ack, s.flags), (ISS + 5u32, None, Flags::RST));
}

#[test]
fn syn_received_bad_ack_gets_rst() {
    let mut t = Tcb::accept_syn(L, R, &syn(None, 65535), ISS, now());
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
    let mut t = Tcb::accept_syn(L, R, &syn(None, 65535), ISS, now());
    t.take_output();
    t.on_segment(&seg(IRS + 1u32, None, Flags::RST, &[]), now());
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Reset));
}

#[test]
fn syn_received_retransmitted_syn_resends_syn_ack() {
    let mut t = Tcb::accept_syn(L, R, &syn(None, 65535), ISS, now());
    t.take_output();
    t.on_segment(&syn(None, 65535), now());
    assert_eq!(t.state(), State::SynReceived);
    let s = one(&mut t);
    assert_eq!((s.seq, s.ack, s.flags), (ISS, Some(IRS + 1u32), Flags::SYN));
}

#[test]
fn missing_peer_mss_defaults_to_536() {
    let mut t = established_with(syn(None, 65535));
    t.send(&[7u8; 600], now()).unwrap();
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
    // A single in-order segment gets a delayed ACK.
    none(&mut t);
    assert_eq!(t.poll_at(), Some(now() + DELAYED_ACK));
    t.poll(now() + DELAYED_ACK);
    let s = one(&mut t);
    assert_ack(&s, ISS + 1u32, IRS + 6u32);
    // No window scaling with this peer: 16-bit window, right edge unchanged.
    assert_eq!(s.window, u16::MAX - 5);
    let mut buf = [0u8; 16];
    assert_eq!(t.recv(&mut buf, now()), 5);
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
    let n = t.recv(&mut buf, now());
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
    assert_eq!(t.send(&[1u8; 400], now()).unwrap(), 400);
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
    t.send(b"abcdef", now()).unwrap();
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
    while t.rcv_wnd() > 0 {
        let n = (t.rcv_wnd() as usize).min(chunk.len());
        t.on_segment(
            &seg(seq, Some(ISS + 1u32), Flags::empty(), &chunk[..n]),
            now(),
        );
        seq = seq + n;
    }
    // SWS avoidance may leave the edge up to one MSS short of the buffer.
    assert!(t.recv_available() > RECV_BUF - MSS as usize);
    if let Some(d) = t.poll_at() {
        t.poll(d); // flush a delayed ACK
    }
    let last = t.take_output().pop().unwrap();
    assert_eq!((last.ack, last.window), (Some(seq), 0));

    // Data into a zero window is not accepted, just ACKed.
    t.on_segment(&seg(seq, Some(ISS + 1u32), Flags::empty(), b"x"), now());
    assert_ack(&one(&mut t), ISS + 1u32, seq);

    let mut buf = vec![0u8; 2000];
    t.recv(&mut buf, now());
    let s = one(&mut t);
    assert!(s.window >= 2000);
    assert_eq!(s.window as u32, t.rcv_wnd());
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

    t.close(now());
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
    t.close(now());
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
    t.close(now());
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
    t.close(now());
    t.take_output();
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 2u32), Flags::FIN, &[]), now());
    assert_eq!(t.state(), State::TimeWait);
    assert_ack(&one(&mut t), ISS + 2u32, IRS + 2u32);
}

#[test]
fn time_wait_reacks_retransmitted_fin_and_restarts_timer() {
    let mut t = established();
    t.close(now());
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
    t.close(now());
    t.take_output();
    t.on_segment(&seg(IRS + 2u32, None, Flags::RST, &[]), now());
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Normal));
}

#[test]
fn close_sends_fin_after_queued_data() {
    let mut t = established();
    t.send(b"abc", now()).unwrap();
    t.close(now());
    let out = t.take_output();
    assert_eq!(out.len(), 2);
    assert_eq!(
        (out[0].seq, out[0].payload.as_slice()),
        (ISS + 1u32, &b"abc"[..])
    );
    assert_eq!((out[1].seq, out[1].flags), (ISS + 4u32, Flags::FIN));
    assert_eq!(t.send(b"more", now()), Err(NotWritable));
}

#[test]
fn fin_waits_for_window_to_send_remaining_data() {
    let mut t = established_with(syn(Some(1460), 2));
    t.send(b"abcd", now()).unwrap();
    t.close(now());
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
    assert_eq!(t.recv(&mut buf, now()), 4);
    assert!(t.at_eof());
}

#[test]
fn close_in_syn_sent_just_closes() {
    let mut t = Tcb::connect(L, R, ISS, now());
    t.take_output();
    t.close(now());
    assert_eq!(t.state(), State::Closed);
    none(&mut t);
}

#[test]
fn close_in_syn_sent_with_queued_data_finishes_after_connecting() {
    let mut t = Tcb::connect(L, R, ISS, now());
    t.take_output();
    t.send(b"early", now()).unwrap();
    t.close(now());
    assert_eq!(t.state(), State::SynSent);
    none(&mut t);

    t.on_segment(&syn_ack(65535, None), now());
    let out = t.take_output();
    assert_eq!(out[0].payload, b"early");
    assert_eq!((out[1].seq, out[1].flags), (ISS + 6u32, Flags::FIN));
    assert_eq!(t.state(), State::FinWait1);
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

// ---- M3: retransmission (RFC 6298) -----------------------------------------

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Fire the next timer; returns when it was due.
fn fire(t: &mut Tcb) -> Instant {
    let d = t.poll_at().expect("a timer is armed");
    t.poll(d);
    d
}

fn syn_ack(window: u16, wscale: Option<u8>) -> TcpRepr<'static> {
    TcpRepr {
        mss: Some(1460),
        window,
        window_scale: wscale,
        ..seg(IRS, Some(ISS + 1u32), Flags::SYN, &[])
    }
}

#[test]
fn first_rtt_sample_sets_rto() {
    let mut t = Tcb::connect(L, R, ISS, now());
    t.take_output();
    assert_eq!(t.rto(), RTO_INIT);
    t.on_segment(&syn_ack(65535, None), now() + ms(100));
    // SRTT = R = 100 ms, RTTVAR = R/2 = 50 ms, RTO = SRTT + 4·RTTVAR = 300 ms.
    assert_eq!(t.srtt(), Some(ms(100)));
    assert_eq!(t.rto(), ms(300));
}

#[test]
fn later_samples_are_smoothed() {
    let mut t = Tcb::connect(L, R, ISS, now());
    t.take_output();
    let t1 = now() + ms(100);
    t.on_segment(&syn_ack(65535, None), t1);
    t.send(b"data", t1).unwrap();
    t.take_output();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 5u32), Flags::empty(), &[]),
        t1 + ms(300),
    );
    // SRTT = 7/8·100 + 1/8·300 = 125 ms; RTTVAR = 3/4·50 + 1/4·|100−300| = 87.5 ms.
    assert_eq!(t.srtt(), Some(ms(125)));
    assert_eq!(t.rto(), ms(125) + Duration::from_micros(87_500) * 4);
}

#[test]
fn rto_never_goes_below_floor() {
    let t = established(); // handshake RTT of 0
    assert_eq!(t.srtt(), Some(Duration::ZERO));
    assert_eq!(t.rto(), RTO_MIN);
}

#[test]
fn karn_retransmitted_segment_gives_no_sample() {
    let mut t = established();
    t.send(b"abc", now()).unwrap();
    t.take_output();
    assert_eq!(t.poll_at(), Some(now() + RTO_MIN));
    let d = fire(&mut t);
    let s = one(&mut t);
    assert_eq!((s.seq, s.payload.as_slice()), (ISS + 1u32, &b"abc"[..]));
    assert_eq!(t.rto(), RTO_MIN * 2, "exponential backoff");

    // The ACK could be for either transmission, so it must not be timed.
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 4u32), Flags::empty(), &[]),
        d + secs(5),
    );
    assert_eq!(t.srtt(), Some(Duration::ZERO));
    assert_eq!(t.rto(), RTO_MIN * 2, "backoff kept until a fresh sample");
    assert_eq!(t.poll_at(), None, "nothing in flight, timer stopped");
}

#[test]
fn syn_is_retransmitted_with_backoff_then_times_out() {
    let mut t = Tcb::connect(L, R, ISS, now());
    t.take_output();
    let mut last = now();
    let mut gaps = Vec::new();
    for _ in 0..MAX_SYN_RETRIES {
        let d = fire(&mut t);
        gaps.push(d - last);
        last = d;
        let s = one(&mut t);
        assert_eq!(
            (s.seq, s.flags, s.wscale),
            (ISS, Flags::SYN, Some(RCV_WSCALE))
        );
    }
    assert_eq!(gaps, [1, 2, 4, 8, 16, 32].map(secs));
    let d = fire(&mut t);
    assert_eq!(d - last, RTO_MAX, "64 s capped at 60 s");
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Timeout));
    none(&mut t);
}

#[test]
fn syn_ack_is_retransmitted_and_half_open_times_out() {
    let mut t = Tcb::accept_syn(L, R, &syn(None, 65535), ISS, now());
    t.take_output();
    for _ in 0..MAX_SYNACK_RETRIES {
        fire(&mut t);
        let s = one(&mut t);
        assert_eq!((s.seq, s.flags, s.ack), (ISS, Flags::SYN, Some(IRS + 1u32)));
    }
    fire(&mut t);
    assert_eq!(t.close_reason(), Some(CloseReason::Timeout));
}

#[test]
fn established_gives_up_after_max_retries() {
    let mut t = established();
    t.send(b"x", now()).unwrap();
    t.take_output();
    for _ in 0..MAX_RETRIES {
        fire(&mut t);
        assert_eq!(one(&mut t).payload, b"x");
    }
    fire(&mut t);
    assert_eq!(t.state(), State::Closed);
    assert_eq!(t.close_reason(), Some(CloseReason::Timeout));
}

#[test]
fn timeout_resends_only_first_segment_rest_follows_acks() {
    let mut t = established_with(syn(Some(100), 1000));
    t.send(&[5u8; 300], now()).unwrap();
    assert_eq!(t.take_output().len(), 3);

    let d = fire(&mut t);
    let s = one(&mut t);
    assert_eq!((s.seq, s.payload.len()), (ISS + 1u32, 100));

    // The peer only had the first one: the rest is resent as the ACK arrives.
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 101u32), Flags::empty(), &[]), d);
    let out: Vec<_> = t
        .take_output()
        .iter()
        .map(|s| (s.seq, s.payload.len()))
        .collect();
    assert_eq!(out, [(ISS + 101u32, 100), (ISS + 201u32, 100)]);
}

#[test]
fn ack_beyond_rewound_snd_nxt_is_accepted() {
    let mut t = established_with(syn(Some(100), 1000));
    t.send(&[5u8; 300], now()).unwrap();
    t.take_output();
    let d = fire(&mut t);
    t.take_output();
    // Only the first segment was lost; the peer had the rest buffered.
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 301u32), Flags::empty(), &[]), d);
    none(&mut t); // nothing to resend, and no "ACK of unsent data" response
    assert_eq!(t.send_queued(), 0);
    assert_eq!(t.poll_at(), None);
}

#[test]
fn pure_acks_carry_snd_max_after_a_rewind() {
    // Regression: after an RTO rewinds SND.NXT, a pure ACK stamped with
    // SND.NXT is "old" to a peer that already has that data, so the peer
    // drops it and the connection livelocks.
    let mut t = established_with(syn(Some(100), 65535));
    t.send(&[7u8; 300], now()).unwrap();
    t.take_output();
    fire(&mut t); // rewinds and resends [0, 100)
    t.take_output();
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 1u32), Flags::PSH, b"hi"), now());
    t.on_segment(&seg(IRS + 3u32, Some(ISS + 1u32), Flags::PSH, b"hi"), now());
    let ack = t.take_output().pop().unwrap();
    assert!(ack.payload.is_empty());
    assert_eq!(ack.seq, ISS + 301u32, "SND.MAX, not the rewound SND.NXT");
}

#[test]
fn fin_is_retransmitted() {
    let mut t = established();
    t.close(now());
    let fin = one(&mut t);
    fire(&mut t);
    let again = one(&mut t);
    assert_eq!((again.seq, again.flags), (fin.seq, Flags::FIN));
    assert_eq!(t.state(), State::FinWait1);
    t.on_segment(
        &seg(IRS + 1u32, Some(fin.seq + 1u32), Flags::empty(), &[]),
        now(),
    );
    assert_eq!(t.state(), State::FinWait2);
    assert_eq!(t.poll_at(), None);
}

// ---- M3: reassembly ----------------------------------------------------------

#[test]
fn out_of_order_segments_are_reassembled() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 4u32, Some(ISS + 1u32), Flags::empty(), b"def"),
        now(),
    );
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32); // immediate duplicate ACK
    assert_eq!((t.recv_available(), t.reassembly_buffered()), (0, 3));

    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), b"abc"),
        now(),
    );
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 7u32); // gap filled: ACK everything now
    let mut buf = [0u8; 8];
    let n = t.recv(&mut buf, now());
    assert_eq!(&buf[..n], b"abcdef");
    assert_eq!(t.reassembly_buffered(), 0);
}

#[test]
fn early_fin_is_applied_once_the_gap_fills() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 4u32, Some(ISS + 1u32), Flags::FIN, b"def"),
        now(),
    );
    assert_eq!(t.state(), State::Established);
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 1u32);

    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), b"abc"),
        now(),
    );
    assert_eq!(t.state(), State::CloseWait);
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 8u32); // 6 bytes + FIN
}

#[test]
fn data_beyond_the_window_is_trimmed() {
    let mut t = established();
    let edge = IRS + 1u32 + t.rcv_wnd();
    t.on_segment(
        &seg(
            SeqNum(edge.0.wrapping_sub(5)),
            Some(ISS + 1u32),
            Flags::empty(),
            &[1u8; 10],
        ),
        now(),
    );
    assert_eq!(t.reassembly_buffered(), 5);
}

// ---- M3: delayed ACK -----------------------------------------------------------

#[test]
fn every_second_segment_is_acked_at_once() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), b"aa"),
        now(),
    );
    none(&mut t);
    t.on_segment(
        &seg(IRS + 3u32, Some(ISS + 1u32), Flags::empty(), b"bb"),
        now(),
    );
    assert_ack(&one(&mut t), ISS + 1u32, IRS + 5u32);
    assert_eq!(t.poll_at(), None);
}

#[test]
fn delayed_ack_piggybacks_on_reply_data() {
    let mut t = established();
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::PSH, b"req"),
        now(),
    );
    none(&mut t);
    t.send(b"resp", now()).unwrap();
    let s = one(&mut t);
    assert_eq!(
        (s.ack, s.payload.as_slice()),
        (Some(IRS + 4u32), &b"resp"[..])
    );
    assert_eq!(
        t.poll_at(),
        Some(now() + t.rto()),
        "only the retransmission timer is left"
    );
}

// ---- M3: persist timer -----------------------------------------------------------

#[test]
fn zero_window_is_probed_with_backoff_until_it_opens() {
    let mut t = established_with(syn(Some(1460), 0));
    t.send(b"hello", now()).unwrap();
    none(&mut t); // window closed: nothing may be sent

    let d1 = fire(&mut t);
    assert_eq!(d1, now() + t.rto());
    let probe = one(&mut t);
    assert_eq!((probe.seq, probe.payload.len()), (ISS, 0)); // SND.UNA − 1
    let d2 = t.poll_at().unwrap();
    assert_eq!(d2 - d1, t.rto() * 2);

    // The peer answers the probe with an open window: data flows, probing stops.
    t.on_segment(&seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), &[]), d2);
    assert_eq!(one(&mut t).payload, b"hello");
    assert_eq!(
        t.poll_at(),
        Some(d2 + t.rto()),
        "retransmission timer, not persist"
    );
}

// ---- M3: window scaling (RFC 7323) ------------------------------------------------

#[test]
fn window_scaling_negotiated_on_passive_open() {
    let syn = TcpRepr {
        window_scale: Some(7),
        ..syn(Some(1460), 65535)
    };
    let mut t = Tcb::accept_syn(L, R, &syn, ISS, now());
    let sa = one(&mut t);
    assert_eq!((sa.wscale, sa.window), (Some(RCV_WSCALE), u16::MAX)); // SYN window unscaled

    // The peer's window field now counts in units of 2^7: 100 → 12 800 bytes.
    t.on_segment(
        &TcpRepr {
            window: 100,
            ..seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), &[])
        },
        now(),
    );
    t.send(&[0u8; 20_000], now()).unwrap();
    let out = t.take_output();
    assert_eq!(out.iter().map(|s| s.payload.len()).sum::<usize>(), 12_800);
    // Ours counts in units of 2^RCV_WSCALE: the full 1 MiB buffer is advertised.
    assert_eq!(out[0].window, (RECV_BUF >> RCV_WSCALE) as u16);
}

#[test]
fn window_scale_above_14_is_clamped() {
    // Found by fuzzing (in a debug build, as a shift overflow panic).
    let syn = TcpRepr {
        window_scale: Some(242),
        ..syn(Some(1460), 65535)
    };
    let mut t = Tcb::accept_syn(L, R, &syn, ISS, now());
    t.set_congestion_control(crate::tcp::cc::Algorithm::None);
    t.take_output();
    t.on_segment(
        &TcpRepr {
            window: 1,
            ..seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), &[])
        },
        now(),
    );
    t.send(&[0u8; 40_000], now()).unwrap();
    let sent: usize = t.take_output().iter().map(|s| s.payload.len()).sum();
    assert_eq!(sent, 1 << MAX_WSCALE, "a window of 1 means 2^14 bytes");
}

#[test]
fn no_window_scaling_unless_the_peer_offers_it() {
    let mut t = Tcb::accept_syn(L, R, &syn(Some(1460), 65535), ISS, now());
    assert_eq!(one(&mut t).wscale, None);
    t.on_segment(
        &TcpRepr {
            window: 100,
            ..seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), &[])
        },
        now(),
    );
    t.send(&[0u8; 20_000], now()).unwrap();
    assert_eq!(
        t.take_output()
            .iter()
            .map(|s| s.payload.len())
            .sum::<usize>(),
        100
    );
}

#[test]
fn active_open_uses_scale_from_syn_ack() {
    let mut t = Tcb::connect(L, R, ISS, now());
    assert_eq!(one(&mut t).wscale, Some(RCV_WSCALE));
    t.on_segment(&syn_ack(1000, Some(2)), now()); // SYN-ACK window itself is unscaled
    t.take_output();
    t.send(&[0u8; 2000], now()).unwrap();
    assert_eq!(
        t.take_output()
            .iter()
            .map(|s| s.payload.len())
            .sum::<usize>(),
        1000
    );
    t.on_segment(
        &TcpRepr {
            window: 1000,
            ..seg(IRS + 1u32, Some(ISS + 1001u32), Flags::empty(), &[])
        },
        now(),
    );
    // 1000 << 2 = 4000-byte window: the remaining 1000 bytes all go.
    assert_eq!(
        t.take_output()
            .iter()
            .map(|s| s.payload.len())
            .sum::<usize>(),
        1000
    );
}

// ---- M3: receiver silly window syndrome avoidance -----------------------------------

#[test]
fn small_reads_do_not_reopen_the_window() {
    let mut t = established();
    let mut seq = IRS + 1u32;
    let chunk = [1u8; 1460];
    while t.rcv_wnd() > 0 {
        let n = (t.rcv_wnd() as usize).min(chunk.len());
        t.on_segment(
            &seg(seq, Some(ISS + 1u32), Flags::empty(), &chunk[..n]),
            now(),
        );
        seq = seq + n;
    }
    if let Some(d) = t.poll_at() {
        t.poll(d);
    }
    t.take_output();

    let mut buf = [0u8; 700];
    t.recv(&mut buf, now());
    none(&mut t); // 700 bytes free: not worth announcing
    t.recv(&mut buf, now());
    none(&mut t); // 1400: still below one MSS
    t.recv(&mut buf, now());
    let s = one(&mut t); // 2100 ≥ MSS: window update
    assert!(s.window >= 2100);
}

// ---- M5: SACK, congestion control, fast retransmit -------------------------

use ustack_wire::tcp::Sack;

fn sack_syn(mss: u16, window: u16) -> TcpRepr<'static> {
    TcpRepr {
        sack_permitted: true,
        ..syn(Some(mss), window)
    }
}

/// SACK blocks given as byte offsets from ISS+1 (our first data byte).
fn sack_of(blocks: &[(u32, u32)]) -> Sack {
    let mut s = Sack::default();
    for &(l, r) in blocks {
        s.push(ISS + 1u32 + l, ISS + 1u32 + r);
    }
    s
}

fn ack_with(ack_off: u32, blocks: &[(u32, u32)]) -> TcpRepr<'static> {
    TcpRepr {
        sack: sack_of(blocks),
        ..seg(IRS + 1u32, Some(ISS + 1u32 + ack_off), Flags::empty(), &[])
    }
}

fn sent(out: &[Segment]) -> Vec<(u32, usize)> {
    out.iter()
        .filter(|s| !s.payload.is_empty())
        .map(|s| ((s.seq - (ISS + 1u32)) as u32, s.payload.len()))
        .collect()
}

#[test]
fn sack_is_negotiated_only_if_both_offer() {
    let mut t = Tcb::connect(L, R, ISS, now());
    assert!(one(&mut t).sack_permitted, "we always offer SACK");

    let mut t = Tcb::accept_syn(L, R, &sack_syn(1460, 65535), ISS, now());
    assert!(one(&mut t).sack_permitted && t.sack_enabled());
    let mut t = Tcb::accept_syn(L, R, &syn(Some(1460), 65535), ISS, now());
    assert!(!one(&mut t).sack_permitted && !t.sack_enabled());
}

#[test]
fn receiver_reports_sack_blocks_latest_first() {
    let mut t = established_with(sack_syn(1460, 65535));
    t.on_segment(
        &seg(IRS + 11u32, Some(ISS + 1u32), Flags::empty(), b"bbbbb"),
        now(),
    );
    let s = one(&mut t);
    assert_eq!(
        s.sack.iter().collect::<Vec<_>>(),
        [(IRS + 11u32, IRS + 16u32)]
    );
    t.on_segment(
        &seg(IRS + 21u32, Some(ISS + 1u32), Flags::empty(), b"ccccc"),
        now(),
    );
    let s = one(&mut t);
    assert_eq!(
        s.sack.iter().collect::<Vec<_>>(),
        [(IRS + 21u32, IRS + 26u32), (IRS + 11u32, IRS + 16u32)],
        "most recent block first"
    );
    // Gaps filled: no more SACK blocks.
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::empty(), &[0u8; 20]),
        now(),
    );
    let s = one(&mut t);
    assert_eq!((s.ack, s.sack.len()), (Some(IRS + 26u32), 0));
}

#[test]
fn tiny_peer_mss_is_clamped() {
    // Found by fuzzing: MSS 1 with SACK and out-of-order data made
    // `peer_mss - sack_option_len` wrap around, emitting a giant segment.
    let mut t = established_with(sack_syn(1, 65535));
    t.on_segment(
        &seg(IRS + 50u32, Some(ISS + 1u32), Flags::empty(), b"x"),
        now(),
    );
    t.take_output();
    t.send(&[0u8; 5000], now()).unwrap();
    let out = t.take_output();
    assert!(!out.is_empty());
    assert!(out.iter().all(|s| s.payload.len() <= MIN_PEER_MSS as usize));
    assert_eq!(
        out[0].payload.len(),
        MIN_PEER_MSS as usize - 12,
        "88 minus one SACK block"
    );
}

#[test]
fn sack_option_reduces_payload_room() {
    let mut t = established_with(sack_syn(1460, 65535));
    t.on_segment(
        &seg(IRS + 11u32, Some(ISS + 1u32), Flags::empty(), b"x"),
        now(),
    );
    t.take_output();
    t.send(&[0u8; 3000], now()).unwrap();
    let out = t.take_output();
    // One SACK block = 10 option bytes, padded to 12, so 1448 bytes of data.
    assert_eq!(out[0].payload.len(), 1448);
    assert_eq!(out[0].sack.len(), 1);
}

#[test]
fn congestion_window_limits_the_initial_burst() {
    let mut t = established();
    t.send(&[0u8; 100_000], now()).unwrap();
    let bytes: usize = t.take_output().iter().map(|s| s.payload.len()).sum();
    assert_eq!(bytes, 14_600, "RFC 6928 initial window of 10 segments");
    // One ACK for everything: slow start grows cwnd and more goes out.
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 14_601u32), Flags::empty(), &[]),
        now(),
    );
    assert_eq!(t.cwnd(), 14_600 + 2 * 1460, "ABC: at most 2 MSS per ACK");
    let bytes: usize = t.take_output().iter().map(|s| s.payload.len()).sum();
    assert_eq!(bytes, t.cwnd() as usize);
}

#[test]
fn three_dup_acks_trigger_fast_retransmit_then_newreno_partial_ack() {
    let mut t = established_with(syn(Some(100), 65535)); // no SACK
    t.set_congestion_control(Algorithm::Reno);
    t.send(&[7u8; 1500], now()).unwrap();
    assert_eq!(sent(&t.take_output()).len(), 10, "IW = 10 × 100");

    // Segment 0 is lost; the peer dup-ACKs every later segment.
    t.on_segment(&ack_with(0, &[]), now());
    assert_eq!(sent(&t.take_output()), [(1000, 100)], "limited transmit");
    t.on_segment(&ack_with(0, &[]), now());
    assert_eq!(sent(&t.take_output()), [(1100, 100)], "limited transmit");
    assert!(!t.in_recovery());
    t.on_segment(&ack_with(0, &[]), now());
    assert!(t.in_recovery());
    assert_eq!(t.fast_retransmits(), 1);
    assert_eq!(t.ssthresh(), 500, "half of min(FlightSize 1200, cwnd 1000)");
    assert_eq!(
        sent(&t.take_output()),
        [(0, 100)],
        "fast retransmit of the hole"
    );

    // Partial ACK: segment 1 was lost too (no SACK to say so) → resend it.
    t.on_segment(&ack_with(100, &[]), now());
    assert!(t.in_recovery());
    assert!(sent(&t.take_output()).contains(&(100, 100)));

    // Everything up to the recovery point acknowledged: recovery ends.
    t.on_segment(&ack_with(1200, &[]), now());
    assert!(!t.in_recovery());
    assert_eq!(t.cwnd(), 500, "cwnd = ssthresh after recovery");
}

#[test]
fn sack_recovery_resends_only_the_holes() {
    let mut t = established_with(sack_syn(100, 65535));
    t.send(&[7u8; 1000], now()).unwrap();
    t.take_output();
    // Segments [100,200) and [400,500) are lost.
    t.on_segment(&ack_with(100, &[(200, 400)]), now());
    assert!(!t.in_recovery(), "only 200 bytes SACKed so far");
    t.on_segment(&ack_with(100, &[(500, 1000), (200, 400)]), now());
    assert!(t.in_recovery(), "700 bytes SACKed above SND.UNA ≥ 3 MSS");
    assert_eq!(sent(&t.take_output()), [(100, 100), (400, 100)]);
    // CUBIC backs off cwnd (1100 after the first ACK's slow-start growth) × 0.7.
    assert_eq!(t.cwnd(), 770);

    t.on_segment(&ack_with(1000, &[]), now());
    assert!(!t.in_recovery());
    assert_eq!(t.send_queued(), 0);
}

#[test]
fn timeout_collapses_cwnd_to_one_segment_and_forgets_sack() {
    let mut t = established_with(sack_syn(100, 65535));
    t.send(&[7u8; 1000], now()).unwrap();
    t.take_output();
    t.on_segment(&ack_with(0, &[(500, 700)]), now()); // 200 B SACKed: no recovery yet
    assert!(!t.in_recovery());
    t.take_output();
    fire(&mut t);
    assert_eq!(t.cwnd(), 100);
    assert!(!t.in_recovery());
    assert_eq!(sent(&t.take_output()), [(0, 100)]);
}

#[test]
fn window_updates_and_data_are_not_dup_acks() {
    let mut t = established_with(syn(Some(100), 65535));
    t.send(&[7u8; 500], now()).unwrap();
    t.take_output();
    for w in [60000u16, 50000, 40000] {
        t.on_segment(
            &TcpRepr {
                window: w,
                ..ack_with(0, &[])
            },
            now(),
        );
    }
    t.on_segment(
        &seg(IRS + 1u32, Some(ISS + 1u32), Flags::PSH, b"data"),
        now(),
    );
    assert!(
        !t.in_recovery(),
        "window changes and data-carrying ACKs don't count"
    );
}

#[test]
fn acks_to_invalid_empty_segments_are_rate_limited() {
    // Found by the property tests: two endpoints that each find the other's
    // pure ACKs out of window would otherwise ACK each other forever.
    let mut t = established();
    t.take_output();
    let far = IRS + 1u32 + 2_000_000u32; // beyond the receive window
    let ack = Some(ISS + 1u32);
    t.on_segment(&seg(far, ack, Flags::empty(), b""), now());
    assert_eq!(
        t.take_output().len(),
        1,
        "first invalid segment is answered"
    );
    t.on_segment(
        &seg(far, ack, Flags::empty(), b""),
        now() + Duration::from_millis(100),
    );
    assert!(t.take_output().is_empty(), "second within 500 ms is not");
    // Data is always answered: it cannot be part of an ACK loop.
    t.on_segment(
        &seg(far, ack, Flags::empty(), b"x"),
        now() + Duration::from_millis(200),
    );
    assert_eq!(t.take_output().len(), 1);
    t.on_segment(
        &seg(far, ack, Flags::empty(), b""),
        now() + INVALID_ACK_INTERVAL,
    );
    assert_eq!(
        t.take_output().len(),
        1,
        "answered again after the interval"
    );
}

#[test]
fn copy_out_matches_byte_iteration_across_the_ring_seam() {
    // Build deques whose contents wrap around their buffer.
    for front in 0..20 {
        let mut d: VecDeque<u8> = VecDeque::with_capacity(16);
        d.extend(0..16u8);
        d.drain(..front.min(16));
        d.extend(100..100 + front as u8);
        for off in 0..=d.len() {
            for n in 0..=d.len() - off {
                let mut got = vec![0u8; n];
                super::copy_out(&d, off, &mut got);
                let want: Vec<u8> = d.range(off..off + n).copied().collect();
                assert_eq!(got, want, "front={front} off={off} n={n}");
                assert_eq!(super::slice_of(&d, off, n), want);
            }
        }
    }
}
