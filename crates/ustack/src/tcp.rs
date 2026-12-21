//! TCP connection state machine (RFC 9293), sans-IO.
//!
//! A [`Tcb`] (transmission control block) is one connection. It consumes
//! parsed segments plus the current time and produces [`Segment`]s for the
//! interface to wrap in IPv4 and send. Timers are exposed through
//! [`Tcb::poll_at`] / [`Tcb::poll`]. It knows nothing about IP, ARP or I/O.
//!
//! Implemented: connection management in all 11 states (M2); retransmission
//! with RFC 6298 RTO estimation, Karn's algorithm and backoff; out-of-order
//! reassembly; zero-window probing; delayed ACKs; receiver SWS avoidance;
//! RFC 7323 window scaling (M3); congestion control (Reno, CUBIC), SACK
//! (RFC 2018) and SACK-based loss recovery (RFC 6675-style, NewReno
//! partial ACKs without SACK), limited transmit (M5).

use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

use ustack_wire::tcp::{Flags, Sack, SeqNum, TcpRepr};

use assembler::Assembler;
use cc::{Algorithm, Cc};

/// MSS we advertise: 1500-byte MTU minus 20 (IPv4) and 20 (TCP).
pub const MSS: u16 = 1460;
/// Peer MSS assumed when the SYN carries no MSS option (RFC 9293 §3.7.1).
pub const DEFAULT_PEER_MSS: u16 = 536;
/// Smallest peer MSS we accept (Linux `TCP_MIN_MSS`). A tiny advertised MSS
/// would otherwise turn every byte into a segment, a cheap way to make us
/// flood the network or wrap our size arithmetic.
pub const MIN_PEER_MSS: u16 = 88;
/// Largest window-scale shift (RFC 7323 §2.3); larger offers are clamped.
pub const MAX_WSCALE: u8 = 14;
/// Minimum gap between ACKs sent in answer to invalid zero-length segments
/// (Linux `tcp_invalid_ratelimit`).
pub const INVALID_ACK_INTERVAL: Duration = Duration::from_millis(500);
/// Receive buffer (and so the largest window we advertise).
pub const RECV_BUF: usize = 1 << 20;
/// Our window scale shift: the smallest that fits `RECV_BUF` in 16 bits.
pub const RCV_WSCALE: u8 = 5;
/// Send buffer size.
pub const SEND_BUF: usize = 1 << 20;
/// TIME-WAIT duration, 2 × MSL. Linux uses a fixed 60 s.
pub const TIME_WAIT: Duration = Duration::from_secs(60);

/// RFC 6298 §2.1 initial RTO.
pub const RTO_INIT: Duration = Duration::from_secs(1);
/// Lower bound on the RTO. RFC 6298 says 1 s; Linux uses 200 ms, as do we.
pub const RTO_MIN: Duration = Duration::from_millis(200);
/// Upper bound on the RTO (and on persist-probe backoff).
pub const RTO_MAX: Duration = Duration::from_secs(60);
/// Clock granularity term `G` in the RTO formula.
const CLOCK_G: Duration = Duration::from_millis(1);
/// Retransmissions before giving up on an established connection (Linux `tcp_retries2`).
pub const MAX_RETRIES: u32 = 15;
/// SYN retransmissions before giving up on an active open (Linux `tcp_syn_retries`).
pub const MAX_SYN_RETRIES: u32 = 6;
/// SYN-ACK retransmissions before dropping a half-open connection (Linux `tcp_synack_retries`).
pub const MAX_SYNACK_RETRIES: u32 = 5;
/// Longest we hold back an ACK (RFC 9293 §3.8.6.3 allows up to 500 ms; Linux ~40 ms).
pub const DELAYED_ACK: Duration = Duration::from_millis(40);
/// Duplicate ACKs (or MSS-worth of SACKed data) that signal a loss (RFC 5681/6675).
pub const DUP_THRESH: u32 = 3;

/// The 11 connection states of RFC 9293 §3.3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

/// Why a connection reached `Closed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Orderly close, or closed locally before connecting.
    Normal,
    /// Peer sent a valid RST on an established connection.
    Reset,
    /// Active open was answered with RST (connection refused).
    Refused,
    /// We aborted it (sent RST).
    Aborted,
    /// The peer stopped acknowledging: retransmissions exhausted.
    Timeout,
}

/// An outgoing segment, addressed by the owning [`Tcb`]'s endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub seq: SeqNum,
    pub ack: Option<SeqNum>,
    pub flags: Flags,
    pub window: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub sack_permitted: bool,
    pub sack: Sack,
    pub payload: Vec<u8>,
}

impl Segment {
    pub fn repr(&self, src_port: u16, dst_port: u16) -> TcpRepr<'_> {
        TcpRepr {
            src_port,
            dst_port,
            seq: self.seq,
            ack: self.ack,
            flags: self.flags,
            window: self.window,
            mss: self.mss,
            window_scale: self.wscale,
            sack_permitted: self.sack_permitted,
            sack: self.sack,
            payload: &self.payload,
        }
    }

    /// Sequence space this segment occupies.
    pub fn len(&self) -> u32 {
        self.payload.len() as u32
            + self.flags.contains(Flags::SYN) as u32
            + self.flags.contains(Flags::FIN) as u32
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// RFC 6528 initial sequence numbers: `ISN = M + F(4-tuple, secret)`, where
/// `M` ticks every 4 µs and `F` is a keyed PRF (SipHash with a random key,
/// via std's `RandomState`). Predictable ISNs enable blind spoofing attacks.
#[derive(Debug, Default)]
pub struct IsnGenerator {
    key: std::collections::hash_map::RandomState,
    epoch: Option<Instant>,
}

impl IsnGenerator {
    pub fn isn(&mut self, local: SocketAddrV4, remote: SocketAddrV4, now: Instant) -> SeqNum {
        let epoch = *self.epoch.get_or_insert(now);
        let m = (now.saturating_duration_since(epoch).as_micros() / 4) as u32;
        let f = self.key.hash_one((local, remote)) as u32;
        SeqNum(m.wrapping_add(f))
    }
}

/// Error returned when the connection can no longer accept data to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotWritable;

#[derive(Debug)]
pub struct Tcb {
    local: SocketAddrV4,
    remote: SocketAddrV4,
    state: State,
    close_reason: Option<CloseReason>,
    /// True if created by a listener (affects what RST in SYN-RECEIVED means).
    passive: bool,

    // ---- send sequence space (RFC 9293 §3.3.1) ----
    iss: SeqNum,
    snd_una: SeqNum,
    /// Next sequence number to send. Rewound to `snd_una` on timeout.
    snd_nxt: SeqNum,
    /// Highest sequence number ever sent (BSD's `snd_max`). ACKs up to here
    /// are valid even after `snd_nxt` was rewound.
    snd_max: SeqNum,
    /// Peer's window in bytes (already scaled).
    snd_wnd: u32,
    snd_wl1: SeqNum,
    snd_wl2: SeqNum,
    peer_mss: u16,

    // ---- congestion control and loss recovery (M5) ----
    cc: Cc,
    /// Both SYNs carried SACK-permitted.
    sack_ok: bool,
    /// Ranges above `snd_una` the peer reported holding (sorted, merged).
    scoreboard: Vec<(SeqNum, SeqNum)>,
    dupacks: u32,
    /// In fast recovery until `snd_una` reaches this (RFC 6582 "recover").
    recover: Option<SeqNum>,
    /// Next sequence number to consider for hole retransmission in recovery.
    rtx_next: SeqNum,
    /// Unsacked data below this is presumed lost during recovery.
    lost_end: SeqNum,
    /// After an RTO: no fast recovery until SND.UNA passes this (the highest
    /// sequence sent at the timeout), or one RTO would trigger a burst of
    /// spurious recoveries from stale duplicate ACKs (RFC 6582 §3.2).
    rto_recover: Option<SeqNum>,

    /// Times fast recovery was entered.
    fast_retransmits: u32,
    /// Retransmission timeouts that fired.
    timeouts: u32,
    /// Resend the first hole on the next transmit even if `pipe` ≥ cwnd
    /// (entering recovery, RFC 5681 §3.2; NewReno partial ACK, RFC 6582 §3.2).
    force_rtx: bool,
    /// Receiver: start of the latest out-of-order segment (reported first in SACK).
    last_ooo: Option<SeqNum>,

    // ---- receive sequence space ----
    irs: SeqNum,
    rcv_nxt: SeqNum,
    /// Right edge of the window we last advertised. Only moves forward.
    rcv_adv: SeqNum,

    // ---- window scaling (RFC 7323) ----
    /// Both SYNs carried the option.
    ws_enabled: bool,
    /// Shift to apply to the peer's window field.
    snd_wscale: u8,

    // ---- buffers ----
    /// Data from `snd_una` onward: sent-but-unacked, then unsent.
    send_buf: VecDeque<u8>,
    recv_buf: VecDeque<u8>,
    ooo: Assembler,
    /// Sequence number of a FIN seen before all data preceding it arrived.
    peer_fin_seq: Option<SeqNum>,

    // ---- close ----
    /// The application has closed its sending side.
    fin_queued: bool,
    /// Sequence number our FIN occupies, once first sent.
    fin_seq: Option<SeqNum>,
    /// The peer's FIN has been received (no more data will arrive).
    peer_fin: bool,

    // ---- ACK policy ----
    /// Send an ACK on the next transmit, no matter what.
    ack_now: bool,
    /// Last time we answered an invalid zero-length segment (rate limit).
    last_invalid_ack: Option<Instant>,
    /// A delayed ACK is owed by this time.
    ack_deadline: Option<Instant>,
    /// In-order data segments received since we last sent an ACK.
    segs_since_ack: u32,

    // ---- retransmission (RFC 6298) ----
    rto: Duration,
    srtt: Option<Duration>,
    rttvar: Duration,
    /// Timing one segment: (sequence number whose ACK ends the sample, send time).
    rtt_probe: Option<(SeqNum, Instant)>,
    rtx_deadline: Option<Instant>,
    /// Consecutive timeouts without progress.
    rtx_count: u32,

    // ---- persist timer (zero-window probing) ----
    persist_deadline: Option<Instant>,
    persist_backoff: u32,

    time_wait_until: Option<Instant>,

    out: Vec<Segment>,
}

impl Tcb {
    fn new(
        local: SocketAddrV4,
        remote: SocketAddrV4,
        iss: SeqNum,
        state: State,
        passive: bool,
    ) -> Tcb {
        Tcb {
            local,
            remote,
            state,
            close_reason: None,
            passive,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            snd_wnd: 0,
            snd_wl1: SeqNum(0),
            snd_wl2: SeqNum(0),
            peer_mss: DEFAULT_PEER_MSS,
            cc: Cc::new(Algorithm::default(), DEFAULT_PEER_MSS),
            sack_ok: false,
            scoreboard: Vec::new(),
            dupacks: 0,
            recover: None,
            rtx_next: iss,
            lost_end: iss,
            rto_recover: None,

            fast_retransmits: 0,
            timeouts: 0,
            force_rtx: false,
            last_ooo: None,
            irs: SeqNum(0),
            rcv_nxt: SeqNum(0),
            rcv_adv: SeqNum(0),
            ws_enabled: false,
            snd_wscale: 0,
            send_buf: VecDeque::new(),
            recv_buf: VecDeque::new(),
            ooo: Assembler::default(),
            peer_fin_seq: None,
            fin_queued: false,
            fin_seq: None,
            peer_fin: false,
            ack_now: false,
            last_invalid_ack: None,
            ack_deadline: None,
            segs_since_ack: 0,
            rto: RTO_INIT,
            srtt: None,
            rttvar: Duration::ZERO,
            rtt_probe: None,
            rtx_deadline: None,
            rtx_count: 0,
            persist_deadline: None,
            persist_backoff: 0,
            time_wait_until: None,
            out: Vec::new(),
        }
    }

    /// Active open: emit a SYN (offering MSS and window scaling), enter SYN-SENT.
    pub fn connect(local: SocketAddrV4, remote: SocketAddrV4, iss: SeqNum, now: Instant) -> Tcb {
        let mut t = Tcb::new(local, remote, iss, State::SynSent, false);
        t.send_syn(now);
        t
    }

    /// Passive open: a listener received `syn`. Emit SYN-ACK, enter SYN-RECEIVED.
    pub fn accept_syn(
        local: SocketAddrV4,
        remote: SocketAddrV4,
        syn: &TcpRepr,
        iss: SeqNum,
        now: Instant,
    ) -> Tcb {
        let mut t = Tcb::new(local, remote, iss, State::SynReceived, true);
        t.learn_peer_syn(syn);
        t.snd_wnd = syn.window as u32; // SYN windows are never scaled
        t.send_syn(now);
        t
    }

    // ---- accessors -------------------------------------------------------

    pub fn state(&self) -> State {
        self.state
    }
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.close_reason
    }
    pub fn local(&self) -> SocketAddrV4 {
        self.local
    }
    pub fn remote(&self) -> SocketAddrV4 {
        self.remote
    }
    pub fn recv_available(&self) -> usize {
        self.recv_buf.len()
    }
    /// The peer closed its side and every byte it sent has been read.
    pub fn at_eof(&self) -> bool {
        self.peer_fin && self.recv_buf.is_empty()
    }
    pub fn send_capacity(&self) -> usize {
        SEND_BUF - self.send_buf.len()
    }
    /// Bytes handed to `send` that the peer has not acknowledged yet.
    pub fn send_queued(&self) -> usize {
        self.send_buf.len()
    }
    /// Current retransmission timeout.
    pub fn rto(&self) -> Duration {
        self.rto
    }
    /// Smoothed RTT, once at least one sample was taken.
    pub fn srtt(&self) -> Option<Duration> {
        self.srtt
    }
    /// Check the TCB's internal invariants (used by fuzzing and property
    /// tests). Returns a description of the first violation.
    #[doc(hidden)]
    pub fn check_invariants(&self) -> Result<(), String> {
        let err = |m: String| {
            Err(format!(
                "{m} in {:?} (una={} nxt={} max={})",
                self.state, self.snd_una.0, self.snd_nxt.0, self.snd_max.0
            ))
        };
        if self.state == State::Closed {
            if self.rtx_deadline.is_some()
                || self.persist_deadline.is_some()
                || self.time_wait_until.is_some()
                || self.ack_deadline.is_some()
            {
                return err("timer armed while CLOSED".into());
            }
            return Ok(());
        }
        if !(self.snd_una <= self.snd_nxt && self.snd_nxt <= self.snd_max) {
            return err("send sequence out of order".into());
        }
        let in_flight = self.snd_max.diff(self.snd_una) as usize;
        if in_flight > self.send_buf.len() + 2 {
            return err(format!(
                "{in_flight} bytes in flight but only {} buffered",
                self.send_buf.len()
            ));
        }
        if self.send_buf.len() > SEND_BUF || self.recv_buf.len() > RECV_BUF {
            return err("buffer over capacity".into());
        }
        if let Some(f) = self.fin_seq
            && !self.fin_acked()
            && self.snd_una + self.send_buf.len() != f
        {
            return err(format!(
                "FIN at {} but data ends at {}",
                f.0,
                (self.snd_una + self.send_buf.len()).0
            ));
        }
        if self.is_synchronized() {
            let free = (RECV_BUF - self.recv_buf.len()) as i32;
            if self.rcv_adv.diff(self.rcv_nxt) > free {
                return err("advertised window exceeds free buffer".into());
            }
        }
        let mut prev: Option<SeqNum> = None;
        for &(l, r) in &self.scoreboard {
            if l >= r || l < self.snd_una || r > self.snd_max || prev.is_some_and(|p| l <= p) {
                return err(format!(
                    "bad scoreboard {:?}",
                    self.scoreboard
                        .iter()
                        .map(|(l, r)| (l.0, r.0))
                        .collect::<Vec<_>>()
                ));
            }
            prev = Some(r);
        }
        if self.state == State::TimeWait && self.time_wait_until.is_none() {
            return err("TIME-WAIT without its timer".into());
        }
        if self.snd_una != self.snd_max
            && self.rtx_deadline.is_none()
            && self.persist_deadline.is_none()
            && self.is_synchronized()
        {
            return err("data in flight but no retransmission timer".into());
        }
        if self.cc.algorithm() != Algorithm::None && self.cc.cwnd() < self.peer_mss as u32 {
            return err(format!("cwnd {} below one MSS", self.cc.cwnd()));
        }
        Ok(())
    }

    /// Congestion window in bytes.
    /// One-line dump of the send/receive state, for test diagnostics.
    #[doc(hidden)]
    pub fn debug_summary(&self) -> String {
        format!(
            "{:?} una={} nxt={} max={} wnd={} cwnd={} queued={} rcv_nxt={} rcv_wnd={} avail={} timers=({:?},{:?}) rtos={}",
            self.state,
            self.snd_una.0.wrapping_sub(self.iss.0),
            self.snd_nxt.0.wrapping_sub(self.iss.0),
            self.snd_max.0.wrapping_sub(self.iss.0),
            self.snd_wnd,
            self.cc.cwnd(),
            self.send_queued(),
            self.rcv_nxt.0.wrapping_sub(self.irs.0),
            self.rcv_wnd(),
            self.recv_available(),
            self.rtx_deadline.is_some(),
            self.persist_deadline.is_some(),
            self.timeouts,
        )
    }

    pub fn cwnd(&self) -> u32 {
        self.cc.cwnd()
    }
    pub fn ssthresh(&self) -> u32 {
        self.cc.ssthresh()
    }
    pub fn in_recovery(&self) -> bool {
        self.recover.is_some()
    }
    /// Times fast retransmit / recovery was triggered.
    pub fn fast_retransmits(&self) -> u32 {
        self.fast_retransmits
    }
    /// Retransmission timeouts that fired.
    pub fn timeouts(&self) -> u32 {
        self.timeouts
    }
    pub fn sack_enabled(&self) -> bool {
        self.sack_ok
    }
    pub fn congestion_control(&self) -> Algorithm {
        self.cc.algorithm()
    }
    /// Choose the congestion control algorithm (before data flows).
    pub fn set_congestion_control(&mut self, algo: Algorithm) {
        self.cc = Cc::new(algo, self.peer_mss);
    }

    /// Bytes received out of order, waiting for a gap to fill.
    pub fn reassembly_buffered(&self) -> usize {
        self.ooo.buffered()
    }

    /// Segments produced since the last call.
    pub fn take_output(&mut self) -> Vec<Segment> {
        std::mem::take(&mut self.out)
    }

    /// Next instant at which [`Tcb::poll`] has work.
    pub fn poll_at(&self) -> Option<Instant> {
        [
            self.time_wait_until,
            self.rtx_deadline,
            self.persist_deadline,
            self.ack_deadline,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Run the timers that are due at `now`.
    pub fn poll(&mut self, now: Instant) {
        if self.time_wait_until.is_some_and(|t| now >= t) {
            self.set_closed(CloseReason::Normal);
            return;
        }
        if self.rtx_deadline.is_some_and(|t| now >= t) {
            self.on_rtx_timeout(now);
            // Only the first unacked segment goes out on a timeout; the rest
            // follow as ACKs arrive. Do not run `transmit` here.
            return;
        }
        if self.persist_deadline.is_some_and(|t| now >= t) {
            self.send_window_probe(now);
        }
        if self.ack_deadline.is_some_and(|t| now >= t) {
            self.ack_deadline = None;
            self.ack_now = true;
        }
        self.transmit(now);
    }

    // ---- user calls ------------------------------------------------------

    /// Queue data. Returns how many bytes were accepted (bounded by buffer space).
    pub fn send(&mut self, data: &[u8], now: Instant) -> Result<usize, NotWritable> {
        let writable = matches!(
            self.state,
            State::SynSent | State::SynReceived | State::Established | State::CloseWait
        );
        if !writable || self.fin_queued {
            return Err(NotWritable);
        }
        let n = data.len().min(self.send_capacity());
        self.send_buf.extend(&data[..n]);
        self.transmit(now);
        Ok(n)
    }

    /// Read received data into `buf`.
    pub fn recv(&mut self, buf: &mut [u8], now: Instant) -> usize {
        let n = buf.len().min(self.recv_buf.len());
        copy_out(&self.recv_buf, 0, &mut buf[..n]);
        self.recv_buf.drain(..n);
        // Explicit window update, like Linux: only when our advertised window
        // has fallen below half its maximum and can now grow by a useful
        // amount (receiver SWS avoidance). Otherwise the next ACK carries it.
        let half = self.max_window().min(RECV_BUF as u32) / 2;
        if n > 0
            && self.is_synchronized()
            && self.rcv_wnd() < half
            && self.window_growth() >= self.sws_threshold()
        {
            self.ack_now = true;
            self.transmit(now);
        }
        n
    }

    /// Close our sending side (the FIN goes after any queued data).
    pub fn close(&mut self, now: Instant) {
        match self.state {
            // Nothing queued: just give up on connecting (RFC 9293 §3.10.4).
            State::SynSent if self.send_buf.is_empty() => self.set_closed(CloseReason::Normal),
            State::Listen => self.set_closed(CloseReason::Normal),
            // Data queued: keep it, and send the FIN once established.
            State::SynSent | State::SynReceived | State::Established | State::CloseWait => {
                self.fin_queued = true;
                self.transmit(now);
            }
            _ => {} // already closing or closed
        }
    }

    /// Abort: send RST (if synchronized) and go straight to CLOSED.
    pub fn abort(&mut self) {
        if matches!(
            self.state,
            State::SynReceived
                | State::Established
                | State::FinWait1
                | State::FinWait2
                | State::CloseWait
        ) {
            self.send_rst(self.snd_max); // see the pure-ACK note in `transmit`
        }
        self.set_closed(CloseReason::Aborted);
    }

    // ---- segment arrival (RFC 9293 §3.10.7) ------------------------------

    pub fn on_segment(&mut self, seg: &TcpRepr, now: Instant) {
        match self.state {
            State::Closed | State::Listen => return, // handled by the interface
            State::SynSent => self.on_syn_sent(seg, now),
            _ => self.on_synchronized(seg, now),
        }
        if self.state != State::Closed {
            self.transmit(now);
        }
    }

    /// §3.10.7.3
    fn on_syn_sent(&mut self, seg: &TcpRepr, now: Instant) {
        let rst = seg.flags.contains(Flags::RST);
        if let Some(ack) = seg.ack
            && (ack <= self.iss || ack > self.snd_max)
        {
            if !rst {
                self.send_rst(ack);
            }
            return;
        }
        if rst {
            // Only believe a RST that acknowledges our SYN.
            if seg.ack.is_some() {
                self.set_closed(CloseReason::Refused);
            }
            return;
        }
        if !seg.flags.contains(Flags::SYN) {
            return;
        }
        self.learn_peer_syn(seg);
        if let Some(ack) = seg.ack {
            // SYN-ACK: our SYN is acknowledged.
            self.on_new_ack(ack, now);
            self.state = State::Established;
            self.set_window(seg);
            self.ack_now = true;
        } else {
            // Simultaneous open: both sides sent SYN.
            self.state = State::SynReceived;
            self.snd_wnd = seg.window as u32;
            self.send_syn(now);
        }
    }

    /// §3.10.7.4, for SYN-RECEIVED and every later state.
    fn on_synchronized(&mut self, seg: &TcpRepr, now: Instant) {
        // SYN-RECEIVED special cases where the segment repeats the peer's SYN.
        if self.state == State::SynReceived && seg.flags.contains(Flags::SYN) && seg.seq == self.irs
        {
            match seg.ack {
                // Retransmitted SYN: our SYN-ACK was probably lost.
                None => self.send_syn(now),
                // Simultaneous open: the peer's SYN-ACK acknowledges our SYN.
                Some(ack) if self.snd_una < ack && ack <= self.snd_max => {
                    self.on_new_ack(ack, now);
                    self.state = State::Established;
                    self.set_window(seg);
                    self.ack_now = true;
                }
                Some(ack) => self.send_rst(ack),
            }
            return;
        }

        // 1. Sequence number check.
        if !self.acceptable(seg) {
            if seg.flags.contains(Flags::RST) {
                return;
            }
            if self.state == State::TimeWait && seg.flags.contains(Flags::FIN) {
                // Retransmitted FIN: our last ACK was lost. Re-ACK, restart 2MSL.
                self.time_wait_until = Some(now + TIME_WAIT);
            }
            self.ack_invalid(seg, now);
            return;
        }

        // 2. RST (RFC 5961 §3.2: only an exact match resets; else challenge ACK).
        if seg.flags.contains(Flags::RST) {
            if seg.seq != self.rcv_nxt {
                self.ack_invalid(seg, now);
                return;
            }
            let reason = match self.state {
                State::SynReceived if !self.passive => CloseReason::Refused,
                State::Closing | State::LastAck | State::TimeWait => CloseReason::Normal,
                _ => CloseReason::Reset,
            };
            self.set_closed(reason);
            return;
        }

        // 4. SYN in a synchronized state (RFC 5961 §4.2: challenge ACK).
        if seg.flags.contains(Flags::SYN) {
            self.ack_invalid(seg, now);
            return;
        }

        // 5. ACK field.
        let Some(ack) = seg.ack else { return };
        if self.state == State::SynReceived {
            if self.snd_una < ack && ack <= self.snd_max {
                self.state = State::Established;
                self.set_window(seg);
            } else {
                self.send_rst(ack);
                return;
            }
        }
        if ack > self.snd_max {
            // Acknowledges something we never sent.
            self.ack_invalid(seg, now);
            return;
        }
        // RFC 5681 §2 duplicate ACK: no new data acked, nothing else carried,
        // data outstanding, window unchanged.
        let dup = ack == self.snd_una
            && seg.payload.is_empty()
            && !seg.flags.contains(Flags::FIN)
            && self.snd_max > self.snd_una
            && self.scaled_window(seg) == self.snd_wnd;

        if self.sack_ok {
            self.update_scoreboard(&seg.sack);
        }
        if self.snd_una < ack {
            self.on_new_ack(ack, now);
        } else if dup {
            self.dupacks += 1;
        }
        if self.snd_una <= ack {
            self.update_window(seg);
        }

        self.detect_loss();
        let fin_acked = self.fin_acked();
        match self.state {
            State::FinWait1 if fin_acked => self.state = State::FinWait2,
            State::Closing if fin_acked => self.enter_time_wait(now),
            State::LastAck if fin_acked => {
                self.set_closed(CloseReason::Normal);
                return;
            }
            _ => {}
        }

        // 7 + 8. Segment text and FIN.
        if matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        ) {
            self.receive_data(seg, now);
        }
    }

    /// Answer an unacceptable segment with an ACK, except that zero-length
    /// segments (and SYNs) get at most one answer per [`INVALID_ACK_INTERVAL`].
    /// Two endpoints that each find the other's ACKs invalid (say, a stale
    /// connection facing a fresh one on the same 4-tuple) would otherwise
    /// ACK each other forever. Data segments cannot form such a loop, so
    /// they are always answered (Linux `tcp_oow_rate_limited`, RFC 5961 §7).
    fn ack_invalid(&mut self, seg: &TcpRepr, now: Instant) {
        let carries_data = !seg.payload.is_empty() || seg.flags.contains(Flags::FIN);
        if carries_data && !seg.flags.contains(Flags::SYN) {
            self.ack_now = true;
            return;
        }
        if self
            .last_invalid_ack
            .is_some_and(|t| now < t + INVALID_ACK_INTERVAL)
        {
            return;
        }
        self.last_invalid_ack = Some(now);
        self.ack_now = true;
    }

    /// Accept payload (in or out of order) and a FIN, and decide how soon to ACK.
    fn receive_data(&mut self, seg: &TcpRepr, now: Instant) {
        let fin = seg.flags.contains(Flags::FIN);
        if seg.payload.is_empty() && !fin {
            return; // pure ACK: nothing to acknowledge
        }
        if fin && !self.peer_fin {
            self.peer_fin_seq = Some(seg.seq + seg.payload.len());
        }

        let before = self.rcv_nxt;
        let had_gap = !self.ooo.is_empty();
        if !seg.payload.is_empty() && seg.seq > before {
            self.last_ooo = Some(seg.seq);
        }
        let wnd = self.rcv_wnd();
        self.ooo.insert(seg.seq, seg.payload, self.rcv_nxt, wnd);
        while let Some(chunk) = self.ooo.pop_front(self.rcv_nxt) {
            self.rcv_nxt = self.rcv_nxt + chunk.len();
            self.recv_buf.extend(chunk);
        }

        let mut fin_now = false;
        if let Some(f) = self.peer_fin_seq
            && f == self.rcv_nxt
            && !self.peer_fin
        {
            self.rcv_nxt = self.rcv_nxt + 1u32;
            self.peer_fin = true;
            self.peer_fin_seq = None;
            fin_now = true;
            let fin_acked = self.fin_acked();
            match self.state {
                State::Established => self.state = State::CloseWait,
                State::FinWait1 if fin_acked => self.enter_time_wait(now),
                State::FinWait1 => self.state = State::Closing,
                State::FinWait2 => self.enter_time_wait(now),
                _ => {}
            }
        }

        // RFC 9293 §3.8.6.3 / RFC 5681 §4.2: delay ACKs for in-order data
        // (at most every second segment, at most DELAYED_ACK late), but ACK
        // immediately on anything out of order, duplicate, gap-filling or FIN.
        let in_order =
            seg.seq == before && !had_gap && self.ooo.is_empty() && self.rcv_nxt != before;
        if in_order && !fin_now {
            self.segs_since_ack += 1;
            if self.segs_since_ack >= 2 {
                self.ack_now = true;
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now + DELAYED_ACK);
            }
        } else {
            self.ack_now = true;
        }
    }

    // ---- ACK processing / RTT ----------------------------------------------

    /// `ack` advances `snd_una`: free acknowledged data, take an RTT sample,
    /// and manage the retransmission timer (RFC 6298 §5).
    fn on_new_ack(&mut self, ack: SeqNum, now: Instant) {
        if let Some((end, sent)) = self.rtt_probe
            && ack >= end
        {
            self.rtt_sample(now.saturating_duration_since(sent));
            self.rtt_probe = None;
        }
        let mut acked = ack.diff(self.snd_una) as usize;
        if self.snd_una == self.iss {
            acked -= 1; // the SYN occupies one sequence number but no data
        }
        let data = acked.min(self.send_buf.len());
        self.send_buf.drain(..data);
        self.snd_una = ack;
        if self.snd_nxt < self.snd_una {
            self.snd_nxt = self.snd_una; // peer had data we were about to resend
        }
        self.scoreboard.retain_mut(|(l, r)| {
            if *r <= ack {
                return false;
            }
            if *l < ack {
                *l = ack;
            }
            true
        });
        if self.rtx_next < ack {
            self.rtx_next = ack;
        }
        self.dupacks = 0;
        if self.rto_recover.is_some_and(|r| ack >= r) {
            self.rto_recover = None;
        }
        match self.recover {
            Some(point) if ack >= point => self.recover = None, // recovery done; cwnd = ssthresh
            Some(_) => {
                // Partial ACK (RFC 6582): without SACK, the next segment is lost too.
                if !self.sack_ok || self.scoreboard.is_empty() {
                    let next = ack + self.peer_mss as u32;
                    if next > self.lost_end {
                        self.lost_end = next;
                    }
                    self.force_rtx = true;
                }
            }
            None => {
                let srtt = self.srtt.unwrap_or(self.rto);
                self.cc.on_ack(data as u32, now, srtt);
            }
        }
        self.rtx_count = 0;
        self.rtx_deadline = (self.snd_una != self.snd_max).then(|| now + self.rto);
    }

    /// RFC 6298 §2.2–2.4.
    fn rtt_sample(&mut self, r: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2;
            }
            Some(srtt) => {
                let err = srtt.abs_diff(r);
                self.rttvar = (self.rttvar * 3 + err) / 4;
                self.srtt = Some((srtt * 7 + r) / 8);
            }
        }
        let srtt = self.srtt.unwrap();
        self.rto = (srtt + CLOCK_G.max(self.rttvar * 4)).clamp(RTO_MIN, RTO_MAX);
    }

    /// RFC 6298 §5.4–5.7: back off, forget the RTT sample (Karn), resend
    /// the first unacknowledged segment, or give up.
    fn on_rtx_timeout(&mut self, now: Instant) {
        self.rtx_deadline = None;
        let limit = match self.state {
            State::SynSent => MAX_SYN_RETRIES,
            State::SynReceived => MAX_SYNACK_RETRIES,
            _ => MAX_RETRIES,
        };
        if self.rtx_count >= limit {
            self.set_closed(CloseReason::Timeout);
            return;
        }
        self.rtx_count += 1;
        self.timeouts += 1;
        self.rto = (self.rto * 2).min(RTO_MAX);
        self.rtt_probe = None;
        // RFC 5681 §3.1 / RFC 2018 §8: shrink to one segment and forget SACK state.
        if self.is_synchronized() {
            self.cc.on_timeout(self.flight_size());
            self.rto_recover = Some(self.snd_max);
        }
        self.recover = None;
        self.force_rtx = false;
        self.dupacks = 0;
        self.scoreboard.clear();

        match self.state {
            State::SynSent | State::SynReceived => self.send_syn(now),
            _ => {
                self.snd_nxt = self.snd_una;
                if !self.send_buf.is_empty() {
                    let n = self.send_buf.len().min(self.data_room() as usize);
                    let payload = slice_of(&self.send_buf, 0, n);
                    let flags = if n == self.send_buf.len() {
                        Flags::PSH
                    } else {
                        Flags::empty()
                    };
                    self.push(self.snd_una, flags, payload, now);
                    self.snd_nxt = self.snd_una + n;
                } else if let Some(f) = self.fin_seq
                    && !self.fin_acked()
                {
                    self.push(f, Flags::FIN, Vec::new(), now);
                    self.snd_nxt = f + 1u32;
                }
            }
        }
    }

    // ---- window management ---------------------------------------------------

    /// Record what the peer's SYN tells us: sequence numbers, MSS, window scale.
    fn learn_peer_syn(&mut self, syn: &TcpRepr) {
        self.irs = syn.seq;
        self.rcv_nxt = syn.seq + 1u32;
        self.peer_mss = syn.mss.unwrap_or(DEFAULT_PEER_MSS).clamp(MIN_PEER_MSS, MSS);
        if let Some(shift) = syn.window_scale {
            self.ws_enabled = true;
            // RFC 7323 §2.3: a shift above 14 is treated as 14.
            self.snd_wscale = shift.min(MAX_WSCALE);
        }
        // We always offer SACK, so it is on iff the peer offered it too.
        self.sack_ok = syn.sack_permitted;
        self.cc = Cc::new(self.cc.algorithm(), self.peer_mss);
        // Our SYN/SYN-ACK advertises an unscaled 16-bit window.
        self.rcv_adv = self.rcv_nxt + (RECV_BUF as u32).min(u16::MAX as u32);
    }

    /// Largest window we can express: 16 bits, scaled if negotiated.
    fn max_window(&self) -> u32 {
        if self.ws_enabled {
            (u16::MAX as u32) << RCV_WSCALE
        } else {
            u16::MAX as u32
        }
    }

    /// RCV.WND: what we advertised and still have room for.
    fn rcv_wnd(&self) -> u32 {
        self.rcv_adv.diff(self.rcv_nxt).max(0) as u32
    }

    /// How far our right edge could move forward if we advertised now.
    fn window_growth(&self) -> u32 {
        let free = ((RECV_BUF - self.recv_buf.len()) as u32).min(self.max_window());
        (self.rcv_nxt + free).diff(self.rcv_adv).max(0) as u32
    }

    /// Receiver SWS avoidance (RFC 9293 §3.8.6.2.2): only open the window by
    /// at least min(half the buffer, one MSS) at a time.
    fn sws_threshold(&self) -> u32 {
        (RECV_BUF as u32 / 2).min(MSS as u32)
    }

    /// The 16-bit window field for a non-SYN segment, moving the advertised
    /// right edge forward when the growth is worth it. The edge never moves back.
    fn window_field(&mut self) -> u16 {
        let growth = self.window_growth();
        if growth >= self.sws_threshold() {
            self.rcv_adv = self.rcv_adv + growth;
        }
        let wnd = self.rcv_wnd();
        let field = if self.ws_enabled {
            wnd >> RCV_WSCALE
        } else {
            wnd
        };
        field.min(u16::MAX as u32) as u16
    }

    fn acceptable(&self, seg: &TcpRepr) -> bool {
        let len = seg.segment_len() as u32;
        let wnd = self.rcv_wnd();
        match (len, wnd) {
            (0, 0) => seg.seq == self.rcv_nxt,
            (0, _) => seg.seq.in_window(self.rcv_nxt, wnd),
            (_, 0) => false,
            _ => {
                seg.seq.in_window(self.rcv_nxt, wnd)
                    || (seg.seq + (len - 1)).in_window(self.rcv_nxt, wnd)
            }
        }
    }

    /// The peer's window from `seg`, in bytes (SYN windows are never scaled).
    fn scaled_window(&self, seg: &TcpRepr) -> u32 {
        let shift = if seg.flags.contains(Flags::SYN) || !self.ws_enabled {
            0
        } else {
            self.snd_wscale
        };
        (seg.window as u32) << shift
    }

    fn set_window(&mut self, seg: &TcpRepr) {
        self.snd_wnd = self.scaled_window(seg);
        self.snd_wl1 = seg.seq;
        self.snd_wl2 = seg.ack.unwrap_or(self.snd_una);
        if self.snd_wnd > 0 {
            self.persist_deadline = None;
            self.persist_backoff = 0;
        }
    }

    /// Update the send window from `seg`, but never from an older segment
    /// (RFC 9293 §3.10.7.4, SND.WL1/WL2 check).
    fn update_window(&mut self, seg: &TcpRepr) {
        let ack = seg.ack.unwrap_or(self.snd_una);
        if self.snd_wl1 < seg.seq || (self.snd_wl1 == seg.seq && self.snd_wl2 <= ack) {
            self.set_window(seg);
        }
    }

    // ---- SACK and loss recovery ---------------------------------------------

    /// Merge the peer's SACK blocks into the scoreboard (ignoring nonsense).
    fn update_scoreboard(&mut self, sack: &Sack) {
        for (l, r) in sack.iter() {
            if l >= r || r <= self.snd_una || r > self.snd_max {
                continue;
            }
            let l = if l < self.snd_una { self.snd_una } else { l };
            self.scoreboard.push((l, r));
        }
        let base = self.snd_una;
        self.scoreboard.sort_by_key(|(l, _)| l.diff(base));
        let mut merged: Vec<(SeqNum, SeqNum)> = Vec::with_capacity(self.scoreboard.len());
        for (l, r) in self.scoreboard.drain(..) {
            match merged.last_mut() {
                Some((_, pr)) if l <= *pr => {
                    if r > *pr {
                        *pr = r;
                    }
                }
                _ => merged.push((l, r)),
            }
        }
        self.scoreboard = merged;
        if self.recover.is_some()
            && let Some(&(_, high)) = self.scoreboard.last()
            && high > self.lost_end
        {
            self.lost_end = high;
        }
    }

    /// Data in flight for the multiplicative decrease: RFC 5681's FlightSize,
    /// capped at cwnd so SACKed-but-unacknowledged data cannot inflate it.
    fn flight_size(&self) -> u32 {
        (self.snd_max.diff(self.snd_una).max(0) as u32).min(self.cc.cwnd())
    }

    /// SACKed bytes within `[a, b)`.
    fn sacked_in(&self, a: SeqNum, b: SeqNum) -> u32 {
        self.scoreboard
            .iter()
            .map(|&(l, r)| {
                let lo = if l > a { l } else { a };
                let hi = if r < b { r } else { b };
                hi.diff(lo).max(0) as u32
            })
            .sum()
    }

    /// Enter fast recovery on DUP_THRESH duplicate ACKs, or once that many
    /// segments' worth of data above SND.UNA has been SACKed (RFC 6675).
    fn detect_loss(&mut self) {
        if self.recover.is_some() || self.snd_una == self.snd_max || self.rto_recover.is_some() {
            return;
        }
        let mss = self.peer_mss as u32;
        let sacked = self.sacked_in(self.snd_una, self.snd_max);
        if self.dupacks < DUP_THRESH && sacked < DUP_THRESH * mss {
            return;
        }
        self.recover = Some(self.snd_max);
        self.fast_retransmits += 1;
        self.cc.on_congestion(self.flight_size());
        self.rtx_next = self.snd_una;
        self.lost_end = match self.scoreboard.last() {
            Some(&(_, high)) if self.sack_ok => high,
            _ => self.snd_una + mss,
        };
        self.rtt_probe = None; // Karn: retransmitted data must not be timed
        self.force_rtx = true;
    }

    /// Bytes we believe are in the network (RFC 6675 "pipe", simplified):
    /// outstanding, minus SACKed, minus presumed-lost holes not yet resent.
    fn pipe(&self) -> u32 {
        let outstanding = self.snd_nxt.diff(self.snd_una).max(0) as u32;
        let sacked = self.sacked_in(self.snd_una, self.snd_nxt);
        let lost = if self.recover.is_some() {
            let a = if self.rtx_next > self.snd_una {
                self.rtx_next
            } else {
                self.snd_una
            };
            let b = if self.lost_end < self.snd_nxt {
                self.lost_end
            } else {
                self.snd_nxt
            };
            let span = b.diff(a).max(0) as u32;
            span - self.sacked_in(a, b).min(span)
        } else {
            0
        };
        outstanding.saturating_sub(sacked).saturating_sub(lost)
    }

    /// The next unSACKed range at or after `rtx_next` and below `lost_end`.
    fn next_hole(&self) -> Option<(SeqNum, SeqNum)> {
        let end = if self.lost_end < self.snd_max {
            self.lost_end
        } else {
            self.snd_max
        };
        let mut pos = if self.rtx_next > self.snd_una {
            self.rtx_next
        } else {
            self.snd_una
        };
        for &(l, r) in &self.scoreboard {
            if pos >= end {
                return None;
            }
            if r <= pos {
                continue;
            }
            if l <= pos {
                pos = r; // inside a SACKed block: skip it
                continue;
            }
            let stop = if l < end { l } else { end };
            return Some((pos, stop));
        }
        (pos < end).then_some((pos, end))
    }

    /// Resend `n` bytes starting at `start` (or the FIN, if that is what is there).
    fn retransmit(&mut self, start: SeqNum, n: u32, now: Instant) {
        let data_end = self.snd_una + self.send_buf.len();
        if start < data_end {
            let n = n.min(data_end.diff(start) as u32) as usize;
            let off = start.diff(self.snd_una) as usize;
            let payload = slice_of(&self.send_buf, off, n);
            let flags = if start + n == data_end {
                Flags::PSH
            } else {
                Flags::empty()
            };
            self.push(start, flags, payload, now);
        } else if self.fin_seq == Some(start) {
            self.push(start, Flags::FIN, Vec::new(), now);
        }
    }

    /// Payload room per segment: the peer's MSS minus our SACK option.
    fn data_room(&self) -> u32 {
        let blocks = if self.sack_ok {
            self.ooo.ranges().count().min(Sack::MAX)
        } else {
            0
        };
        let opt = if blocks == 0 {
            0
        } else {
            (2 + 8 * blocks as u32 + 3) & !3
        };
        (self.peer_mss as u32).saturating_sub(opt).max(1)
    }

    /// SACK blocks for an outgoing ACK: the latest out-of-order block first
    /// (RFC 2018 §4), then the rest.
    fn sack_blocks(&self) -> Sack {
        let mut sack = Sack::default();
        if !self.sack_ok || self.ooo.is_empty() {
            return sack;
        }
        let ranges: Vec<(SeqNum, SeqNum)> = self.ooo.ranges().collect();
        if let Some(latest) = self.last_ooo
            && let Some(&(l, r)) = ranges.iter().find(|(l, r)| latest >= *l && latest < *r)
        {
            sack.push(l, r);
        }
        for (l, r) in ranges {
            if sack.len() == Sack::MAX {
                break;
            }
            if !sack.iter().any(|b| b == (l, r)) {
                sack.push(l, r);
            }
        }
        sack
    }

    // ---- small helpers -------------------------------------------------------

    fn fin_acked(&self) -> bool {
        self.fin_seq.is_some_and(|f| self.snd_una > f)
    }

    fn enter_time_wait(&mut self, now: Instant) {
        self.state = State::TimeWait;
        self.time_wait_until = Some(now + TIME_WAIT);
        self.rtx_deadline = None;
        self.persist_deadline = None;
    }

    fn set_closed(&mut self, reason: CloseReason) {
        self.state = State::Closed;
        self.close_reason.get_or_insert(reason);
        self.time_wait_until = None;
        self.rtx_deadline = None;
        self.persist_deadline = None;
        self.ack_deadline = None;
        self.ack_now = false;
    }

    fn is_synchronized(&self) -> bool {
        !matches!(self.state, State::Closed | State::Listen | State::SynSent)
    }

    // ---- output ----------------------------------------------------------------

    /// SYN (SYN-SENT) or SYN-ACK (SYN-RECEIVED), first send or retransmission.
    fn send_syn(&mut self, now: Instant) {
        let synack = self.state == State::SynReceived;
        let offer_ws = !synack || self.ws_enabled;
        let seg = Segment {
            seq: self.iss,
            ack: synack.then_some(self.rcv_nxt),
            flags: Flags::SYN,
            window: (RECV_BUF as u32).min(u16::MAX as u32) as u16, // never scaled
            mss: Some(MSS),
            wscale: offer_ws.then_some(RCV_WSCALE),
            sack_permitted: !synack || self.sack_ok,
            sack: Sack::default(),
            payload: Vec::new(),
        };
        self.emit(seg, now);
        self.snd_nxt = self.iss + 1u32;
    }

    fn send_rst(&mut self, seq: SeqNum) {
        self.out.push(Segment {
            seq,
            ack: None,
            flags: Flags::RST,
            window: 0,
            mss: None,
            wscale: None,
            sack_permitted: false,
            sack: Sack::default(),
            payload: Vec::new(),
        });
    }

    /// Zero-window probe: an empty segment with an old sequence number, which
    /// the peer must answer with an ACK carrying its current window.
    fn send_window_probe(&mut self, now: Instant) {
        self.push(
            SeqNum(self.snd_una.0.wrapping_sub(1)),
            Flags::empty(),
            Vec::new(),
            now,
        );
        self.persist_backoff += 1;
        let wait = self
            .rto
            .saturating_mul(1 << self.persist_backoff.min(16))
            .min(RTO_MAX);
        self.persist_deadline = Some(now + wait);
    }

    /// A segment carrying ACK = RCV.NXT and our current window.
    fn push(&mut self, seq: SeqNum, flags: Flags, payload: Vec<u8>, now: Instant) {
        let window = self.window_field();
        let seg = Segment {
            seq,
            ack: Some(self.rcv_nxt),
            flags,
            window,
            mss: None,
            wscale: None,
            sack_permitted: false,
            sack: self.sack_blocks(),
            payload,
        };
        self.emit(seg, now);
    }

    /// Queue a segment; it ACKs everything so far, and if it occupies sequence
    /// space it (re)arms the retransmission timer and may start an RTT sample.
    fn emit(&mut self, seg: Segment, now: Instant) {
        if seg.ack.is_some() {
            self.ack_now = false;
            self.ack_deadline = None;
            self.segs_since_ack = 0;
        }
        let len = seg.len();
        if len > 0 {
            let end = seg.seq + len;
            if end > self.snd_max {
                // New data: time it, unless a sample is already running.
                if self.rtt_probe.is_none() {
                    self.rtt_probe = Some((end, now));
                }
                self.snd_max = end;
            }
            self.rtx_deadline.get_or_insert(now + self.rto);
        }
        self.out.push(seg);
    }

    /// Send whatever the window allows (new data, or data after a rewind),
    /// then our FIN, then any owed ACK; arm the persist timer if stuck.
    fn transmit(&mut self, now: Instant) {
        let can_send = matches!(
            self.state,
            State::Established
                | State::CloseWait
                | State::FinWait1
                | State::Closing
                | State::LastAck
        );
        if can_send {
            let data_end = self.snd_una + self.send_buf.len();
            let room = self.data_room();
            // Fast recovery (RFC 6675): resend presumed-lost holes first, as cwnd allows.
            if self.recover.is_some() {
                if std::mem::take(&mut self.force_rtx)
                    && let Some((start, end)) = self.next_hole()
                {
                    let n = (end.diff(start) as u32).min(room);
                    self.retransmit(start, n, now);
                    self.rtx_next = start + n;
                }
                while self.pipe() < self.cc.window() {
                    let Some((start, end)) = self.next_hole() else {
                        break;
                    };
                    let n = (end.diff(start) as u32).min(room);
                    self.retransmit(start, n, now);
                    self.rtx_next = start + n;
                }
            }
            // RFC 3042 limited transmit: each of the first two dup ACKs lets
            // one more new segment out, to trigger the third.
            let extra = if self.recover.is_none() {
                self.dupacks.min(2) * self.peer_mss as u32
            } else {
                0
            };
            while self.snd_nxt < data_end {
                // Resending after a timeout: skip what the peer already SACKed.
                if let Some(&(_, r)) = self
                    .scoreboard
                    .iter()
                    .find(|(l, r)| *l <= self.snd_nxt && self.snd_nxt < *r)
                {
                    self.snd_nxt = if r < data_end { r } else { data_end };
                    continue;
                }
                let in_flight = self.snd_nxt.diff(self.snd_una) as u32;
                let window_left = self.snd_wnd.saturating_sub(in_flight);
                let cwnd_left = self
                    .cc
                    .window()
                    .saturating_add(extra)
                    .saturating_sub(self.pipe());
                let unsent = data_end.diff(self.snd_nxt) as u32;
                let n = unsent.min(window_left).min(cwnd_left).min(room) as usize;
                if n == 0 {
                    break;
                }
                let off = in_flight as usize;
                let payload = slice_of(&self.send_buf, off, n);
                let flags = if n as u32 == unsent {
                    Flags::PSH
                } else {
                    Flags::empty()
                };
                self.push(self.snd_nxt, flags, payload, now);
                self.snd_nxt = self.snd_nxt + n;
            }
            if self.fin_queued && self.snd_nxt == data_end && !self.fin_acked() {
                self.push(data_end, Flags::FIN, Vec::new(), now);
                self.snd_nxt = data_end + 1u32;
                if self.fin_seq.is_none() {
                    self.fin_seq = Some(data_end);
                    self.state = match self.state {
                        State::Established => State::FinWait1,
                        State::CloseWait => State::LastAck,
                        s => s,
                    };
                }
            }
            // Peer's window is closed with data waiting and nothing in flight:
            // probe it, or we could wait forever for a lost window update.
            let stuck =
                self.snd_wnd == 0 && self.snd_nxt < data_end && self.snd_nxt == self.snd_una;
            if stuck && self.persist_deadline.is_none() && self.rtx_deadline.is_none() {
                self.persist_deadline = Some(now + self.rto);
            }
        }
        if self.ack_now && self.is_synchronized() {
            // Stamp pure ACKs with the highest sequence sent, not SND.NXT: after
            // a timeout rewinds SND.NXT, the peer may already have that data and
            // would discard an ACK carrying an old sequence number as
            // unacceptable, so neither side could ever learn the other's ACK.
            self.push(self.snd_max, Flags::empty(), Vec::new(), now);
        }
    }
}

mod assembler;
pub mod cc;

#[cfg(test)]
mod tests;

/// Copy `dst.len()` bytes starting at `off` out of a ring buffer, as at most
/// two memcpys (a `VecDeque` holds its bytes in up to two slices).
fn copy_out(src: &VecDeque<u8>, off: usize, dst: &mut [u8]) {
    let (a, b) = src.as_slices();
    if off >= a.len() {
        let off = off - a.len();
        dst.copy_from_slice(&b[off..off + dst.len()]);
    } else {
        let from_a = (a.len() - off).min(dst.len());
        dst[..from_a].copy_from_slice(&a[off..off + from_a]);
        let rest = dst.len() - from_a;
        dst[from_a..].copy_from_slice(&b[..rest]);
    }
}

fn slice_of(src: &VecDeque<u8>, off: usize, n: usize) -> Vec<u8> {
    let (a, b) = src.as_slices();
    let mut v = Vec::with_capacity(n);
    if off < a.len() {
        v.extend_from_slice(&a[off..a.len().min(off + n)]);
    }
    let rest = n - v.len();
    let b_off = off.saturating_sub(a.len());
    v.extend_from_slice(&b[b_off..b_off + rest]);
    v
}
