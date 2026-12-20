//! TCP connection state machine (RFC 9293), sans-IO.
//!
//! A [`Tcb`] (transmission control block) is one connection. It consumes
//! parsed segments plus the current time and produces [`Segment`]s for the
//! interface to wrap in IPv4 and send. It knows nothing about IP, ARP or I/O.
//!
//! Scope (M2): connection management in all 11 states, in-order receive,
//! and a send path bounded by the peer's window and MSS. Retransmission,
//! out-of-order reassembly, delayed ACKs, window scaling and zero-window
//! probing are M3; congestion control is M5.

use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

use ustack_wire::tcp::{Flags, SeqNum, TcpRepr};

/// MSS we advertise: 1500-byte MTU minus 20 (IPv4) and 20 (TCP).
pub const MSS: u16 = 1460;
/// Peer MSS assumed when the SYN carries no MSS option (RFC 9293 §3.7.1).
pub const DEFAULT_PEER_MSS: u16 = 536;
/// Receive buffer size. Fits the 16-bit window (no window scaling until M3).
pub const RECV_BUF: usize = 65535;
/// Send buffer size.
pub const SEND_BUF: usize = 256 * 1024;
/// TIME-WAIT duration, 2 × MSL. Linux uses a fixed 60 s.
pub const TIME_WAIT: Duration = Duration::from_secs(60);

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
}

/// An outgoing segment, addressed by the owning [`Tcb`]'s endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub seq: SeqNum,
    pub ack: Option<SeqNum>,
    pub flags: Flags,
    pub window: u16,
    pub mss: Option<u16>,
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
            window_scale: None,
            sack_permitted: false,
            payload: &self.payload,
        }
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

    // Send sequence space (RFC 9293 §3.3.1).
    iss: SeqNum,
    snd_una: SeqNum,
    snd_nxt: SeqNum,
    snd_wnd: u32,
    snd_wl1: SeqNum,
    snd_wl2: SeqNum,
    peer_mss: u16,

    // Receive sequence space.
    irs: SeqNum,
    rcv_nxt: SeqNum,

    /// Data from `snd_una` onward: sent-but-unacked, then unsent.
    send_buf: VecDeque<u8>,
    recv_buf: VecDeque<u8>,

    /// The application has closed its sending side.
    fin_queued: bool,
    fin_sent: bool,
    /// The peer's FIN has been received (no more data will arrive).
    peer_fin: bool,
    ack_pending: bool,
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
            snd_nxt: iss + 1u32, // the SYN
            snd_wnd: 0,
            snd_wl1: SeqNum(0),
            snd_wl2: SeqNum(0),
            peer_mss: DEFAULT_PEER_MSS,
            irs: SeqNum(0),
            rcv_nxt: SeqNum(0),
            send_buf: VecDeque::new(),
            recv_buf: VecDeque::new(),
            fin_queued: false,
            fin_sent: false,
            peer_fin: false,
            ack_pending: false,
            time_wait_until: None,
            out: Vec::new(),
        }
    }

    /// Active open: emit a SYN and enter SYN-SENT.
    pub fn connect(local: SocketAddrV4, remote: SocketAddrV4, iss: SeqNum) -> Tcb {
        let mut t = Tcb::new(local, remote, iss, State::SynSent, false);
        t.out.push(Segment {
            seq: iss,
            ack: None,
            flags: Flags::SYN,
            window: t.window_field(),
            mss: Some(MSS),
            payload: Vec::new(),
        });
        t
    }

    /// Passive open: a listener received `syn`. Emit SYN-ACK, enter SYN-RECEIVED.
    pub fn accept_syn(
        local: SocketAddrV4,
        remote: SocketAddrV4,
        syn: &TcpRepr,
        iss: SeqNum,
    ) -> Tcb {
        let mut t = Tcb::new(local, remote, iss, State::SynReceived, true);
        t.irs = syn.seq;
        t.rcv_nxt = syn.seq + 1u32;
        t.peer_mss = syn.mss.unwrap_or(DEFAULT_PEER_MSS).min(MSS);
        t.snd_wnd = syn.window as u32;
        t.send_syn_ack();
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

    /// Segments produced since the last call.
    pub fn take_output(&mut self) -> Vec<Segment> {
        std::mem::take(&mut self.out)
    }

    /// Next instant at which [`Tcb::poll`] has work.
    pub fn poll_at(&self) -> Option<Instant> {
        self.time_wait_until
    }

    pub fn poll(&mut self, now: Instant) {
        if let Some(t) = self.time_wait_until
            && now >= t
        {
            self.time_wait_until = None;
            self.set_closed(CloseReason::Normal);
        }
    }

    // ---- user calls ------------------------------------------------------

    /// Queue data. Returns how many bytes were accepted (bounded by buffer space).
    pub fn send(&mut self, data: &[u8]) -> Result<usize, NotWritable> {
        let writable = matches!(
            self.state,
            State::SynSent | State::SynReceived | State::Established | State::CloseWait
        );
        if !writable || self.fin_queued {
            return Err(NotWritable);
        }
        let n = data.len().min(self.send_capacity());
        self.send_buf.extend(&data[..n]);
        self.transmit();
        Ok(n)
    }

    /// Read received data into `buf`.
    pub fn recv(&mut self, buf: &mut [u8]) -> usize {
        let before = self.rcv_wnd();
        let n = buf.len().min(self.recv_buf.len());
        for (dst, src) in buf.iter_mut().zip(self.recv_buf.drain(..n)) {
            *dst = src;
        }
        // Window update once a closed-ish window opens by at least one MSS.
        if before < MSS as u32 && self.rcv_wnd() >= MSS as u32 && self.is_synchronized() {
            self.ack_pending = true;
            self.transmit();
        }
        n
    }

    /// Close our sending side (the FIN goes after any queued data).
    pub fn close(&mut self) {
        match self.state {
            State::SynSent | State::Listen => self.set_closed(CloseReason::Normal),
            State::SynReceived | State::Established | State::CloseWait => {
                self.fin_queued = true;
                self.transmit();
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
            self.out.push(Segment {
                seq: self.snd_nxt,
                ack: None,
                flags: Flags::RST,
                window: 0,
                mss: None,
                payload: Vec::new(),
            });
        }
        self.set_closed(CloseReason::Aborted);
    }

    // ---- segment arrival (RFC 9293 §3.10.7) ------------------------------

    pub fn on_segment(&mut self, seg: &TcpRepr, now: Instant) {
        match self.state {
            State::Closed | State::Listen => {} // handled by the interface
            State::SynSent => self.on_syn_sent(seg),
            _ => self.on_synchronized(seg, now),
        }
        self.transmit();
    }

    /// §3.10.7.3
    fn on_syn_sent(&mut self, seg: &TcpRepr) {
        let rst = seg.flags.contains(Flags::RST);
        if let Some(ack) = seg.ack
            && (ack <= self.iss || ack > self.snd_nxt)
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
        self.irs = seg.seq;
        self.rcv_nxt = seg.seq + 1u32;
        self.peer_mss = seg.mss.unwrap_or(DEFAULT_PEER_MSS).min(MSS);
        if let Some(ack) = seg.ack {
            self.snd_una = ack;
        }
        if self.snd_una > self.iss {
            // Normal case: SYN-ACK.
            self.state = State::Established;
            self.set_window(seg);
            self.ack_pending = true;
        } else {
            // Simultaneous open: both sides sent SYN.
            self.state = State::SynReceived;
            self.snd_wnd = seg.window as u32;
            self.send_syn_ack();
        }
    }

    /// §3.10.7.4, for SYN-RECEIVED and every later state.
    fn on_synchronized(&mut self, seg: &TcpRepr, now: Instant) {
        // SYN-RECEIVED special cases where the segment repeats the peer's SYN.
        if self.state == State::SynReceived && seg.flags.contains(Flags::SYN) && seg.seq == self.irs
        {
            match seg.ack {
                // Retransmitted SYN: our SYN-ACK was probably lost.
                None => self.send_syn_ack(),
                // Simultaneous open: the peer's SYN-ACK acknowledges our SYN.
                Some(ack) if self.snd_una < ack && ack <= self.snd_nxt => {
                    self.establish(seg, ack);
                    self.ack_pending = true;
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
            self.ack_pending = true;
            return;
        }

        // 2. RST (RFC 5961 §3.2: only an exact match resets; else challenge ACK).
        if seg.flags.contains(Flags::RST) {
            if seg.seq != self.rcv_nxt {
                self.ack_pending = true;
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
            self.ack_pending = true;
            return;
        }

        // 5. ACK field.
        let Some(ack) = seg.ack else { return };
        if self.state == State::SynReceived {
            if self.snd_una < ack && ack <= self.snd_nxt {
                self.establish(seg, ack);
            } else {
                self.send_rst(ack);
                return;
            }
        }
        if ack > self.snd_nxt {
            // Acknowledges something we never sent.
            self.ack_pending = true;
            return;
        }
        if self.snd_una < ack {
            let acked = ack.diff(self.snd_una) as usize;
            let data = acked.min(self.send_buf.len());
            self.send_buf.drain(..data);
            self.snd_una = ack;
        }
        if self.snd_una <= ack {
            self.update_window(seg);
        }
        let fin_acked = self.fin_sent && self.snd_una == self.snd_nxt;
        match self.state {
            State::FinWait1 if fin_acked => self.state = State::FinWait2,
            State::Closing if fin_acked => self.enter_time_wait(now),
            State::LastAck if fin_acked => {
                self.set_closed(CloseReason::Normal);
                return;
            }
            _ => {}
        }

        // 7. Segment text (in-order only; reassembly is M3).
        let mut fin_in_order = seg.flags.contains(Flags::FIN);
        let offset = self.rcv_nxt.diff(seg.seq); // > 0: starts with old bytes
        if offset < 0 {
            // Starts beyond rcv_nxt: out of order. Drop text and FIN, dup-ACK.
            self.ack_pending = true;
            return;
        }
        let offset = offset as usize;
        if !seg.payload.is_empty() || offset > 0 {
            self.ack_pending = true;
        }
        if offset < seg.payload.len() {
            let new = &seg.payload[offset..];
            if matches!(
                self.state,
                State::Established | State::FinWait1 | State::FinWait2
            ) {
                let take = new.len().min(RECV_BUF - self.recv_buf.len());
                self.recv_buf.extend(&new[..take]);
                self.rcv_nxt = self.rcv_nxt + take;
                fin_in_order &= take == new.len();
            }
        } else if offset > seg.payload.len() {
            fin_in_order = false; // the FIN itself is old
        }

        // 8. FIN.
        if fin_in_order && !self.peer_fin {
            self.rcv_nxt = self.rcv_nxt + 1u32;
            self.peer_fin = true;
            self.ack_pending = true;
            match self.state {
                State::SynReceived | State::Established => self.state = State::CloseWait,
                State::FinWait1 if fin_acked => self.enter_time_wait(now),
                State::FinWait1 => self.state = State::Closing,
                State::FinWait2 => self.enter_time_wait(now),
                _ => {}
            }
        }
    }

    // ---- helpers ---------------------------------------------------------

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

    fn establish(&mut self, seg: &TcpRepr, ack: SeqNum) {
        self.state = State::Established;
        self.snd_una = ack;
        self.set_window(seg);
    }

    /// Update the send window from `seg`, but never from an older segment
    /// (RFC 9293 §3.10.7.4, SND.WL1/WL2 check).
    fn update_window(&mut self, seg: &TcpRepr) {
        let ack = seg.ack.unwrap_or(self.snd_una);
        if self.snd_wl1 < seg.seq || (self.snd_wl1 == seg.seq && self.snd_wl2 <= ack) {
            self.set_window(seg);
        }
    }

    fn set_window(&mut self, seg: &TcpRepr) {
        self.snd_wnd = seg.window as u32;
        self.snd_wl1 = seg.seq;
        self.snd_wl2 = seg.ack.unwrap_or(self.snd_una);
    }

    fn enter_time_wait(&mut self, now: Instant) {
        self.state = State::TimeWait;
        self.time_wait_until = Some(now + TIME_WAIT);
    }

    fn set_closed(&mut self, reason: CloseReason) {
        self.state = State::Closed;
        self.close_reason.get_or_insert(reason);
        self.time_wait_until = None;
        self.ack_pending = false;
    }

    fn is_synchronized(&self) -> bool {
        !matches!(self.state, State::Closed | State::Listen | State::SynSent)
    }

    fn rcv_wnd(&self) -> u32 {
        (RECV_BUF - self.recv_buf.len()) as u32
    }

    fn window_field(&self) -> u16 {
        self.rcv_wnd().min(u16::MAX as u32) as u16
    }

    fn send_syn_ack(&mut self) {
        let window = self.window_field();
        self.out.push(Segment {
            seq: self.iss,
            ack: Some(self.rcv_nxt),
            flags: Flags::SYN,
            window,
            mss: Some(MSS),
            payload: Vec::new(),
        });
        self.ack_pending = false;
    }

    fn send_rst(&mut self, seq: SeqNum) {
        self.out.push(Segment {
            seq,
            ack: None,
            flags: Flags::RST,
            window: 0,
            mss: None,
            payload: Vec::new(),
        });
    }

    /// A segment carrying ACK = RCV.NXT and our current window.
    fn push(&mut self, seq: SeqNum, flags: Flags, payload: Vec<u8>) {
        let window = self.window_field();
        self.out.push(Segment {
            seq,
            ack: Some(self.rcv_nxt),
            flags,
            window,
            mss: None,
            payload,
        });
        self.ack_pending = false;
    }

    /// Send whatever the window allows, then our FIN, then any owed ACK.
    fn transmit(&mut self) {
        if matches!(self.state, State::Established | State::CloseWait) {
            loop {
                let in_flight = self.snd_nxt.diff(self.snd_una) as usize;
                let unsent = self.send_buf.len() - in_flight;
                let window_left = (self.snd_wnd as usize).saturating_sub(in_flight);
                let n = unsent.min(window_left).min(self.peer_mss as usize);
                if n == 0 {
                    break;
                }
                let payload: Vec<u8> = self
                    .send_buf
                    .range(in_flight..in_flight + n)
                    .copied()
                    .collect();
                let flags = if n == unsent {
                    Flags::PSH
                } else {
                    Flags::empty()
                };
                self.push(self.snd_nxt, flags, payload);
                self.snd_nxt = self.snd_nxt + n;
            }
            let all_sent = self.snd_nxt.diff(self.snd_una) as usize == self.send_buf.len();
            if self.fin_queued && !self.fin_sent && all_sent {
                self.push(self.snd_nxt, Flags::FIN, Vec::new());
                self.snd_nxt = self.snd_nxt + 1u32;
                self.fin_sent = true;
                self.state = match self.state {
                    State::Established => State::FinWait1,
                    _ => State::LastAck,
                };
            }
        }
        if self.ack_pending && self.is_synchronized() {
            self.push(self.snd_nxt, Flags::empty(), Vec::new());
        }
    }
}

#[cfg(test)]
mod tests;
