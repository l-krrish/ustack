//! Congestion control: Reno (RFC 5681) and CUBIC (RFC 9438).
//!
//! The controller only owns `cwnd` and `ssthresh`. Loss *detection* (dup
//! ACKs, SACK, timeouts) and what to resend live in the TCB, which calls
//! `on_ack`, `on_congestion` and `on_timeout`.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    /// Classic AIMD: +1 MSS per RTT, halve on loss.
    Reno,
    /// The Linux default: cubic window growth, ×0.7 on loss.
    #[default]
    Cubic,
    /// No congestion control (the M3 behaviour): only the peer's window
    /// limits the sender. For comparison only; it collapses on bottlenecks.
    None,
}

impl std::str::FromStr for Algorithm {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "reno" => Ok(Algorithm::Reno),
            "cubic" => Ok(Algorithm::Cubic),
            "none" => Ok(Algorithm::None),
            _ => Err(format!("{s:?}: expected reno, cubic or none")),
        }
    }
}

/// CUBIC multiplicative decrease factor.
const BETA: f64 = 0.7;
/// CUBIC scaling constant (segments / s³).
const C: f64 = 0.4;

#[derive(Debug, Clone)]
pub struct Cc {
    algo: Algorithm,
    mss: u32,
    cwnd: u32,
    ssthresh: u32,
    /// Reno congestion avoidance: bytes acked since cwnd last grew.
    ca_acked: u32,
    // CUBIC state, in segments.
    w_max: f64,
    k: f64,
    epoch: Option<Instant>,
    /// Reno-friendly window estimate (RFC 9438 §4.3).
    w_est: f64,
}

impl Cc {
    pub fn new(algo: Algorithm, mss: u16) -> Cc {
        let mss = mss.max(1) as u32;
        Cc {
            algo,
            mss,
            cwnd: Cc::initial_window(mss),
            ssthresh: u32::MAX,
            ca_acked: 0,
            w_max: 0.0,
            k: 0.0,
            epoch: None,
            w_est: 0.0,
        }
    }

    /// RFC 6928 initial window: min(10·MSS, max(2·MSS, 14600)).
    pub fn initial_window(mss: u32) -> u32 {
        (10 * mss).min((2 * mss).max(14_600))
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algo
    }

    /// How many bytes may be in flight.
    pub fn window(&self) -> u32 {
        match self.algo {
            Algorithm::None => u32::MAX,
            _ => self.cwnd,
        }
    }

    pub fn cwnd(&self) -> u32 {
        self.cwnd
    }

    pub fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    pub fn in_slow_start(&self) -> bool {
        self.cwnd < self.ssthresh
    }

    /// `acked` new bytes were cumulatively acknowledged (outside recovery).
    pub fn on_ack(&mut self, acked: u32, now: Instant, srtt: Duration) {
        if acked == 0 || self.algo == Algorithm::None {
            return;
        }
        if self.in_slow_start() {
            // RFC 3465 appropriate byte counting with L = 2·MSS.
            self.cwnd = self.cwnd.saturating_add(acked.min(2 * self.mss));
            return;
        }
        match self.algo {
            Algorithm::Reno => {
                // +1 MSS per cwnd's worth of acknowledged bytes (one RTT).
                self.ca_acked += acked;
                if self.ca_acked >= self.cwnd {
                    self.ca_acked -= self.cwnd;
                    self.cwnd = self.cwnd.saturating_add(self.mss);
                }
            }
            Algorithm::Cubic => self.cubic_grow(acked, now, srtt),
            Algorithm::None => {}
        }
    }

    /// RFC 9438 §4.1–4.4.
    fn cubic_grow(&mut self, acked: u32, now: Instant, srtt: Duration) {
        let mss = self.mss as f64;
        let cwnd = self.cwnd as f64 / mss;
        let epoch = match self.epoch {
            Some(e) => e,
            None => {
                // First ACK of a new congestion-avoidance epoch.
                if cwnd < self.w_max {
                    self.k = ((self.w_max - cwnd) / C).cbrt();
                } else {
                    self.k = 0.0;
                    self.w_max = cwnd;
                }
                self.w_est = cwnd;
                self.epoch = Some(now);
                now
            }
        };
        let t = now.saturating_duration_since(epoch).as_secs_f64() + srtt.as_secs_f64();
        let target = (C * (t - self.k).powi(3) + self.w_max).clamp(cwnd, 1.5 * cwnd);

        let segs = acked as f64 / mss;
        let alpha = 3.0 * (1.0 - BETA) / (1.0 + BETA);
        self.w_est += alpha * segs / cwnd;

        let next = if self.w_est > target {
            self.w_est // Reno-friendly region: never slower than Reno
        } else {
            cwnd + (target - cwnd) / cwnd * segs
        };
        self.cwnd = ((next * mss) as u32).max(self.cwnd);
    }

    /// Loss detected by duplicate ACKs or SACK: multiplicative decrease.
    /// `flight` is the data outstanding when the loss was detected.
    pub fn on_congestion(&mut self, flight: u32) {
        match self.algo {
            Algorithm::None => {}
            Algorithm::Reno => {
                self.ssthresh = (flight / 2).max(2 * self.mss);
                self.cwnd = self.ssthresh;
            }
            Algorithm::Cubic => {
                let cwnd = self.cwnd as f64 / self.mss as f64;
                // Fast convergence: release bandwidth if we lost below the last peak.
                self.w_max = if cwnd < self.w_max {
                    cwnd * (1.0 + BETA) / 2.0
                } else {
                    cwnd
                };
                self.ssthresh = ((self.cwnd as f64 * BETA) as u32).max(2 * self.mss);
                self.cwnd = self.ssthresh;
                self.epoch = None;
            }
        }
        self.ca_acked = 0;
    }

    /// Retransmission timeout: decrease, then restart from one segment.
    pub fn on_timeout(&mut self, flight: u32) {
        if self.algo == Algorithm::None {
            return;
        }
        self.on_congestion(flight);
        self.cwnd = self.mss; // RFC 5681 loss window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSS: u16 = 1000;
    fn t0() -> Instant {
        use std::sync::OnceLock;
        static T: OnceLock<Instant> = OnceLock::new();
        *T.get_or_init(Instant::now)
    }

    #[test]
    fn initial_window_follows_rfc6928() {
        assert_eq!(Cc::initial_window(1460), 14_600);
        assert_eq!(Cc::initial_window(536), 5_360);
        assert_eq!(Cc::initial_window(9000), 18_000);
    }

    #[test]
    fn slow_start_doubles_per_rtt() {
        let mut cc = Cc::new(Algorithm::Reno, MSS);
        let start = cc.cwnd();
        // One RTT: every segment of the window is acked, one MSS at a time.
        for _ in 0..start / MSS as u32 {
            cc.on_ack(MSS as u32, t0(), Duration::from_millis(50));
        }
        assert_eq!(cc.cwnd(), 2 * start);
    }

    #[test]
    fn reno_adds_one_mss_per_rtt_in_avoidance() {
        let mut cc = Cc::new(Algorithm::Reno, MSS);
        cc.on_congestion(20_000); // ssthresh = cwnd = 10 000
        assert!(!cc.in_slow_start());
        let w = cc.cwnd();
        for _ in 0..w / MSS as u32 {
            cc.on_ack(MSS as u32, t0(), Duration::from_millis(50));
        }
        assert_eq!(cc.cwnd(), w + MSS as u32);
    }

    #[test]
    fn reno_halves_and_timeout_goes_to_one_segment() {
        let mut cc = Cc::new(Algorithm::Reno, MSS);
        cc.on_congestion(30_000);
        assert_eq!((cc.cwnd(), cc.ssthresh()), (15_000, 15_000));
        cc.on_timeout(15_000);
        assert_eq!((cc.cwnd(), cc.ssthresh()), (MSS as u32, 7_500));
        cc.on_congestion(1_000);
        assert_eq!(cc.ssthresh(), 2 * MSS as u32, "never below 2 MSS");
    }

    #[test]
    fn cubic_backs_off_to_70_percent_and_regrows_to_w_max() {
        let mut cc = Cc::new(Algorithm::Cubic, MSS);
        cc.cwnd = 100 * MSS as u32;
        cc.on_congestion(100 * MSS as u32);
        assert_eq!(cc.cwnd(), 70 * MSS as u32);
        // Simulate ~one window of ACKs every 100 ms for 10 s.
        let rtt = Duration::from_millis(100);
        let mut now = t0();
        let mut reached = None;
        for step in 0..100 {
            now += rtt;
            let w = cc.cwnd() / MSS as u32;
            for _ in 0..w {
                cc.on_ack(MSS as u32, now, rtt);
            }
            if reached.is_none() && cc.cwnd() >= 100 * MSS as u32 {
                reached = Some(step);
            }
        }
        // K = cbrt(30 / 0.4) ≈ 4.2 s: back at W_max after roughly K, not
        // immediately (concave) and not much later.
        let steps = reached.expect("regrew to W_max");
        assert!(
            (25..=50).contains(&steps),
            "reached W_max after {steps} RTTs"
        );
        assert!(cc.cwnd() > 100 * MSS as u32, "then probes beyond (convex)");
    }

    #[test]
    fn cubic_fast_convergence_lowers_w_max() {
        let mut cc = Cc::new(Algorithm::Cubic, MSS);
        cc.cwnd = 100 * MSS as u32;
        cc.on_congestion(0);
        cc.on_congestion(0); // second loss below the previous peak
        assert!((cc.w_max - 70.0 * (1.0 + BETA) / 2.0).abs() < 1e-9);
    }

    #[test]
    fn none_never_limits() {
        let mut cc = Cc::new(Algorithm::None, MSS);
        cc.on_timeout(1_000_000);
        assert_eq!(cc.window(), u32::MAX);
        assert_eq!("CuBiC".parse::<Algorithm>(), Ok(Algorithm::Cubic));
    }
}
