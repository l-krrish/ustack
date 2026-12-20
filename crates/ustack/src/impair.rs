//! Link impairment for the driver: drop, delay and reorder frames in both
//! directions, like `tc netem` but inside ustack (useful where netem is not
//! available, and it impairs both directions, which netem on the TAP's root
//! qdisc does not).
//!
//! Enabled with `USTACK_IMPAIR`, e.g.
//! `USTACK_IMPAIR="loss=0.05,delay=20ms,reorder=0.1,jitter=20ms,seed=7"`.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Impairment {
    /// Probability each frame is dropped.
    pub loss: f64,
    /// Fixed one-way delay added to every frame.
    pub delay: Duration,
    /// Probability a frame gets up to `jitter` extra delay (so others overtake it).
    pub reorder: f64,
    pub jitter: Duration,
    pub seed: u64,
}

impl Default for Impairment {
    fn default() -> Self {
        Impairment {
            loss: 0.0,
            delay: Duration::ZERO,
            reorder: 0.0,
            jitter: Duration::ZERO,
            seed: 1,
        }
    }
}

impl Impairment {
    pub fn is_none(&self) -> bool {
        self.loss == 0.0 && self.delay.is_zero() && (self.reorder == 0.0 || self.jitter.is_zero())
    }

    /// Parse `key=value` pairs separated by commas: `loss`, `reorder`
    /// (probabilities), `delay`, `jitter` (`20ms`, `1s` or bare milliseconds),
    /// `seed`. If `reorder` is set without `jitter`, jitter defaults to `delay`.
    pub fn parse(spec: &str) -> Result<Impairment, String> {
        let mut imp = Impairment::default();
        let mut jitter_set = false;
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (k, v) = part
                .split_once('=')
                .ok_or_else(|| format!("{part:?}: expected key=value"))?;
            let bad = |e: &dyn std::fmt::Display| format!("{part:?}: {e}");
            match k {
                "loss" => imp.loss = v.parse().map_err(|e| bad(&e))?,
                "reorder" => imp.reorder = v.parse().map_err(|e| bad(&e))?,
                "delay" => imp.delay = parse_duration(v).map_err(|e| bad(&e))?,
                "jitter" => {
                    imp.jitter = parse_duration(v).map_err(|e| bad(&e))?;
                    jitter_set = true;
                }
                "seed" => imp.seed = v.parse().map_err(|e| bad(&e))?,
                _ => {
                    return Err(format!(
                        "{k:?}: unknown key (loss, delay, reorder, jitter, seed)"
                    ));
                }
            }
        }
        if !(0.0..=1.0).contains(&imp.loss) || !(0.0..=1.0).contains(&imp.reorder) {
            return Err("loss and reorder must be between 0 and 1".into());
        }
        if imp.reorder > 0.0 && !jitter_set {
            imp.jitter = imp.delay;
        }
        Ok(imp)
    }

    /// From the `USTACK_IMPAIR` environment variable (none if unset).
    pub fn from_env() -> Result<Impairment, String> {
        match std::env::var("USTACK_IMPAIR") {
            Ok(spec) => Impairment::parse(&spec),
            Err(_) => Ok(Impairment::default()),
        }
    }
}

fn parse_duration(v: &str) -> Result<Duration, String> {
    let (num, unit) = match v.strip_suffix("ms") {
        Some(n) => (n, 1e-3),
        None => match v.strip_suffix('s') {
            Some(n) => (n, 1.0),
            None => (v, 1e-3),
        },
    };
    let x: f64 = num.parse().map_err(|e| format!("{e}"))?;
    if x < 0.0 {
        return Err("negative duration".into());
    }
    Ok(Duration::from_secs_f64(x * unit))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    /// From the wire into the stack.
    Rx,
    /// From the stack onto the wire.
    Tx,
}

/// A held frame: (release time, tiebreak, direction, bytes).
type Held = (Instant, u64, Direction, Vec<u8>);

/// Frames held back by an [`Impairment`], released by time.
#[derive(Debug)]
pub struct Impairer {
    imp: Impairment,
    rng: u64,
    queue: BinaryHeap<Reverse<Held>>,
    counter: u64,
    pub dropped: u64,
}

impl Impairer {
    pub fn new(imp: Impairment) -> Impairer {
        Impairer {
            imp,
            rng: imp.seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            queue: BinaryHeap::new(),
            counter: 0,
            dropped: 0,
        }
    }

    fn rand(&mut self) -> f64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Offer a frame. Returns it back if it should pass through right now;
    /// otherwise it was dropped or queued for later.
    pub fn offer(&mut self, dir: Direction, frame: Vec<u8>, now: Instant) -> Option<Vec<u8>> {
        if self.imp.is_none() {
            return Some(frame);
        }
        if self.rand() < self.imp.loss {
            self.dropped += 1;
            return None;
        }
        let mut d = self.imp.delay;
        if self.rand() < self.imp.reorder {
            d += self.imp.jitter.mul_f64(self.rand());
        }
        if d.is_zero() {
            return Some(frame);
        }
        self.counter += 1;
        self.queue
            .push(Reverse((now + d, self.counter, dir, frame)));
        None
    }

    /// When the next held frame is due.
    pub fn next_at(&self) -> Option<Instant> {
        self.queue.peek().map(|Reverse((t, ..))| *t)
    }

    /// Frames whose time has come, in order.
    pub fn due(&mut self, now: Instant) -> Vec<(Direction, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(Reverse((t, ..))) = self.queue.peek()
            && *t <= now
        {
            let Reverse((_, _, dir, f)) = self.queue.pop().unwrap();
            out.push((dir, f));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_specs() {
        let i = Impairment::parse("loss=0.05, delay=20ms, reorder=0.1").unwrap();
        assert_eq!(i.loss, 0.05);
        assert_eq!(i.delay, Duration::from_millis(20));
        assert_eq!(i.jitter, Duration::from_millis(20), "defaults to delay");
        assert_eq!(
            Impairment::parse("delay=1.5s").unwrap().delay,
            Duration::from_millis(1500)
        );
        assert_eq!(
            Impairment::parse("delay=7").unwrap().delay,
            Duration::from_millis(7)
        );
        assert!(Impairment::parse("loss=2").is_err());
        assert!(Impairment::parse("bogus=1").is_err());
        assert!(Impairment::parse("").unwrap().is_none());
    }

    #[test]
    fn none_passes_everything_through() {
        let mut q = Impairer::new(Impairment::default());
        assert_eq!(
            q.offer(Direction::Rx, vec![1], Instant::now()),
            Some(vec![1])
        );
    }

    #[test]
    fn delays_drops_and_reorders() {
        let imp = Impairment::parse("loss=0.2,delay=10ms,reorder=0.5,jitter=50ms,seed=3").unwrap();
        let mut q = Impairer::new(imp);
        let t0 = Instant::now();
        for i in 0..1000u32 {
            assert_eq!(q.offer(Direction::Tx, i.to_be_bytes().to_vec(), t0), None);
        }
        assert!(
            (150..250).contains(&q.dropped),
            "~20% dropped, got {}",
            q.dropped
        );
        assert!(q.due(t0 + Duration::from_millis(9)).is_empty());
        let out = q.due(t0 + Duration::from_secs(1));
        assert_eq!(out.len() as u64, 1000 - q.dropped);
        let order: Vec<u32> = out
            .iter()
            .map(|(_, f)| u32::from_be_bytes(f[..4].try_into().unwrap()))
            .collect();
        assert!(
            order.windows(2).any(|w| w[0] > w[1]),
            "some frames were reordered"
        );
    }
}
