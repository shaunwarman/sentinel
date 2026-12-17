//! Seasonal baselines: for a series, the median and MAD of the same hour of
//! the week over the last 4 weeks (5-minute means, so up to 48 samples). It
//! fires when the robust z-score of the last 5 minutes stays past `z` for
//! `checks` consecutive one-minute checks, after `warmup` (7 days) of data.
//!
//! Storage: one ring of 5-minute means per series covering 5 weeks
//! (10 080 × f32 = 40 KB), capped at `MAX_SERIES`. Gaps (agent down) are
//! cleared so a stale value is never mistaken for a fresh one.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::Duration;

use super::Signal;
use crate::config::{BaselineConfig, Direction};
use crate::metrics::{split_key, MetricStore};

const BUCKET: i64 = 300;
const RING: usize = 35 * 288; // 5 weeks of 5-minute buckets
const WEEK: i64 = 7 * 86400;
const WEEKS: i64 = 4;
const PER_HOUR: i64 = 3600 / BUCKET;
/// Fewer reference samples than one week's worth of the hour: don't judge.
const MIN_SAMPLES: usize = PER_HOUR as usize;
pub const MAX_SERIES: usize = 128;
const MAGIC: &[u8; 8] = b"SNTLBL01";

pub fn builtin_baselines() -> Vec<BaselineConfig> {
    vec![BaselineConfig {
        name: "error-rate".into(),
        series: "log.lines_per_s{level=error}".into(),
        z: 4.0,
        direction: Direction::Above,
        // Ignore wobble under 3 errors a minute.
        min_delta: 0.05,
        checks: 3,
        warmup: Duration::from_secs(7 * 86400),
        severity: sentinel_proto::Severity::Warn,
        title: Some("Unusual error rate".into()),
        transport_sensitive: false,
        enabled: true,
    }]
}

struct Ring {
    first_seen: i64,
    last_bucket: i64,
    acc: (i64, f64, u32),
    slots: Vec<f32>,
}

impl Ring {
    fn new(now: i64) -> Self {
        let b = now.div_euclid(BUCKET);
        Self {
            first_seen: now,
            last_bucket: b,
            acc: (b, 0.0, 0),
            slots: vec![f32::NAN; RING],
        }
    }

    fn idx(b: i64) -> usize {
        b.rem_euclid(RING as i64) as usize
    }

    /// Clear buckets after `last_bucket` up to (not including) `until`.
    fn clear_gap(&mut self, until: i64) {
        let from = self.last_bucket + 1;
        for b in from.max(until - RING as i64)..until {
            self.slots[Self::idx(b)] = f32::NAN;
        }
    }

    fn push(&mut self, t: i64, v: f64) {
        let b = t.div_euclid(BUCKET);
        if b < self.acc.0 {
            return; // clock went back: ignore until it catches up
        }
        if b != self.acc.0 {
            if self.acc.2 > 0 {
                self.slots[Self::idx(self.acc.0)] = (self.acc.1 / self.acc.2 as f64) as f32;
                self.last_bucket = self.acc.0;
            }
            self.clear_gap(b);
            self.acc = (b, 0.0, 0);
        }
        self.acc.1 += v;
        self.acc.2 += 1;
    }

    /// Same hour of the week, 1..=4 weeks back.
    fn reference(&self, now: i64) -> Vec<f64> {
        let hour_start = now - now.rem_euclid(3600);
        let mut out = Vec::with_capacity((WEEKS * PER_HOUR) as usize);
        for w in 1..=WEEKS {
            let b0 = (hour_start - w * WEEK).div_euclid(BUCKET);
            for b in b0..b0 + PER_HOUR {
                let v = self.slots[Self::idx(b)];
                if !v.is_nan() {
                    out.push(v as f64);
                }
            }
        }
        out
    }
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(f64::total_cmp);
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

/// (median, robust scale = 1.4826 × MAD, floored so flat series stay judgeable).
pub fn robust(mut v: Vec<f64>) -> (f64, f64) {
    let med = median(&mut v);
    let mut dev: Vec<f64> = v.iter().map(|x| (x - med).abs()).collect();
    let mad = median(&mut dev);
    let scale = (1.4826 * mad).max(med.abs() * 0.05).max(1e-6);
    (med, scale)
}

pub struct BaselineDetector {
    specs: Vec<BaselineConfig>,
    rings: HashMap<String, Ring>,
    streak: HashMap<(String, String), u32>,
    last_eval: i64,
    firing: Vec<Signal>,
    pub dropped_series: u64,
}

impl BaselineDetector {
    pub fn new(specs: Vec<BaselineConfig>) -> Self {
        Self {
            specs,
            rings: HashMap::new(),
            streak: HashMap::new(),
            last_eval: i64::MIN,
            firing: Vec::new(),
            dropped_series: 0,
        }
    }

    pub fn set_specs(&mut self, specs: Vec<BaselineConfig>) {
        self.specs = specs;
        self.streak.clear();
    }

    /// Feed the latest value of every tracked series. Call every tick.
    pub fn observe(&mut self, store: &MetricStore, now: i64) {
        for spec in &self.specs {
            for key in store.matching(&spec.series) {
                let Some((ts, v)) = store.latest(key) else {
                    continue;
                };
                if now - ts > 60 {
                    continue;
                }
                if !self.rings.contains_key(key) {
                    if self.rings.len() >= MAX_SERIES {
                        self.dropped_series += 1;
                        continue;
                    }
                    self.rings.insert(key.to_string(), Ring::new(now));
                }
                if let Some(r) = self.rings.get_mut(key) {
                    r.push(now, v);
                }
            }
        }
    }

    pub fn evaluate(&mut self, store: &MetricStore, now: i64) -> Vec<Signal> {
        if now.saturating_sub(self.last_eval) < 60 {
            return self.firing.clone();
        }
        self.last_eval = now;
        let mut out = Vec::new();
        for spec in &self.specs {
            for (key, ring) in &self.rings {
                let (name, labels) = split_key(key);
                let (want_name, want) = split_key(&spec.series);
                if name != want_name || !want.iter().all(|w| labels.contains(w)) {
                    continue;
                }
                let id = (spec.name.clone(), key.clone());
                if now - ring.first_seen < spec.warmup.as_secs() as i64 {
                    continue;
                }
                let refs = ring.reference(now);
                if refs.len() < MIN_SAMPLES {
                    continue;
                }
                let recent = store.range(key, now - BUCKET);
                if recent.is_empty() {
                    continue;
                }
                let x = recent.iter().map(|p| p.1).sum::<f64>() / recent.len() as f64;
                let (med, scale) = robust(refs);
                let z = (x - med) / scale;
                let out_of_band = match spec.direction {
                    Direction::Above => z > spec.z,
                    Direction::Below => z < -spec.z,
                    Direction::Both => z.abs() > spec.z,
                } && (x - med).abs() >= spec.min_delta;
                let streak = self.streak.entry(id).or_default();
                *streak = if out_of_band { *streak + 1 } else { 0 };
                if *streak >= spec.checks {
                    let base = spec
                        .title
                        .clone()
                        .unwrap_or_else(|| format!("Unusual {name}"));
                    let title = if labels.is_empty() {
                        base
                    } else {
                        format!("{base} ({})", labels.join(","))
                    };
                    out.push(Signal {
                        detector: "baseline",
                        key: format!("{}:{key}", spec.name),
                        severity: spec.severity,
                        series: Some(key.clone()),
                        value: x,
                        expected: Some((med * 10_000.0).round() / 10_000.0),
                        z: Some((z * 10.0).round() / 10.0),
                        window: Duration::from_secs(BUCKET as u64),
                        title,
                        transport_sensitive: spec.transport_sensitive,
                    });
                }
            }
        }
        self.firing = out.clone();
        out
    }

    pub fn tracked(&self) -> usize {
        self.rings.len()
    }

    /// Compact binary: magic, then per series: key, first_seen, last_bucket, 10 080 f32.
    pub fn save(&self, w: &mut impl Write) -> std::io::Result<()> {
        w.write_all(MAGIC)?;
        w.write_all(&(self.rings.len() as u32).to_le_bytes())?;
        for (k, r) in &self.rings {
            w.write_all(&(k.len() as u16).to_le_bytes())?;
            w.write_all(k.as_bytes())?;
            w.write_all(&r.first_seen.to_le_bytes())?;
            // Flush the open bucket as part of the saved state.
            let (last, slots) = if r.acc.2 > 0 {
                let mut s = r.slots.clone();
                s[Ring::idx(r.acc.0)] = (r.acc.1 / r.acc.2 as f64) as f32;
                (r.acc.0, s)
            } else {
                (r.last_bucket, r.slots.clone())
            };
            w.write_all(&last.to_le_bytes())?;
            for v in slots {
                w.write_all(&v.to_le_bytes())?;
            }
        }
        Ok(())
    }

    pub fn load(&mut self, r: &mut impl Read, now: i64) -> std::io::Result<()> {
        let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "bad baseline file");
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(bad());
        }
        let mut b4 = [0u8; 4];
        r.read_exact(&mut b4)?;
        let n = u32::from_le_bytes(b4) as usize;
        if n > MAX_SERIES {
            return Err(bad());
        }
        let mut rings = HashMap::new();
        for _ in 0..n {
            let mut b2 = [0u8; 2];
            r.read_exact(&mut b2)?;
            let mut key = vec![0u8; u16::from_le_bytes(b2) as usize];
            r.read_exact(&mut key)?;
            let key = String::from_utf8(key).map_err(|_| bad())?;
            let mut b8 = [0u8; 8];
            r.read_exact(&mut b8)?;
            let first_seen = i64::from_le_bytes(b8);
            r.read_exact(&mut b8)?;
            let last_bucket = i64::from_le_bytes(b8);
            let mut raw = vec![0u8; RING * 4];
            r.read_exact(&mut raw)?;
            let slots = raw
                .chunks_exact(4)
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            let mut ring = Ring {
                first_seen,
                last_bucket,
                acc: (last_bucket + 1, 0.0, 0),
                slots,
            };
            // Everything between the save and now is a gap.
            let nowb = now.div_euclid(BUCKET);
            ring.clear_gap(nowb);
            ring.acc = (nowb, 0.0, 0);
            rings.insert(key, ring);
        }
        self.rings = rings;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(warmup_days: u64) -> BaselineConfig {
        let mut b = builtin_baselines().remove(0);
        b.series = "bounce.rate".into();
        b.min_delta = 0.0;
        b.warmup = Duration::from_secs(warmup_days * 86400);
        b
    }

    /// Feed a daily-seasonal series for `days`, one point a minute.
    fn feed(
        d: &mut BaselineDetector,
        m: &mut MetricStore,
        from: i64,
        to: i64,
        f: impl Fn(i64) -> f64,
    ) {
        let mut t = from;
        while t < to {
            m.record("bounce.rate", t, f(t));
            d.observe(m, t);
            t += 60;
        }
    }

    fn seasonal(t: i64) -> f64 {
        // Busy 09-17 UTC, quiet otherwise, with a little jitter.
        let h = (t / 3600) % 24;
        let jitter = ((t / 60) % 7) as f64 * 0.001;
        if (9..17).contains(&h) {
            0.05 + jitter
        } else {
            0.01 + jitter
        }
    }

    #[test]
    fn robust_stats() {
        let (m, s) = robust(vec![1.0, 2.0, 3.0, 4.0, 100.0]);
        assert_eq!(m, 3.0);
        assert!((s - 1.4826).abs() < 1e-9);
        let (_, s) = robust(vec![0.0; 10]);
        assert!(s > 0.0, "flat series still has a scale");
    }

    #[test]
    fn seasonal_normal_is_quiet_and_anomaly_fires_after_three_checks() {
        let mut d = BaselineDetector::new(vec![spec(7)]);
        let mut m = MetricStore::default();
        let start = 0;
        let end = 15 * 86400 + 12 * 3600; // day 15, midday
        feed(&mut d, &mut m, start, end, seasonal);
        assert!(
            d.evaluate(&m, end).is_empty(),
            "busy hours match their own history"
        );
        // Night-time value during the day would be low, not high: also fine for Above.
        // Now a jump to 0.3 for a few minutes.
        let mut fired_at = None;
        for i in 0..10 {
            let t = end + i * 60;
            m.record("bounce.rate", t, 0.3);
            d.observe(&m, t);
            let s = d.evaluate(&m, t);
            if !s.is_empty() && fired_at.is_none() {
                fired_at = Some(i);
                assert!(s[0].z.unwrap() > 4.0);
                assert_eq!(s[0].detector, "baseline");
            }
        }
        // The 5-minute mean crosses quickly; three consecutive checks are needed.
        assert!(fired_at.is_some_and(|i| i >= 2), "{fired_at:?}");
    }

    #[test]
    fn warmup_blocks_firing() {
        let mut d = BaselineDetector::new(vec![spec(30)]);
        let mut m = MetricStore::default();
        let end = 15 * 86400;
        feed(&mut d, &mut m, 0, end, seasonal);
        for i in 0..5 {
            m.record("bounce.rate", end + i * 60, 5.0);
            assert!(d.evaluate(&m, end + i * 60).is_empty());
        }
    }

    #[test]
    fn save_load_roundtrip_and_gap_clearing() {
        let mut d = BaselineDetector::new(vec![spec(7)]);
        let mut m = MetricStore::default();
        feed(&mut d, &mut m, 0, 3 * 3600, |_| 0.5);
        let mut buf = Vec::new();
        d.save(&mut buf).unwrap();
        let mut r = BaselineDetector::new(vec![spec(7)]);
        r.load(&mut buf.as_slice(), 3 * 3600).unwrap();
        assert_eq!(r.tracked(), 1);
        let ring = r.rings.values().next().unwrap();
        assert_eq!(ring.slots[Ring::idx(3600 / BUCKET)], 0.5);
        // Loading two weeks later clears everything in between.
        let mut r2 = BaselineDetector::new(vec![spec(7)]);
        r2.load(&mut buf.as_slice(), 3 * 3600 + 14 * 86400).unwrap();
        let ring = r2.rings.values().next().unwrap();
        assert_eq!(ring.slots[Ring::idx(3600 / BUCKET)], 0.5, "old data kept");
        assert!(
            ring.slots[Ring::idx((3 * 3600 + 86400) / BUCKET)].is_nan(),
            "gap cleared"
        );
        assert!(r.load(&mut &b"garbage!"[..], 0).is_err());
    }
}
