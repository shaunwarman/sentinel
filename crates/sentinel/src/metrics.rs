//! Bounded in-memory time series: 10-second points for 1 hour and 5-minute
//! averages for 7 days per series, capped at a fixed number of series.

use std::collections::{HashMap, VecDeque};

pub const FINE_STEP: i64 = 10;
const FINE_POINTS: usize = 360; // 1 h
pub const COARSE_STEP: i64 = 300;
const COARSE_POINTS: usize = 7 * 24 * 12; // 7 d
pub const MAX_SERIES: usize = 2000;

#[derive(Debug, Default)]
struct Series {
    fine: VecDeque<(i64, f64)>,
    coarse: VecDeque<(i64, f64)>,
    bucket: Option<(i64, f64, u32)>,
}

impl Series {
    fn push(&mut self, ts: i64, v: f64) {
        if let Some(&(last, _)) = self.fine.back() {
            if ts <= last {
                // Same slot or clock went back: overwrite rather than reorder.
                if let Some(p) = self.fine.back_mut() {
                    p.1 = v;
                }
                return;
            }
        }
        if self.fine.len() == FINE_POINTS {
            self.fine.pop_front();
        }
        self.fine.push_back((ts, v));

        let slot = ts - ts.rem_euclid(COARSE_STEP);
        match &mut self.bucket {
            Some((s, sum, n)) if *s == slot => {
                *sum += v;
                *n += 1;
            }
            b => {
                if let Some((s, sum, n)) = b.take() {
                    if self.coarse.len() == COARSE_POINTS {
                        self.coarse.pop_front();
                    }
                    self.coarse.push_back((s, sum / n as f64));
                }
                *b = Some((slot, v, 1));
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct MetricStore {
    series: HashMap<String, Series>,
    pub dropped_series: u64,
}

/// `name{a=b,c=d}` -> `name`.
pub fn series_name(key: &str) -> &str {
    key.split_once('{').map_or(key, |(n, _)| n)
}

/// `name{a=b,c=d}` -> (`name`, [`a=b`, `c=d`]).
pub fn split_key(key: &str) -> (&str, Vec<&str>) {
    match key.split_once('{') {
        Some((n, rest)) => (
            n,
            rest.trim_end_matches('}')
                .split(',')
                .filter(|l| !l.is_empty())
                .collect(),
        ),
        None => (key, Vec::new()),
    }
}

/// Build a series key with labels sorted, so one series always has one key.
pub fn key(name: &str, labels: &[(&str, &str)]) -> String {
    if labels.is_empty() {
        return name.to_string();
    }
    let mut l: Vec<_> = labels.to_vec();
    l.sort();
    let inner: Vec<String> = l
        .iter()
        .map(|(k, v)| format!("{k}={}", sanitize(v)))
        .collect();
    format!("{name}{{{}}}", inner.join(","))
}

fn sanitize(v: &str) -> String {
    v.chars()
        .take(128)
        .map(|c| {
            if c == ',' || c == '}' || c == '{' || c == '=' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect()
}

impl MetricStore {
    pub fn record(&mut self, key: &str, ts: i64, value: f64) {
        if !value.is_finite() {
            return;
        }
        if let Some(s) = self.series.get_mut(key) {
            s.push(ts, value);
        } else if self.series.len() < MAX_SERIES {
            let mut s = Series::default();
            s.push(ts, value);
            self.series.insert(key.to_string(), s);
        } else {
            self.dropped_series += 1;
        }
    }

    pub fn latest(&self, key: &str) -> Option<(i64, f64)> {
        self.series.get(key).and_then(|s| s.fine.back().copied())
    }

    /// The value at `ts`: the newest point at or before it, from the fine ring,
    /// else the 5-minute ring. If history doesn't reach back that far, the
    /// oldest point there is (so counters compare against agent start).
    pub fn value_at(&self, key: &str, ts: i64) -> Option<f64> {
        let s = self.series.get(key)?;
        let at =
            |ring: &VecDeque<(i64, f64)>| ring.iter().rev().find(|(t, _)| *t <= ts).map(|p| p.1);
        if let Some(&(oldest, _)) = s.fine.front() {
            if oldest <= ts {
                return at(&s.fine);
            }
        }
        at(&s.coarse)
            .or_else(|| s.coarse.front().map(|p| p.1))
            .or_else(|| s.fine.front().map(|p| p.1))
    }

    pub fn range(&self, key: &str, since: i64) -> Vec<(i64, f64)> {
        self.series
            .get(key)
            .map(|s| {
                s.fine
                    .iter()
                    .filter(|(t, _)| *t >= since)
                    .copied()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Down-sampled view for incident context: one averaged point per `step` seconds.
    pub fn range_step(&self, key: &str, since: i64, step: i64) -> Vec<(i64, f64)> {
        let mut out: Vec<(i64, f64, u32)> = Vec::new();
        for (t, v) in self.range(key, since) {
            let slot = t - t.rem_euclid(step);
            match out.last_mut() {
                Some((s, sum, n)) if *s == slot => {
                    *sum += v;
                    *n += 1;
                }
                _ => out.push((slot, v, 1)),
            }
        }
        out.into_iter()
            .map(|(s, sum, n)| (s, round4(sum / n as f64)))
            .collect()
    }

    pub fn coarse(&self, key: &str) -> Vec<(i64, f64)> {
        self.series
            .get(key)
            .map(|s| s.coarse.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Keys matching a rule pattern: an exact key, or a bare name matching every label set.
    /// Keys matching a pattern: a bare name matches every label set;
    /// `name{a=b}` matches keys of that name carrying at least those labels.
    pub fn matching<'a>(&'a self, pattern: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        let (name, want) = split_key(pattern);
        self.series.keys().map(String::as_str).filter(move |k| {
            let (n, have) = split_key(k);
            n == name && want.iter().all(|w| have.contains(w))
        })
    }

    pub fn len(&self) -> usize {
        self.series.len()
    }

    pub fn is_empty(&self) -> bool {
        self.series.is_empty()
    }
}

pub fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_is_bounded() {
        let mut m = MetricStore::default();
        for i in 0..1000 {
            m.record("x", i * 10, i as f64);
        }
        assert_eq!(m.range("x", 0).len(), FINE_POINTS);
        assert_eq!(m.latest("x"), Some((9990, 999.0)));
        assert!(!m.coarse("x").is_empty());
    }

    #[test]
    fn series_cap() {
        let mut m = MetricStore::default();
        for i in 0..MAX_SERIES + 5 {
            m.record(&format!("s{i}"), 0, 1.0);
        }
        assert_eq!(m.len(), MAX_SERIES);
        assert_eq!(m.dropped_series, 5);
    }

    #[test]
    fn keys_and_matching() {
        let k = key("disk.used_ratio", &[("mount", "/var"), ("dev", "sda1")]);
        assert_eq!(k, "disk.used_ratio{dev=sda1,mount=/var}");
        let mut m = MetricStore::default();
        m.record(&k, 0, 0.5);
        m.record("disk.used_ratio{mount=/}", 0, 0.5);
        m.record("disk.inode_used_ratio{mount=/}", 0, 0.5);
        assert_eq!(m.matching("disk.used_ratio").count(), 2);
        assert_eq!(m.matching("disk.used_ratio{mount=/}").count(), 1);
        assert_eq!(
            m.matching("disk.used_ratio{dev=sda1}").count(),
            1,
            "label subset"
        );
        assert_eq!(m.matching("disk.used_ratio{dev=sdb1}").count(), 0);
    }
}
