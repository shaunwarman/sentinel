//! Collectors: journald (units and kernel), tailed files, /proc, sysfs
//! hardware, root facts, and systemd over D-Bus.

pub mod changes;
pub mod files;
pub mod hardware;
pub mod journald;
pub mod procfs;
pub mod systemd;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::event::{truncate, Event};
use crate::metrics::MetricStore;
use crate::now_unix;
use crate::redact::Redactor;
use crate::stats::Stats;

/// Where every log source hands its events: enforces the per-source line rate,
/// the line-length cap and redaction, then queues for the main loop.
pub struct Intake {
    pub redactor: Arc<Redactor>,
    pub stats: Arc<Stats>,
    pub tx: mpsc::Sender<Event>,
    pub line_max: usize,
    sampler: Sampler,
    /// Weight for the line just admitted: 1 normally, `STORM_SAMPLE` in a storm.
    weight: u32,
}

/// In a storm, one line in this many is kept and stands for the rest.
pub const STORM_SAMPLE: u32 = 50;

/// Storm mode: past `lines_per_sec` in one second, only every
/// `STORM_SAMPLE`th line is admitted, carrying that weight, so rates and
/// template counts stay close to the truth while parsing work stays bounded.
#[derive(Debug, Clone)]
pub struct Sampler {
    lines_per_sec: u32,
    second: i64,
    in_second: u32,
}

impl Sampler {
    pub fn new(lines_per_sec: u32) -> Self {
        Self {
            lines_per_sec: lines_per_sec.max(1),
            second: i64::MIN,
            in_second: 0,
        }
    }

    /// The weight to give this line, or None to skip it.
    pub fn admit(&mut self, now: i64) -> Option<u32> {
        if now != self.second {
            self.second = now;
            self.in_second = 0;
        }
        self.in_second = self.in_second.saturating_add(1);
        if self.in_second <= self.lines_per_sec {
            Some(1)
        } else if (self.in_second - self.lines_per_sec) % STORM_SAMPLE == 0 {
            Some(STORM_SAMPLE)
        } else {
            None
        }
    }
}

impl Intake {
    pub fn new(
        redactor: Arc<Redactor>,
        stats: Arc<Stats>,
        tx: mpsc::Sender<Event>,
        line_max: usize,
        lines_per_sec: u32,
    ) -> Self {
        Self {
            redactor,
            stats,
            tx,
            line_max,
            sampler: Sampler::new(lines_per_sec),
            weight: 1,
        }
    }

    /// Count one raw line; false if storm sampling skips it.
    pub fn admit(&mut self) -> bool {
        self.admit_at(now_unix())
    }

    fn admit_at(&mut self, now: i64) -> bool {
        Stats::inc(&self.stats.lines_read);
        match self.sampler.admit(now) {
            Some(w) => {
                self.weight = w;
                true
            }
            None => {
                Stats::inc(&self.stats.lines_sampled);
                false
            }
        }
    }

    pub fn push(&self, mut ev: Event) {
        if ev.msg.len() > self.line_max {
            Stats::inc(&self.stats.lines_truncated);
            ev.msg = truncate(ev.msg, self.line_max);
        }
        ev.weight = self.weight;
        ev.msg = self.redactor.redact(&ev.msg);
        for v in ev.fields.values_mut() {
            *v = self.redactor.redact(v);
        }
        if self.tx.try_send(ev).is_err() {
            Stats::inc(&self.stats.lines_dropped);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Gauge {
    value: f64,
    at: i64,
    valid_for: i64,
}

/// Latest results from tasks that run on their own schedule (checks, D-Bus).
/// The main loop writes every still-valid gauge into the metric store on each
/// tick, so a rule's `for` counts consecutive results, and a stalled task's
/// results expire instead of looking current forever.
#[derive(Clone, Default)]
pub struct Gauges(Arc<Mutex<HashMap<String, Gauge>>>);

impl Gauges {
    pub fn set(&self, key: String, value: f64, valid_for: Duration) {
        let g = Gauge {
            value,
            at: now_unix(),
            valid_for: valid_for.as_secs() as i64,
        };
        self.0.lock().expect("gauges lock").insert(key, g);
    }

    pub fn flush(&self, store: &mut MetricStore, now: i64) {
        let mut map = self.0.lock().expect("gauges lock");
        map.retain(|_, g| now - g.at <= g.valid_for);
        for (k, g) in map.iter() {
            store.record(k, now, g.value);
        }
    }

    pub fn get(&self, key: &str) -> Option<f64> {
        self.0
            .lock()
            .expect("gauges lock")
            .get(key)
            .map(|g| g.value)
    }
}

#[cfg(test)]
mod intake_tests {
    use super::*;

    #[test]
    fn storm_sampling_keeps_weighted_one_in_n() {
        let (tx, _rx) = mpsc::channel(1);
        let r = Arc::new(Redactor::new(vec![0; 32], &[]).unwrap());
        let mut i = Intake::new(r, Arc::new(Stats::default()), tx, 1024, 100);
        let mut weight = 0u64;
        for _ in 0..10_100 {
            if i.admit_at(7) {
                weight += i.weight as u64;
            }
        }
        assert_eq!(weight, 10_100, "weights account for every line");
        assert_eq!(
            i.stats
                .lines_sampled
                .load(std::sync::atomic::Ordering::Relaxed),
            10_000 - 200
        );
        assert!(i.admit_at(8) && i.weight == 1, "next second starts fresh");
    }
}
