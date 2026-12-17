//! Collectors: journald (units and kernel), tailed files, /proc, sysfs
//! hardware, root facts, and systemd over D-Bus.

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
    pub lines_per_sec: u32,
    second: i64,
    in_second: u32,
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
            lines_per_sec,
            second: 0,
            in_second: 0,
        }
    }

    /// Count one raw line; false if it is over the rate and must be dropped.
    pub fn admit(&mut self) -> bool {
        Stats::inc(&self.stats.lines_read);
        let now = now_unix();
        if now != self.second {
            self.second = now;
            self.in_second = 0;
        }
        self.in_second += 1;
        if self.in_second > self.lines_per_sec {
            Stats::inc(&self.stats.lines_dropped);
            return false;
        }
        true
    }

    pub fn push(&self, mut ev: Event) {
        if ev.msg.len() > self.line_max {
            Stats::inc(&self.stats.lines_truncated);
            ev.msg = truncate(ev.msg, self.line_max);
        }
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
