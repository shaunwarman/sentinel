//! The agent's own counters. They ride along in every heartbeat.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct Stats {
    pub lines_read: AtomicU64,
    pub lines_dropped: AtomicU64,
    pub lines_sampled: AtomicU64,
    pub templates: AtomicU64,
    pub baseline_series: AtomicU64,
    pub lines_truncated: AtomicU64,
    pub lines_unparsed: AtomicU64,
    pub collector_restarts: AtomicU64,
    pub detector_us: AtomicU64,
    pub outbox_depth: AtomicU64,
    pub outbox_bytes: AtomicU64,
    pub outbox_oldest_s: AtomicU64,
    pub send_ok: AtomicU64,
    pub send_fail: AtomicU64,
    pub render_errors: AtomicU64,
    pub fallback_ok: AtomicU64,
    pub fallback_fail: AtomicU64,
    pub ping_ok: AtomicU64,
    pub ping_fail: AtomicU64,
    pub dropped_info: AtomicU64,
    pub dropped_warn: AtomicU64,
    pub series: AtomicU64,
    pub series_dropped: AtomicU64,
    pub rss_bytes: AtomicU64,
    /// Unix time of the main loop's last tick; the liveness signal for pings.
    pub last_tick: AtomicI64,
}

impl Stats {
    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    pub fn set(c: &AtomicU64, n: u64) {
        c.store(n, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> BTreeMap<String, u64> {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        [
            ("lines_read", g(&self.lines_read)),
            ("lines_dropped", g(&self.lines_dropped)),
            ("lines_sampled", g(&self.lines_sampled)),
            ("templates", g(&self.templates)),
            ("baseline_series", g(&self.baseline_series)),
            ("lines_truncated", g(&self.lines_truncated)),
            ("lines_unparsed", g(&self.lines_unparsed)),
            ("collector_restarts", g(&self.collector_restarts)),
            ("detector_us", g(&self.detector_us)),
            ("outbox_depth", g(&self.outbox_depth)),
            ("outbox_bytes", g(&self.outbox_bytes)),
            ("outbox_oldest_s", g(&self.outbox_oldest_s)),
            ("send_ok", g(&self.send_ok)),
            ("send_fail", g(&self.send_fail)),
            ("render_errors", g(&self.render_errors)),
            ("fallback_ok", g(&self.fallback_ok)),
            ("fallback_fail", g(&self.fallback_fail)),
            ("ping_ok", g(&self.ping_ok)),
            ("ping_fail", g(&self.ping_fail)),
            ("dropped_info", g(&self.dropped_info)),
            ("dropped_warn", g(&self.dropped_warn)),
            ("series", g(&self.series)),
            ("series_dropped", g(&self.series_dropped)),
            ("rss_bytes", g(&self.rss_bytes)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }
}
