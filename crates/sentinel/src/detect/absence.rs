//! Silence is an alert: something that should keep happening stops.
//!
//! `series` (summed over every matching key) is zero for the whole `window`,
//! while `while_series`, if set, shows more than `while_min` activity in the
//! same window. Example: no delivery lines for 10 minutes while inbound mail
//! keeps arriving. It never fires for a series that has not been active since
//! the agent started, so a misconfigured name stays quiet instead of paging.

use std::collections::HashSet;

use super::Signal;
use crate::config::AbsenceConfig;
use crate::metrics::MetricStore;

pub struct AbsenceDetector {
    specs: Vec<AbsenceConfig>,
    active: HashSet<String>,
    started: i64,
}

fn sum(store: &MetricStore, pattern: &str, since: i64) -> (f64, bool) {
    let mut total = 0.0;
    let mut any = false;
    for k in store.matching(pattern) {
        for (_, v) in store.range(k, since) {
            total += v;
            any = true;
        }
    }
    (total, any)
}

impl AbsenceDetector {
    pub fn new(specs: Vec<AbsenceConfig>, now: i64) -> Self {
        Self {
            specs,
            active: HashSet::new(),
            started: now,
        }
    }

    pub fn set_specs(&mut self, specs: Vec<AbsenceConfig>) {
        self.specs = specs;
    }

    pub fn evaluate(&mut self, store: &MetricStore, now: i64) -> Vec<Signal> {
        let mut out = Vec::new();
        for s in &self.specs {
            let window = s.window.as_secs() as i64;
            let since = now - window;
            let (expected, have_points) = sum(store, &s.series, since);
            if expected > 0.0 {
                self.active.insert(s.name.clone());
                continue;
            }
            if !self.active.contains(&s.name) || now - self.started < window || !have_points {
                continue;
            }
            let busy = match &s.while_series {
                Some(w) => sum(store, w, since).0 > s.while_min,
                None => true,
            };
            if !busy {
                continue;
            }
            out.push(Signal {
                detector: "absence",
                key: s.name.clone(),
                severity: s.severity,
                series: Some(s.series.clone()),
                value: 0.0,
                expected: None,
                z: None,
                window: s.window,
                title: s
                    .title
                    .clone()
                    .unwrap_or_else(|| format!("{} stopped", s.series)),
                transport_sensitive: s.transport_sensitive,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn spec() -> AbsenceConfig {
        AbsenceConfig {
            name: "delivery-absence".into(),
            series: "log.pattern_count{pattern=delivered}".into(),
            window: Duration::from_secs(600),
            while_series: Some("log.pattern_count{pattern=inbound}".into()),
            while_min: 0.0,
            severity: sentinel_proto::Severity::Crit,
            title: Some("No deliveries while mail keeps arriving".into()),
            transport_sensitive: true,
        }
    }

    fn step(m: &mut MetricStore, t: i64, delivered: f64, inbound: f64) {
        m.record("log.pattern_count{pattern=delivered}", t, delivered);
        m.record("log.pattern_count{pattern=inbound}", t, inbound);
    }

    #[test]
    fn fires_only_when_expected_stops_and_inbound_continues() {
        let mut d = AbsenceDetector::new(vec![spec()], 0);
        let mut m = MetricStore::default();
        for t in (0..1200).step_by(10) {
            step(&mut m, t, 2.0, 3.0);
            assert!(d.evaluate(&m, t).is_empty());
        }
        // Deliveries stop; inbound continues.
        let mut fired = None;
        for t in (1200..2400).step_by(10) {
            step(&mut m, t, 0.0, 3.0);
            if !d.evaluate(&m, t).is_empty() && fired.is_none() {
                fired = Some(t);
            }
        }
        assert_eq!(fired, Some(1200 + 600), "after a full quiet window");
        // Inbound stops too: a quiet night, not an outage.
        for t in (2400..3600).step_by(10) {
            step(&mut m, t, 0.0, 0.0);
        }
        assert!(d.evaluate(&m, 3600).is_empty());
    }

    #[test]
    fn never_active_series_stays_quiet() {
        let mut d = AbsenceDetector::new(vec![spec()], 0);
        let mut m = MetricStore::default();
        for t in (0..3600).step_by(10) {
            step(&mut m, t, 0.0, 5.0);
        }
        assert!(d.evaluate(&m, 3600).is_empty());
    }
}
