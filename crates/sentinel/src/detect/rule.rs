//! Threshold rules with a `for` duration: fire when a series stays past its
//! warn or crit threshold for the whole duration.

use std::collections::HashMap;
use std::time::Duration;

use sentinel_proto::Severity;
use serde::Deserialize;

use super::Signal;
use crate::metrics::MetricStore;

/// A point older than this does not count as breaching (collector stalled).
const STALE_AFTER: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum Op {
    #[default]
    #[serde(rename = ">")]
    Above,
    #[serde(rename = "<")]
    Below,
}

impl Op {
    fn breach(self, value: f64, threshold: f64) -> bool {
        match self {
            Op::Above => value > threshold,
            Op::Below => value < threshold,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuleSpec {
    pub name: String,
    /// Exact series key, or a bare series name to evaluate every label set.
    pub series: String,
    pub warn: Option<f64>,
    pub crit: Option<f64>,
    pub for_: Duration,
    pub op: Op,
    pub title: Option<String>,
    pub transport_sensitive: bool,
}

fn builtin(
    name: &str,
    series: &str,
    warn: f64,
    crit: Option<f64>,
    for_s: u64,
    title: &str,
) -> RuleSpec {
    RuleSpec {
        name: name.into(),
        series: series.into(),
        warn: Some(warn),
        crit,
        for_: Duration::from_secs(for_s),
        op: Op::Above,
        title: Some(title.into()),
        transport_sensitive: false,
    }
}

/// Host rules every agent runs unless the config overrides or disables them by name.
pub fn builtin_rules() -> Vec<RuleSpec> {
    vec![
        builtin(
            "disk-usage",
            "disk.used_ratio",
            0.85,
            Some(0.93),
            60,
            "Disk usage high",
        ),
        builtin(
            "inode-usage",
            "disk.inode_used_ratio",
            0.85,
            Some(0.93),
            60,
            "Inode usage high",
        ),
        builtin(
            "memory-pressure",
            "psi.memory.some_avg60",
            20.0,
            None,
            300,
            "Memory pressure",
        ),
        builtin(
            "fd-usage",
            "fd.used_ratio",
            0.80,
            Some(0.95),
            60,
            "File descriptors nearly exhausted",
        ),
        builtin(
            "net-errors",
            "net.errors_per_s",
            0.1,
            None,
            300,
            "Network interface errors rising",
        ),
    ]
}

#[derive(Debug, Default, Clone, Copy)]
struct Since {
    warn: Option<i64>,
    crit: Option<i64>,
}

#[derive(Debug, Default)]
pub struct RuleDetector {
    rules: Vec<RuleSpec>,
    state: HashMap<(String, String), Since>,
}

impl RuleDetector {
    pub fn new(rules: Vec<RuleSpec>) -> Self {
        Self {
            rules,
            state: HashMap::new(),
        }
    }

    pub fn set_rules(&mut self, rules: Vec<RuleSpec>) {
        if rules != self.rules {
            self.state
                .retain(|(name, _), _| rules.iter().any(|r| &r.name == name));
            self.rules = rules;
        }
    }

    pub fn evaluate(&mut self, store: &MetricStore, now: i64) -> Vec<Signal> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for rule in &self.rules {
            for key in store.matching(&rule.series) {
                let id = (rule.name.clone(), key.to_string());
                seen.insert(id.clone());
                let st = self.state.entry(id).or_default();
                let Some((ts, v)) = store.latest(key) else {
                    continue;
                };
                let fresh = now - ts <= STALE_AFTER;
                let track = |since: &mut Option<i64>, thr: Option<f64>| match thr {
                    Some(t) if fresh && rule.op.breach(v, t) => {
                        since.get_or_insert(ts);
                    }
                    _ => *since = None,
                };
                track(&mut st.warn, rule.warn);
                track(&mut st.crit, rule.crit);
                let held = |since: Option<i64>| {
                    since.is_some_and(|s| now - s >= rule.for_.as_secs() as i64)
                };
                let fired = if held(st.crit) {
                    Some((Severity::Crit, rule.crit))
                } else if held(st.warn) {
                    Some((Severity::Warn, rule.warn))
                } else {
                    None
                };
                if let Some((severity, expected)) = fired {
                    out.push(Signal {
                        detector: "rule",
                        key: format!("{}:{key}", rule.name),
                        severity,
                        series: Some(key.to_string()),
                        value: v,
                        expected,
                        z: None,
                        window: rule.for_,
                        title: title(rule, key),
                        transport_sensitive: rule.transport_sensitive,
                    });
                }
            }
        }
        self.state.retain(|k, _| seen.contains(k));
        out
    }
}

fn title(rule: &RuleSpec, key: &str) -> String {
    let base = rule
        .title
        .clone()
        .unwrap_or_else(|| format!("Rule {}", rule.name));
    match key.split_once('{') {
        // A bare-name rule covers many label sets; say which one fired.
        Some((_, labels)) if !rule.series.contains('{') => {
            format!("{base} ({})", labels.trim_end_matches('}'))
        }
        _ => base,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(for_s: u64) -> RuleSpec {
        RuleSpec {
            name: "disk".into(),
            series: "disk.used_ratio".into(),
            warn: Some(0.85),
            crit: Some(0.93),
            for_: Duration::from_secs(for_s),
            op: Op::Above,
            title: Some("Disk usage high".into()),
            transport_sensitive: false,
        }
    }

    #[test]
    fn fires_after_for_and_escalates() {
        let mut d = RuleDetector::new(vec![rule(60)]);
        let mut m = MetricStore::default();
        let k = "disk.used_ratio{mount=/}";
        m.record(k, 0, 0.90);
        assert!(d.evaluate(&m, 0).is_empty());
        m.record(k, 50, 0.90);
        assert!(d.evaluate(&m, 50).is_empty());
        m.record(k, 60, 0.95);
        let s = d.evaluate(&m, 60);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].severity, Severity::Warn);
        assert_eq!(s[0].title, "Disk usage high (mount=/)");
        m.record(k, 120, 0.95);
        assert_eq!(d.evaluate(&m, 120)[0].severity, Severity::Crit);
        // Dropping below resets the timer.
        m.record(k, 130, 0.10);
        assert!(d.evaluate(&m, 130).is_empty());
        m.record(k, 140, 0.95);
        assert!(d.evaluate(&m, 140).is_empty());
    }

    #[test]
    fn stale_points_do_not_fire() {
        let mut d = RuleDetector::new(vec![rule(0)]);
        let mut m = MetricStore::default();
        m.record("disk.used_ratio{mount=/}", 0, 0.99);
        assert_eq!(d.evaluate(&m, 0).len(), 1);
        assert!(d.evaluate(&m, 600).is_empty());
    }

    #[test]
    fn below_operator() {
        let mut r = rule(0);
        r.op = Op::Below;
        r.warn = Some(0.2);
        r.crit = None;
        let mut d = RuleDetector::new(vec![r]);
        let mut m = MetricStore::default();
        m.record("disk.used_ratio", 0, 0.1);
        assert_eq!(d.evaluate(&m, 0)[0].severity, Severity::Warn);
    }
}
