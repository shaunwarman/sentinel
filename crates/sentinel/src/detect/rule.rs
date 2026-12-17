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
    /// Compare `latest - value change_over ago` instead of the value itself.
    pub change_over: Option<Duration>,
    pub transport_sensitive: bool,
}

/// Compact builder for the built-in rule table.
struct B(RuleSpec);

fn rule(name: &str, series: &str, title: &str) -> B {
    B(RuleSpec {
        name: name.into(),
        series: series.into(),
        warn: None,
        crit: None,
        for_: Duration::ZERO,
        op: Op::Above,
        title: Some(title.into()),
        change_over: None,
        transport_sensitive: false,
    })
}

impl B {
    fn warn(mut self, v: f64) -> Self {
        self.0.warn = Some(v);
        self
    }
    fn crit(mut self, v: f64) -> Self {
        self.0.crit = Some(v);
        self
    }
    fn for_s(mut self, s: u64) -> Self {
        self.0.for_ = Duration::from_secs(s);
        self
    }
    fn below(mut self) -> Self {
        self.0.op = Op::Below;
        self
    }
    fn change_over_s(mut self, s: u64) -> Self {
        self.0.change_over = Some(Duration::from_secs(s));
        self
    }
    fn mail(mut self) -> Self {
        self.0.transport_sensitive = true;
        self
    }
}

const H: u64 = 3600;

/// Rules every agent runs unless the config overrides or disables them by name.
/// Thresholds are starting values, to be tuned during shadow mode.
pub fn builtin_rules() -> Vec<RuleSpec> {
    [
        // Host
        rule("disk-usage", "disk.used_ratio", "Disk usage high")
            .warn(0.85)
            .crit(0.93)
            .for_s(60),
        rule("inode-usage", "disk.inode_used_ratio", "Inode usage high")
            .warn(0.85)
            .crit(0.93)
            .for_s(60),
        rule(
            "memory-pressure",
            "psi.memory.some_avg60",
            "Memory pressure",
        )
        .warn(20.0)
        .for_s(300),
        rule(
            "fd-usage",
            "fd.used_ratio",
            "File descriptors nearly exhausted",
        )
        .warn(0.80)
        .crit(0.95)
        .for_s(60),
        rule("clock-offset", "clock.offset_ms_abs", "Clock offset")
            .warn(500.0)
            .for_s(60),
        // Network
        rule(
            "net-errors",
            "net.errors_per_s",
            "Network interface errors rising",
        )
        .warn(0.1)
        .for_s(300),
        rule("link-down", "net.link_down", "Network link down")
            .crit(0.5)
            .for_s(30),
        // Hardware
        rule("raid-degraded", "raid.degraded", "RAID array degraded").crit(0.5),
        rule(
            "edac-corrected",
            "edac.ce_count",
            "Corrected memory errors rising",
        )
        .warn(0.0)
        .change_over_s(H),
        rule(
            "edac-uncorrected",
            "edac.ue_count",
            "Uncorrected memory error",
        )
        .crit(0.0)
        .change_over_s(24 * H),
        rule(
            "hw-temperature",
            "hwmon.temp_over_high",
            "Temperature above sensor high mark",
        )
        .warn(0.0)
        .for_s(120),
        rule(
            "smart-failed",
            "smart.health_failed",
            "Disk health check failed",
        )
        .crit(0.5),
        rule(
            "smart-reallocated",
            "smart.reallocated",
            "Disk reallocated sectors rising",
        )
        .warn(0.0)
        .change_over_s(24 * H),
        rule(
            "smart-pending",
            "smart.pending",
            "Disk pending sectors rising",
        )
        .warn(0.0)
        .change_over_s(24 * H),
        rule(
            "smart-media-errors",
            "smart.media_errors",
            "NVMe media errors rising",
        )
        .warn(0.0)
        .change_over_s(24 * H),
        rule("smart-wear", "smart.wear_pct", "SSD nearly worn out").warn(90.0),
        rule(
            "root-facts-stale",
            "root_facts.age_s",
            "Root facts timer not running",
        )
        .warn(2.0 * 86400.0),
        // systemd
        rule("unit-failed", "systemd.unit_failed", "Unit failed").crit(0.5),
        rule("restart-loop", "systemd.restarts", "Restart loop")
            .warn(3.0)
            .change_over_s(900),
        // Protocols and reputation (about mail itself: also take the fallback path)
        rule("probe-failed", "probe.ok", "Protocol probe failing")
            .below()
            .crit(0.5)
            .for_s(60)
            .mail(),
        rule(
            "tls-expiry",
            "tls.expires_in_days",
            "TLS certificate expiring",
        )
        .below()
        .warn(14.0)
        .crit(3.0),
        rule(
            "tls-invalid",
            "tls.verify_ok",
            "TLS certificate does not verify",
        )
        .below()
        .warn(0.5),
        rule("dnsbl-listed", "dnsbl.listed", "Sending IP on a blocklist")
            .crit(0.5)
            .mail(),
        rule(
            "check-broken",
            "check.error",
            "A check keeps failing to run",
        )
        .warn(0.5)
        .for_s(H),
    ]
    .into_iter()
    .map(|b| b.0)
    .collect()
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
                let Some((ts, mut v)) = store.latest(key) else {
                    continue;
                };
                if let Some(d) = rule.change_over {
                    let Some(past) = store.value_at(key, now - d.as_secs() as i64) else {
                        continue;
                    };
                    v -= past;
                }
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

    fn disk(for_s: u64) -> RuleSpec {
        RuleSpec {
            name: "disk".into(),
            series: "disk.used_ratio".into(),
            warn: Some(0.85),
            crit: Some(0.93),
            for_: Duration::from_secs(for_s),
            op: Op::Above,
            title: Some("Disk usage high".into()),
            change_over: None,
            transport_sensitive: false,
        }
    }

    #[test]
    fn fires_after_for_and_escalates() {
        let mut d = RuleDetector::new(vec![disk(60)]);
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
        let mut d = RuleDetector::new(vec![disk(0)]);
        let mut m = MetricStore::default();
        m.record("disk.used_ratio{mount=/}", 0, 0.99);
        assert_eq!(d.evaluate(&m, 0).len(), 1);
        assert!(d.evaluate(&m, 600).is_empty());
    }

    #[test]
    fn below_operator() {
        let mut r = disk(0);
        r.op = Op::Below;
        r.warn = Some(0.2);
        r.crit = None;
        let mut d = RuleDetector::new(vec![r]);
        let mut m = MetricStore::default();
        m.record("disk.used_ratio", 0, 0.1);
        assert_eq!(d.evaluate(&m, 0)[0].severity, Severity::Warn);
    }

    #[test]
    fn change_over_fires_on_rising_counter() {
        let mut r = disk(0);
        r.series = "edac.ce_count".into();
        r.warn = Some(0.0);
        r.crit = None;
        r.change_over = Some(Duration::from_secs(3600));
        let mut d = RuleDetector::new(vec![r]);
        let mut m = MetricStore::default();
        for t in (0..600).step_by(10) {
            m.record("edac.ce_count{mc=mc0}", t, 7.0);
        }
        assert!(d.evaluate(&m, 590).is_empty(), "flat counter is fine");
        m.record("edac.ce_count{mc=mc0}", 600, 9.0);
        let s = d.evaluate(&m, 600);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].value, 2.0);
    }

    #[test]
    fn builtins_are_valid() {
        for r in builtin_rules() {
            assert!(r.warn.is_some() || r.crit.is_some(), "{}", r.name);
        }
    }
}
