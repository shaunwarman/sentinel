//! Fire on log lines matching a regex: kernel OOM kills, app crashes, and any
//! pattern configured under `[[patterns]]`. Lines are matched after redaction.
//! Only the `regex` crate is used, so matching stays linear in line length.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use regex::{Regex, RegexSet};
use sentinel_proto::Severity;

use super::Signal;
use crate::config::PatternConfig;
use crate::event::Event;

/// Most timestamps kept per (pattern, unit); counts above this are capped.
const MAX_HITS: usize = 10_000;

fn builtin(
    name: &str,
    unit: Option<&str>,
    regex: &str,
    severity: Severity,
    title: &str,
    window_s: u64,
) -> PatternConfig {
    PatternConfig {
        name: name.into(),
        regex: regex.into(),
        unit: unit.map(Into::into),
        severity: Some(severity),
        title: Some(title.into()),
        window: Duration::from_secs(window_s),
        min_count: 1,
        transport_sensitive: false,
        enabled: true,
    }
}

pub fn builtin_patterns() -> Vec<PatternConfig> {
    vec![
        builtin(
            "kernel-oom",
            Some("kernel"),
            r"(?i)out of memory: kill|oom-kill:|invoked oom-killer",
            Severity::Crit,
            "Kernel OOM kill",
            600,
        ),
        builtin(
            "kernel-io-error",
            Some("kernel"),
            r"(?i)\bI/O error, dev\b|blk_update_request: .*error|EXT4-fs error|XFS \(.*\): (corruption|metadata I/O error)|\bmce: \[Hardware Error\]",
            Severity::Warn,
            "Kernel I/O or hardware error",
            1800,
        ),
        builtin(
            "app-crash",
            None,
            r"FATAL ERROR: .*heap out of memory|(?i)\bunhandled ?(promise ?)?rejection\b|\buncaughtException\b",
            Severity::Crit,
            "App crash",
            600,
        ),
    ]
}

pub struct PatternDetector {
    specs: Vec<PatternConfig>,
    set: RegexSet,
    hits: HashMap<(usize, String), VecDeque<i64>>,
    /// Weighted matches per spec since the last `take_counts`.
    counts: Vec<u64>,
}

impl PatternDetector {
    /// Specs were validated with the config, so regexes compile.
    pub fn new(specs: Vec<PatternConfig>) -> anyhow::Result<Self> {
        for s in &specs {
            Regex::new(&s.regex).map_err(|e| anyhow::anyhow!("pattern {:?}: {e}", s.name))?;
        }
        let set = RegexSet::new(specs.iter().map(|s| s.regex.as_str()))?;
        Ok(Self {
            counts: vec![0; specs.len()],
            specs,
            set,
            hits: HashMap::new(),
        })
    }

    /// Record matches for one event. Returns true if anything matched.
    pub fn observe(&mut self, ev: &Event, ts: i64) -> bool {
        if self.specs.is_empty() {
            return false;
        }
        let mut any = false;
        for i in self.set.matches(&ev.msg).iter() {
            let spec = &self.specs[i];
            if spec.unit.as_deref().is_some_and(|u| u != ev.unit) {
                continue;
            }
            let q = self.hits.entry((i, ev.unit.clone())).or_default();
            for _ in 0..ev.weight.clamp(1, MAX_HITS as u32) {
                if q.len() == MAX_HITS {
                    q.pop_front();
                }
                q.push_back(ts);
            }
            self.counts[i] += ev.weight.max(1) as u64;
            any = true;
        }
        any
    }

    /// Matches per pattern since the last call (zeros included, so absence
    /// rules see a series that went quiet), for `log.pattern_count{pattern}`.
    pub fn take_counts(&mut self) -> Vec<(&str, u64)> {
        let counts = std::mem::replace(&mut self.counts, vec![0; self.specs.len()]);
        self.specs
            .iter()
            .map(|s| s.name.as_str())
            .zip(counts)
            .collect()
    }

    pub fn evaluate(&mut self, now: i64) -> Vec<Signal> {
        let mut out = Vec::new();
        self.hits.retain(|(i, unit), q| {
            let spec = &self.specs[*i];
            let window = spec.window.as_secs() as i64;
            while q.front().is_some_and(|t| now - t > window) {
                q.pop_front();
            }
            let n = q.len() as u64;
            if let Some(severity) = spec.severity.filter(|_| n > 0 && n >= spec.min_count) {
                let base = spec
                    .title
                    .clone()
                    .unwrap_or_else(|| format!("Pattern {}", spec.name));
                out.push(Signal {
                    detector: "pattern",
                    key: format!("{}:{unit}", spec.name),
                    severity,
                    series: None,
                    value: n as f64,
                    expected: Some(spec.min_count as f64),
                    z: None,
                    window: spec.window,
                    title: format!("{base} ({unit})"),
                    transport_sensitive: spec.transport_sensitive,
                });
            }
            !q.is_empty()
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Level;

    fn ev(unit: &str, msg: &str) -> Event {
        Event {
            ts: std::time::UNIX_EPOCH,
            unit: unit.into(),
            level: Level::Error,
            msg: msg.into(),
            fields: Default::default(),
            weight: 1,
        }
    }

    #[test]
    fn builtins_match_real_lines() {
        let mut d = PatternDetector::new(builtin_patterns()).unwrap();
        assert!(d.observe(
            &ev(
                "kernel",
                "Out of memory: Killed process 1234 (node) total-vm:..."
            ),
            0
        ));
        assert!(d.observe(
            &ev(
                "forward-email-smtp",
                "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory"
            ),
            0
        ));
        assert!(d.observe(
            &ev(
                "forward-email-mx",
                "Unhandled promise rejection: Error: boom"
            ),
            0
        ));
        assert!(d.observe(
            &ev(
                "kernel",
                "blk_update_request: I/O error, dev sda, sector 1234"
            ),
            0
        ));
        // OOM text from an app is not a kernel OOM kill.
        assert!(!d.observe(&ev("app", "invoked oom-killer"), 0));
        assert!(!d.observe(&ev("app", "all good"), 0));
        let s = d.evaluate(10);
        let keys: Vec<_> = s.iter().map(|s| s.key.as_str()).collect();
        assert!(keys.contains(&"kernel-oom:kernel"), "{keys:?}");
        assert!(keys.contains(&"app-crash:forward-email-smtp"));
        assert!(keys.contains(&"app-crash:forward-email-mx"));
        assert!(keys.contains(&"kernel-io-error:kernel"));
        assert_eq!(
            s.iter()
                .find(|s| s.key == "kernel-oom:kernel")
                .unwrap()
                .severity,
            Severity::Crit
        );
    }

    #[test]
    fn window_and_min_count() {
        let mut p = builtin("x", None, "boom", Severity::Warn, "Boom", 60);
        p.min_count = 3;
        let mut d = PatternDetector::new(vec![p]).unwrap();
        d.observe(&ev("a", "boom"), 0);
        d.observe(&ev("a", "boom"), 10);
        assert!(d.evaluate(20).is_empty());
        d.observe(&ev("a", "boom"), 30);
        assert_eq!(d.evaluate(30).len(), 1);
        assert!(d.evaluate(80).is_empty(), "first hits aged out");
        assert!(d.evaluate(200).is_empty());
        assert!(d.hits.is_empty());
    }
}
