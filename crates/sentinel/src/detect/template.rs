//! Detectors on mined templates.
//!
//! * **New template**: a pattern at `min_level` or above that has never been
//!   seen, once the miner is past its warm-up. The signal holds while the
//!   template keeps appearing (seen in the last 5 minutes), for at most 6
//!   hours; by then it is the new normal and spikes or baselines take over.
//!   At most `new_per_hour` signals an hour, so a burst of novel lines can't
//!   flood the outbox.
//! * **Template spike**: a warn-or-worse template whose 5-minute rate exceeds
//!   max(`spike_factor` × its hourly baseline, `spike_floor_per_min`).
//!
//! Templates matching `crit_regex` (policy rejections, blocklist bounces) are
//! crit instead of warn.

use std::collections::VecDeque;
use std::time::Duration;

use regex::RegexSet;
use sentinel_proto::{Severity, TemplatePayload};

use super::Signal;
use crate::config::TemplatesConfig;
use crate::event::Event;
use crate::templates::{Miner, Template};

const NEW_ACTIVE: i64 = 5 * 60;
const NEW_MAX: i64 = 6 * 3600;
const SPIKE_MINUTES: i64 = 5;
const TITLE_TEXT: usize = 110;

pub struct TemplateDetector {
    cfg: TemplatesConfig,
    crit: RegexSet,
    pub miner: Miner,
    fresh: VecDeque<(String, i64)>,
    hour: (i64, u32),
    pub suppressed_new: u64,
    last_spike_eval: i64,
    spiking: Vec<Signal>,
}

/// Template text for a title: leading wildcards (queue ids, timestamps) dropped, clipped.
fn clip(text: &str) -> String {
    let s = text
        .trim_start_matches(' ')
        .split(' ')
        .skip_while(|t| *t == "<*>")
        .collect::<Vec<_>>()
        .join(" ");
    if s.chars().count() <= TITLE_TEXT {
        return s.to_string();
    }
    s.chars().take(TITLE_TEXT).collect::<String>() + "…"
}

impl TemplateDetector {
    pub fn new(cfg: TemplatesConfig, now: i64) -> anyhow::Result<Self> {
        let crit = RegexSet::new(&cfg.crit_regex)?;
        let miner = Miner::new(cfg.depth, cfg.similarity, cfg.max_templates, now);
        Ok(Self {
            cfg,
            crit,
            miner,
            fresh: VecDeque::new(),
            hour: (0, 0),
            suppressed_new: 0,
            last_spike_eval: i64::MIN,
            spiking: Vec::new(),
        })
    }

    /// Swap config, keeping the learned templates.
    pub fn reconfigure(&mut self, cfg: TemplatesConfig) -> anyhow::Result<()> {
        self.crit = RegexSet::new(&cfg.crit_regex)?;
        self.cfg = cfg;
        Ok(())
    }

    /// Drop pending signals, keeping what was learned (replay, after training).
    pub fn forget_signals(&mut self) {
        self.fresh.clear();
        self.spiking.clear();
        self.last_spike_eval = i64::MIN;
    }

    fn warm(&self, now: i64) -> bool {
        now - self.miner.started >= self.cfg.warmup.as_secs() as i64
    }

    fn severity(&self, t: &Template) -> Severity {
        if self.crit.is_match(&t.text()) {
            Severity::Crit
        } else {
            Severity::Warn
        }
    }

    pub fn observe(&mut self, ev: &Event, ts: i64) -> Option<String> {
        if !self.cfg.enabled {
            return None;
        }
        let m = self
            .miner
            .add(&ev.unit, &ev.msg, ev.level, ts, ev.weight.max(1));
        if m.created && ev.level >= self.cfg.min_level && self.warm(ts) {
            let hour = ts.div_euclid(3600);
            if self.hour.0 != hour {
                self.hour = (hour, 0);
            }
            if self.hour.1 < self.cfg.new_per_hour {
                self.hour.1 += 1;
                self.fresh.push_back((m.id.clone(), ts));
            } else {
                self.suppressed_new += 1;
            }
        }
        Some(m.id)
    }

    pub fn evaluate(&mut self, now: i64) -> Vec<Signal> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        while self.fresh.front().is_some_and(|(_, t)| now - t > NEW_MAX) {
            self.fresh.pop_front();
        }
        let mut out = Vec::new();
        for (id, _) in &self.fresh {
            let Some(t) = self.miner.get(id) else {
                continue;
            };
            if now - t.last_seen > NEW_ACTIVE {
                continue;
            }
            out.push(Signal {
                detector: "new_template",
                key: id.clone(),
                severity: self.severity(t),
                series: None,
                value: t.count_last(now, 15) as f64,
                expected: None,
                z: None,
                window: Duration::from_secs(NEW_ACTIVE as u64),
                title: format!(
                    "New {} pattern in {}: {}",
                    t.level.as_str(),
                    t.unit,
                    clip(&t.text())
                ),
                transport_sensitive: false,
            });
        }
        // Spikes are judged once a minute; between evaluations the last
        // result stands so the incident builder sees a steady signal.
        if now.saturating_sub(self.last_spike_eval) >= 60 {
            self.last_spike_eval = now;
            self.spiking = self.spikes(now);
        }
        out.extend(self.spiking.iter().cloned());
        out
    }

    fn spikes(&self, now: i64) -> Vec<Signal> {
        let warm = self.cfg.spike_warmup.as_secs() as i64;
        let min_hours = (warm / 3600).max(1);
        let mut out = Vec::new();
        for t in self.miner.iter() {
            if t.level < self.cfg.min_level || now - t.first_seen < warm {
                continue;
            }
            let rate = t.count_last(now, SPIKE_MINUTES) as f64 / SPIKE_MINUTES as f64;
            if rate <= self.cfg.spike_floor_per_min {
                continue;
            }
            let (base, hours) = t.baseline_per_min(now);
            if hours < min_hours {
                continue;
            }
            let threshold = (self.cfg.spike_factor * base).max(self.cfg.spike_floor_per_min);
            if rate > threshold {
                out.push(Signal {
                    detector: "template_spike",
                    key: t.id.clone(),
                    severity: self.severity(t),
                    series: None,
                    value: (rate * 10.0).round() / 10.0,
                    expected: Some((threshold * 100.0).round() / 100.0),
                    z: None,
                    window: Duration::from_secs(300),
                    title: format!("Spike in {}: {}", t.unit, clip(&t.text())),
                    transport_sensitive: false,
                });
            }
        }
        out
    }

    /// The `n` templates whose last 15 minutes most exceed their baseline,
    /// for incident context.
    pub fn top_changes(&self, now: i64, n: usize) -> Vec<TemplatePayload> {
        let mut scored: Vec<(f64, &Template, u64)> = self
            .miner
            .iter()
            .filter_map(|t| {
                let c = t.count_last(now, 15);
                if c == 0 {
                    return None;
                }
                let (base, _) = t.baseline_per_min(now);
                let delta = c as f64 - base * 15.0;
                (delta > 0.0).then_some((delta, t, c))
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        scored
            .into_iter()
            .take(n)
            .map(|(_, t, c)| TemplatePayload {
                id: t.id.clone(),
                text: t.text(),
                count_15m: c,
                first_seen: crate::rfc3339(t.first_seen),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Level;

    fn ev(unit: &str, level: Level, msg: &str) -> Event {
        Event {
            ts: std::time::UNIX_EPOCH,
            unit: unit.into(),
            level,
            msg: msg.into(),
            fields: Default::default(),
            weight: 1,
        }
    }

    fn cfg() -> TemplatesConfig {
        TemplatesConfig {
            warmup: Duration::from_secs(3600),
            spike_warmup: Duration::from_secs(3 * 3600),
            ..Default::default()
        }
    }

    #[test]
    fn new_template_only_after_warmup_and_at_warn() {
        let mut d = TemplateDetector::new(cfg(), 0).unwrap();
        d.observe(&ev("mx", Level::Error, "early error during warmup"), 100);
        assert!(d.evaluate(100).is_empty(), "still warming up");
        d.observe(&ev("mx", Level::Info, "new info line after warmup"), 4000);
        assert!(d.evaluate(4000).is_empty(), "info is below min_level");
        d.observe(
            &ev("mx", Level::Error, "connect ECONNREFUSED 10.0.0.5:27017"),
            4000,
        );
        let s = d.evaluate(4000);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].detector, "new_template");
        assert_eq!(
            s[0].title,
            "New error pattern in mx: connect ECONNREFUSED <ip>:<num>"
        );
        // Seen again: not a second signal. It holds while the lines keep
        // coming and lapses five minutes after the last one.
        d.observe(
            &ev("mx", Level::Error, "connect ECONNREFUSED 10.0.0.6:27017"),
            4100,
        );
        assert_eq!(d.evaluate(4100).len(), 1);
        assert_eq!(d.evaluate(4100 + NEW_ACTIVE).len(), 1);
        assert!(d.evaluate(4101 + NEW_ACTIVE).is_empty());
        // Back again later, within six hours: it holds again.
        d.observe(
            &ev("mx", Level::Error, "connect ECONNREFUSED 10.0.0.7:27017"),
            9000,
        );
        assert_eq!(d.evaluate(9000).len(), 1);
        d.observe(
            &ev("mx", Level::Error, "connect ECONNREFUSED 10.0.0.7:27017"),
            4000 + NEW_MAX + 1,
        );
        assert!(
            d.evaluate(4000 + NEW_MAX + 1).is_empty(),
            "six hours on, it's the new normal"
        );
    }

    #[test]
    fn new_template_rate_cap() {
        let mut c = cfg();
        c.new_per_hour = 2;
        let mut d = TemplateDetector::new(c, 0).unwrap();
        for (i, m) in [
            "alpha failed",
            "bravo broke badly",
            "charlie fell over here",
            "delta exploded in a heap",
        ]
        .iter()
        .enumerate()
        {
            d.observe(&ev("u", Level::Error, m), 4000 + i as i64);
        }
        assert_eq!(d.evaluate(4010).len(), 2);
        assert_eq!(d.suppressed_new, 2);
    }

    #[test]
    fn spike_against_baseline_and_crit_regex() {
        let mut d = TemplateDetector::new(cfg(), 0).unwrap();
        let line = "451 4.7.650 temporarily rate limited due to IP reputation";
        // 2 a minute for 4 hours: baseline 2/min.
        for t in (0..4 * 3600).step_by(30) {
            d.observe(&ev("smtp", Level::Warn, line), t);
        }
        let now = 4 * 3600 + 300;
        assert!(d.evaluate(now).is_empty(), "steady rate is fine");
        // 30 a minute for 5 minutes: over max(10 × 2, 10).
        for t in (now + 1..now + 300).step_by(2) {
            d.observe(&ev("smtp", Level::Warn, line), t);
        }
        let s = d.evaluate(now + 300);
        let spike: Vec<_> = s
            .iter()
            .filter(|s| s.detector == "template_spike")
            .collect();
        assert_eq!(spike.len(), 1, "{s:?}");
        assert!(spike[0].value > 20.0);
        // 451 isn't 5xx, so warn; a 554 policy rejection would be crit.
        assert_eq!(spike[0].severity, Severity::Warn);
        let mut d2 = TemplateDetector::new(cfg(), 0).unwrap();
        d2.observe(
            &ev("smtp", Level::Error, "554 5.7.1 rejected due to policy"),
            4000,
        );
        assert_eq!(d2.evaluate(4000)[0].severity, Severity::Crit);

        let top = d.top_changes(now + 300, 10);
        assert_eq!(top.len(), 1);
        assert!(top[0].count_15m > 100);
    }
}
