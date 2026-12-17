//! Events and metrics in, incident emits out: everything between the
//! collectors and the outbox. The agent drives it on the wall clock; `sentinel
//! replay` drives it on the recorded log's clock, so both see the same
//! detectors, grouping and context.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::Path;

use anyhow::Result;
use sentinel_proto::{IncidentPayload, Severity, SignalPayload};

use crate::collect::changes::Change;
use crate::config::Config;
use crate::detect::absence::AbsenceDetector;
use crate::detect::baseline::BaselineDetector;
use crate::detect::pattern::PatternDetector;
use crate::detect::rule::RuleDetector;
use crate::detect::template::TemplateDetector;
use crate::detect::Signal;
use crate::event::{Event, Level};
use crate::incident::{Book, Emit, Incident, IncidentBuilder, Timing};
use crate::metrics::{key, round4, MetricStore};
use crate::rfc3339;

const SAMPLE_RING: usize = 500;
const CONTEXT_WINDOW: i64 = 15 * 60;
const CHANGE_HISTORY: i64 = 24 * 3600;
const MAX_CHANGES: usize = 200;
const TOP_TEMPLATES: usize = 10;

pub fn timing(c: &Config) -> Timing {
    Timing {
        group_window: c.limits.group_window,
        group_wait: c.limits.group_wait,
        reopen_window: c.limits.reopen_window,
        update_every: c.limits.update_every,
    }
}

pub struct Pipeline {
    pub metrics: MetricStore,
    rules: RuleDetector,
    patterns: PatternDetector,
    pub templates: TemplateDetector,
    pub baselines: BaselineDetector,
    absence: AbsenceDetector,
    pub incidents: IncidentBuilder,
    samples: VecDeque<(i64, String)>,
    log_counts: HashMap<(String, Level), u64>,
    last_rates: i64,
    /// Changes from the last 24 hours, for incident context.
    changes: VecDeque<Change>,
    /// Out-of-window changes and when their signal expires.
    unexpected: Vec<(Change, i64)>,
    change_hold: i64,
}

impl Pipeline {
    pub fn new(cfg: &Config, book: Book, now: i64) -> Result<Self> {
        Ok(Self {
            metrics: MetricStore::default(),
            rules: RuleDetector::new(cfg.rule_specs()),
            patterns: PatternDetector::new(cfg.pattern_specs())?,
            templates: TemplateDetector::new(cfg.templates.clone(), now)?,
            baselines: BaselineDetector::new(cfg.baseline_specs()),
            absence: AbsenceDetector::new(cfg.absence.clone(), now),
            incidents: IncidentBuilder::with_book(&cfg.host, timing(cfg), book),
            samples: VecDeque::new(),
            log_counts: HashMap::new(),
            last_rates: now,
            changes: VecDeque::new(),
            unexpected: Vec::new(),
            change_hold: cfg.changes.window.as_secs() as i64,
        })
    }

    /// Apply a new config, keeping learned state (templates, baselines, incidents).
    pub fn reconfigure(&mut self, cfg: &Config) -> Result<()> {
        let patterns = PatternDetector::new(cfg.pattern_specs())?;
        self.templates.reconfigure(cfg.templates.clone())?;
        self.patterns = patterns;
        self.rules.set_rules(cfg.rule_specs());
        self.baselines.set_specs(cfg.baseline_specs());
        self.absence.set_specs(cfg.absence.clone());
        self.incidents.timing = timing(cfg);
        self.change_hold = cfg.changes.window.as_secs() as i64;
        Ok(())
    }

    pub fn on_event(&mut self, ev: &Event, ts: i64) {
        let w = ev.weight.max(1) as u64;
        *self
            .log_counts
            .entry((ev.unit.clone(), ev.level))
            .or_default() += w;
        let matched = self.patterns.observe(ev, ts);
        self.templates.observe(ev, ts);
        if ev.level >= Level::Warn || matched {
            if self.samples.len() == SAMPLE_RING {
                self.samples.pop_front();
            }
            self.samples
                .push_back((ts, format!("{} {}: {}", ev.unit, ev.level.as_str(), ev.msg)));
        }
    }

    /// Turn the counts since the last call into rate series.
    pub fn record_rates(&mut self, now: i64) {
        let dt = (now - self.last_rates).max(1) as f64;
        self.last_rates = now;
        for ((unit, level), n) in self.log_counts.iter_mut() {
            let k = key(
                "log.lines_per_s",
                &[("unit", unit), ("level", level.as_str())],
            );
            self.metrics.record(&k, now, *n as f64 / dt);
            *n = 0;
        }
        for (name, n) in self.patterns.take_counts() {
            self.metrics.record(
                &key("log.pattern_count", &[("pattern", name)]),
                now,
                n as f64,
            );
        }
        self.metrics
            .record("log.templates", now, self.templates.miner.len() as f64);
    }

    pub fn note_changes(&mut self, changes: Vec<Change>) {
        for c in changes {
            tracing::info!(what = %c.what, kind = %c.kind, expected = c.expected, "change");
            if !c.expected {
                self.unexpected.push((c.clone(), c.at + self.change_hold));
            }
            if self.changes.len() == MAX_CHANGES {
                self.changes.pop_front();
            }
            self.changes.push_back(c);
        }
    }

    fn change_signals(&mut self, now: i64) -> Vec<Signal> {
        self.unexpected.retain(|(_, until)| *until > now);
        while self
            .changes
            .front()
            .is_some_and(|c| now - c.at > CHANGE_HISTORY)
        {
            self.changes.pop_front();
        }
        self.unexpected
            .iter()
            .map(|(c, _)| Signal {
                detector: "change",
                key: c.what.clone(),
                severity: Severity::Warn,
                series: None,
                value: 1.0,
                expected: None,
                z: None,
                window: std::time::Duration::from_secs(60),
                title: format!("Unexpected change: {} {}", c.what, c.kind),
                transport_sensitive: false,
            })
            .collect()
    }

    /// Run every detector, group, and return what should be sent now.
    pub fn detect(&mut self, now: i64) -> Vec<Emit> {
        self.baselines.observe(&self.metrics, now);
        let mut signals = self.rules.evaluate(&self.metrics, now);
        signals.extend(self.patterns.evaluate(now));
        signals.extend(self.templates.evaluate(now));
        signals.extend(self.baselines.evaluate(&self.metrics, now));
        signals.extend(self.absence.evaluate(&self.metrics, now));
        signals.extend(self.change_signals(now));
        self.incidents.observe(&signals, now);
        self.incidents.tick(now)
    }

    pub fn incident_payload(&self, inc: &Incident, now: i64) -> IncidentPayload {
        let signals = inc.signals_by_recency();
        let mut series = BTreeMap::new();
        for s in &signals {
            if let Some(k) = &s.series {
                for key in self.metrics.matching(k).take(4) {
                    series.insert(
                        key.to_string(),
                        self.metrics.range_step(key, now - CONTEXT_WINDOW, 60),
                    );
                }
            }
        }
        let samples: Vec<String> = {
            let recent: Vec<&String> = self
                .samples
                .iter()
                .filter(|(t, _)| now - t <= CONTEXT_WINDOW)
                .map(|(_, s)| s)
                .collect();
            let skip = recent.len().saturating_sub(sentinel_proto::MAX_SAMPLES);
            recent.into_iter().skip(skip).cloned().collect()
        };
        let mut context = BTreeMap::new();
        for (name, k) in [
            ("load1", "load.1"),
            ("load5", "load.5"),
            ("uptime_s", "host.uptime_s"),
            ("mem_used_ratio", "mem.used_ratio"),
            ("cpu_used_ratio", "cpu.used_ratio"),
        ] {
            if let Some((_, v)) = self.metrics.latest(k) {
                context.insert(name.to_string(), serde_json::json!(round4(v)));
            }
        }
        let restarts: f64 = self
            .metrics
            .matching("systemd.restarts")
            .filter_map(|k| {
                let now_v = self.metrics.latest(k)?.1;
                let then = self
                    .metrics
                    .value_at(k, now - CONTEXT_WINDOW)
                    .unwrap_or(now_v);
                Some((now_v - then).max(0.0))
            })
            .sum();
        context.insert("restarts_15m".into(), serde_json::json!(restarts));
        context.insert("signals".into(), serde_json::json!(inc.signals.len()));
        IncidentPayload {
            id: inc.id.clone(),
            fingerprint: inc.fingerprint.clone(),
            severity: inc.severity,
            title: inc.title.clone(),
            opened_at: rfc3339(inc.opened_at.unwrap_or(inc.first_signal_at)),
            resolved_at: inc.resolved_at.map(rfc3339),
            reopened: inc.reopened,
            signals: signals
                .iter()
                .map(|s| SignalPayload {
                    detector: s.detector.clone(),
                    key: s.key.clone(),
                    severity: s.severity,
                    series: s.series.clone(),
                    value: round4(s.value),
                    expected: s.expected,
                    z: s.z,
                })
                .collect(),
            templates: self.templates.top_changes(now, TOP_TEMPLATES),
            samples,
            context,
            changes: self
                .changes
                .iter()
                .rev()
                .take(20)
                .map(|c| {
                    serde_json::json!({
                        "at": rfc3339(c.at), "what": c.what, "kind": c.kind,
                        "detail": c.detail, "expected": c.expected,
                    })
                })
                .collect(),
            series,
        }
    }

    /// Persist learned state: templates and baselines.
    pub fn save(&self, dir: &Path) -> Result<()> {
        write_atomic(&dir.join("templates.json"), &self.templates.miner.save())?;
        let mut buf = Vec::new();
        self.baselines.save(&mut buf)?;
        write_atomic(&dir.join("baselines.bin"), &buf)?;
        Ok(())
    }

    pub fn load(&mut self, dir: &Path, now: i64) {
        if let Ok(b) = fs::read(dir.join("templates.json")) {
            if !self.templates.miner.load(&b) {
                tracing::warn!("ignoring unreadable template state");
            }
        }
        if let Ok(b) = fs::read(dir.join("baselines.bin")) {
            if let Err(e) = self.baselines.load(&mut b.as_slice(), now) {
                tracing::warn!(error = %e, "ignoring unreadable baseline state");
            }
        }
    }
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}
