//! Group signals into incidents and decide which messages to send.
//!
//! * Fingerprint = hash of host, detector and key.
//! * Signals on one host within `group_window` of an incident's first signal
//!   join that incident; its severity is the highest of its current signals.
//! * pending → open after `group_wait`; open → resolved after a quiet period
//!   of twice the detection window.
//! * A fingerprint that fires again within `reopen_window` of resolving
//!   reopens the same incident (same id). The first reopen is announced at
//!   once; later ones wait for the update spacing, so flapping can't spam.
//! * Updates to one incident are `update_every` apart unless severity rises.
//! * Every announced open is followed by exactly one resolved.

use std::collections::BTreeMap;
use std::time::Duration;

use sentinel_proto::Severity;
use serde::{Deserialize, Serialize};

use crate::detect::Signal;

/// Floor for the detection window, so 10-second rules don't resolve after 20 s.
const MIN_WINDOW: Duration = Duration::from_secs(60);
/// A signal counts toward current severity if it fired this recently.
const CURRENT: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Pending,
    Open,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrackedSignal {
    pub detector: String,
    pub key: String,
    pub severity: Severity,
    pub series: Option<String>,
    pub value: f64,
    pub expected: Option<f64>,
    pub z: Option<f64>,
    pub title: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub fingerprint: String,
    pub state: State,
    pub severity: Severity,
    pub title: String,
    pub first_signal_at: i64,
    pub last_signal_at: i64,
    pub opened_at: Option<i64>,
    pub resolved_at: Option<i64>,
    pub reopened: u32,
    pub window: Duration,
    pub transport_sensitive: bool,
    /// Keyed by fingerprint.
    pub signals: BTreeMap<String, TrackedSignal>,
    /// Message-ID of the opening mail, for threading.
    pub root_message_id: Option<String>,
    /// What the brain was last told: is this incident open?
    pub announced_open: bool,
    pub last_sent_at: Option<i64>,
    pub last_sent_severity: Option<Severity>,
    pub dirty: bool,
    /// A crit signal joined, or the incident became about mail delivery:
    /// send the update now instead of waiting for the update spacing.
    #[serde(default)]
    pub urgent: bool,
}

impl Incident {
    pub fn signals_by_recency(&self) -> Vec<&TrackedSignal> {
        let mut v: Vec<_> = self.signals.values().collect();
        v.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(b.last_seen.cmp(&a.last_seen))
        });
        v
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmitKind {
    Opened,
    Updated,
    Resolved,
}

#[derive(Debug, Clone)]
pub struct Emit {
    pub kind: EmitKind,
    pub incident: Incident,
}

#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub group_window: Duration,
    pub group_wait: Duration,
    pub reopen_window: Duration,
    pub update_every: Duration,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Book {
    active: Vec<Incident>,
    resolved: Vec<Incident>,
}

pub struct IncidentBuilder {
    host: String,
    pub timing: Timing,
    book: Book,
    changed: bool,
}

pub fn fingerprint(host: &str, detector: &str, key: &str) -> String {
    let mut h = blake3::Hasher::new();
    for part in [host, detector, key] {
        h.update(part.as_bytes());
        h.update(&[0]);
    }
    format!("b3:{}", &h.finalize().to_hex()[..16])
}

fn secs(d: Duration) -> i64 {
    d.as_secs() as i64
}

impl IncidentBuilder {
    pub fn new(host: &str, timing: Timing) -> Self {
        Self {
            host: host.to_string(),
            timing,
            book: Book::default(),
            changed: false,
        }
    }

    pub fn with_book(host: &str, timing: Timing, book: Book) -> Self {
        Self {
            host: host.to_string(),
            timing,
            book,
            changed: false,
        }
    }

    pub fn book(&self) -> &Book {
        &self.book
    }

    /// True once after any state change; used to decide when to persist.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    pub fn active(&self) -> &[Incident] {
        &self.book.active
    }

    /// Set the Message-ID of an incident's opening mail.
    pub fn set_root_message_id(&mut self, id: &str, msg_id: String) {
        if let Some(i) = self.book.active.iter_mut().find(|i| i.id == id) {
            i.root_message_id = Some(msg_id);
            self.changed = true;
        }
    }

    pub fn observe(&mut self, signals: &[Signal], now: i64) {
        for s in signals {
            self.observe_one(s, now);
        }
        for inc in &mut self.book.active {
            let sev = current_severity(inc, now);
            if sev != inc.severity {
                inc.severity = sev;
                inc.dirty = true;
            }
            inc.title = title(inc);
        }
    }

    fn observe_one(&mut self, s: &Signal, now: i64) {
        self.changed = true;
        let fp = fingerprint(&self.host, s.detector, &s.key);
        let window = s.window.max(MIN_WINDOW);
        let tracked = |first_seen: i64| TrackedSignal {
            detector: s.detector.to_string(),
            key: s.key.clone(),
            severity: s.severity,
            series: s.series.clone(),
            value: s.value,
            expected: s.expected,
            z: s.z,
            title: s.title.clone(),
            first_seen,
            last_seen: now,
        };

        // 1. Already part of an active incident.
        if let Some(inc) = self
            .book
            .active
            .iter_mut()
            .find(|i| i.signals.contains_key(&fp))
        {
            let first = inc.signals[&fp].first_seen;
            inc.signals.insert(fp, tracked(first));
            inc.last_signal_at = now;
            inc.window = inc.window.max(window);
            inc.transport_sensitive |= s.transport_sensitive;
            return;
        }
        // 2. Close enough to a young incident to join it.
        let gw = secs(self.timing.group_window);
        if let Some(inc) = self
            .book
            .active
            .iter_mut()
            .find(|i| now - i.first_signal_at <= gw)
        {
            inc.signals.insert(fp, tracked(now));
            inc.last_signal_at = now;
            inc.window = inc.window.max(window);
            if s.severity == Severity::Crit || (s.transport_sensitive && !inc.transport_sensitive) {
                inc.urgent = true;
            }
            inc.transport_sensitive |= s.transport_sensitive;
            inc.dirty = true;
            return;
        }
        // 3. Flapping: reopen a recently resolved incident under the same id.
        if let Some(pos) = self
            .book
            .resolved
            .iter()
            .position(|i| i.signals.contains_key(&fp))
        {
            let mut inc = self.book.resolved.remove(pos);
            inc.state = State::Open;
            inc.resolved_at = None;
            inc.reopened += 1;
            inc.first_signal_at = now;
            inc.last_signal_at = now;
            inc.signals.clear();
            inc.signals.insert(fp, tracked(now));
            inc.severity = s.severity;
            inc.window = window;
            inc.transport_sensitive = s.transport_sensitive;
            inc.dirty = true;
            if inc.reopened == 1 {
                // First flap is news; force the update out on this tick.
                inc.last_sent_at = None;
            }
            self.book.active.push(inc);
            return;
        }
        // 4. New incident.
        let mut signals = BTreeMap::new();
        signals.insert(fp.clone(), tracked(now));
        self.book.active.push(Incident {
            id: ulid::Ulid::new().to_string(),
            fingerprint: fp,
            state: State::Pending,
            severity: s.severity,
            title: s.title.clone(),
            first_signal_at: now,
            last_signal_at: now,
            opened_at: None,
            resolved_at: None,
            reopened: 0,
            window,
            transport_sensitive: s.transport_sensitive,
            signals,
            root_message_id: None,
            announced_open: false,
            last_sent_at: None,
            last_sent_severity: None,
            dirty: false,
            urgent: false,
        });
    }

    pub fn tick(&mut self, now: i64) -> Vec<Emit> {
        let t = self.timing;
        let mut out = Vec::new();
        let mut still_active = Vec::with_capacity(self.book.active.len());
        for mut inc in std::mem::take(&mut self.book.active) {
            let quiet = now - inc.last_signal_at > 2 * secs(inc.window);
            match inc.state {
                State::Pending if now - inc.first_signal_at >= secs(t.group_wait) => {
                    inc.state = State::Open;
                    inc.opened_at = Some(now);
                    mark_sent(&mut inc, now);
                    out.push(Emit {
                        kind: EmitKind::Opened,
                        incident: inc.clone(),
                    });
                    still_active.push(inc);
                }
                State::Open if quiet => {
                    inc.state = State::Resolved;
                    inc.resolved_at = Some(now);
                    if inc.announced_open {
                        mark_sent(&mut inc, now);
                        inc.announced_open = false;
                        out.push(Emit {
                            kind: EmitKind::Resolved,
                            incident: inc.clone(),
                        });
                    }
                    self.book.resolved.push(inc);
                }
                State::Open if inc.dirty => {
                    let rose = inc.last_sent_severity.is_none_or(|s| inc.severity > s);
                    let spaced = inc
                        .last_sent_at
                        .is_none_or(|s| now - s >= secs(t.update_every));
                    if rose || spaced || inc.urgent {
                        mark_sent(&mut inc, now);
                        out.push(Emit {
                            kind: EmitKind::Updated,
                            incident: inc.clone(),
                        });
                    }
                    still_active.push(inc);
                }
                _ => still_active.push(inc),
            }
        }
        self.book.active = still_active;
        let rw = secs(t.reopen_window);
        let before = self.book.resolved.len();
        self.book
            .resolved
            .retain(|i| i.resolved_at.is_some_and(|r| now - r <= rw));
        if !out.is_empty() || before != self.book.resolved.len() {
            self.changed = true;
        }
        out
    }
}

fn mark_sent(inc: &mut Incident, now: i64) {
    inc.last_sent_at = Some(now);
    inc.last_sent_severity = Some(inc.severity);
    inc.dirty = false;
    inc.urgent = false;
    if inc.state == State::Open {
        inc.announced_open = true;
    }
}

/// Named after the most severe signal (earliest first among equals).
fn title(inc: &Incident) -> String {
    let Some(top) = inc.signals.values().max_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then(b.first_seen.cmp(&a.first_seen))
    }) else {
        return inc.title.clone();
    };
    match inc.signals.len() {
        1 => top.title.clone(),
        n => format!("{} (+{} more)", top.title, n - 1),
    }
}

fn current_severity(inc: &Incident, now: i64) -> Severity {
    inc.signals
        .values()
        .filter(|s| now - s.last_seen <= CURRENT)
        .map(|s| s.severity)
        .max()
        .unwrap_or(inc.severity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timing() -> Timing {
        Timing {
            group_window: Duration::from_secs(120),
            group_wait: Duration::from_secs(30),
            reopen_window: Duration::from_secs(1800),
            update_every: Duration::from_secs(900),
        }
    }

    fn sig(key: &str, sev: Severity) -> Signal {
        Signal {
            detector: "rule",
            key: key.into(),
            severity: sev,
            series: None,
            value: 1.0,
            expected: Some(0.5),
            z: None,
            window: Duration::from_secs(60),
            title: format!("t {key}"),
            transport_sensitive: false,
        }
    }

    /// Run the builder for `secs` seconds, firing `active` every 10 s.
    fn run(
        b: &mut IncidentBuilder,
        from: i64,
        secs: i64,
        active: &[Signal],
    ) -> Vec<(i64, EmitKind, String)> {
        let mut out = vec![];
        let mut t = from;
        while t < from + secs {
            b.observe(active, t);
            for e in b.tick(t) {
                out.push((t, e.kind, e.incident.id.clone()));
            }
            t += 10;
        }
        out
    }

    #[test]
    fn open_then_resolve_once() {
        let mut b = IncidentBuilder::new("mx2", timing());
        let e = run(&mut b, 0, 300, &[sig("a", Severity::Warn)]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].0, 30);
        assert_eq!(e[0].1, EmitKind::Opened);
        let e2 = run(&mut b, 300, 300, &[]);
        assert_eq!(e2.len(), 1);
        assert_eq!(e2[0].1, EmitKind::Resolved);
        assert_eq!(e2[0].2, e[0].2);
        assert!(b.active().is_empty());
    }

    #[test]
    fn signals_within_window_merge() {
        let mut b = IncidentBuilder::new("mx2", timing());
        b.observe(&[sig("a", Severity::Warn)], 0);
        b.observe(&[sig("b", Severity::Crit)], 20);
        let e = b.tick(30);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].incident.signals.len(), 2);
        assert_eq!(e[0].incident.severity, Severity::Crit);
        // Outside the group window: a separate incident.
        b.observe(&[sig("c", Severity::Warn)], 200);
        assert_eq!(b.active().len(), 2);
    }

    #[test]
    fn severity_rise_updates_immediately_otherwise_spaced() {
        let mut b = IncidentBuilder::new("mx2", timing());
        run(&mut b, 0, 40, &[sig("a", Severity::Warn)]);
        let e = run(&mut b, 40, 20, &[sig("a", Severity::Crit)]);
        assert_eq!(e.iter().filter(|x| x.1 == EmitKind::Updated).count(), 1);
        // A merged-in signal (dirty but no rise) waits for update spacing.
        let e = run(
            &mut b,
            60,
            600,
            &[sig("a", Severity::Crit), sig("b", Severity::Warn)],
        );
        assert!(e.is_empty(), "{e:?}");
    }

    #[test]
    fn flapping_keeps_id_and_is_damped() {
        let mut b = IncidentBuilder::new("mx2", timing());
        let mut emits = vec![];
        let mut t = 0;
        // Ten cycles: 60 s on, 150 s off (> 2 × 60 s window, so it resolves each time).
        for _ in 0..10 {
            emits.extend(run(&mut b, t, 60, &[sig("a", Severity::Warn)]));
            t += 60;
            emits.extend(run(&mut b, t, 150, &[]));
            t += 150;
        }
        let ids: std::collections::HashSet<_> = emits.iter().map(|e| e.2.clone()).collect();
        assert_eq!(ids.len(), 1, "one incident id throughout");
        assert_eq!(emits.iter().filter(|e| e.1 == EmitKind::Opened).count(), 1);
        assert!(
            emits.len() < 10,
            "damped: {} messages for 10 flaps",
            emits.len()
        );
        assert_balanced(&emits);
    }

    /// Every announced open is followed by one resolve before the next open/update chain.
    fn assert_balanced(emits: &[(i64, EmitKind, String)]) {
        let mut open = false;
        for (_, k, _) in emits {
            match k {
                EmitKind::Opened => {
                    assert!(!open, "duplicate open");
                    open = true;
                }
                EmitKind::Updated => open = true,
                EmitKind::Resolved => {
                    assert!(open, "resolve without open");
                    open = false;
                }
            }
        }
    }

    #[test]
    fn randomised_no_duplicate_opens_or_lost_resolves() {
        // Small xorshift so the test is deterministic without extra crates.
        let mut x: u64 = 0x9E3779B97F4A7C15;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..200 {
            let mut b = IncidentBuilder::new("mx2", timing());
            let mut emits = vec![];
            let mut t = 0;
            for _ in 0..60 {
                let mut active = vec![];
                for k in ["a", "b", "c"] {
                    match rnd() % 4 {
                        0 => active.push(sig(k, Severity::Warn)),
                        1 => active.push(sig(k, Severity::Crit)),
                        _ => {}
                    }
                }
                let len = 10 * (1 + (rnd() % 20) as i64);
                emits.extend(run(&mut b, t, len, &active));
                t += len;
            }
            emits.extend(run(&mut b, t, 3000, &[]));
            assert!(b.active().is_empty(), "everything resolves eventually");
            let mut by_id: BTreeMap<String, Vec<_>> = BTreeMap::new();
            for e in emits {
                by_id.entry(e.2.clone()).or_default().push(e);
            }
            for (_, evs) in by_id {
                assert_eq!(evs[0].1, EmitKind::Opened);
                assert_eq!(evs.last().unwrap().1, EmitKind::Resolved, "lost resolve");
                assert_balanced(&evs);
            }
        }
    }

    #[test]
    fn fingerprint_is_stable() {
        assert_eq!(
            fingerprint("mx2", "rule", "k"),
            fingerprint("mx2", "rule", "k")
        );
        assert_ne!(
            fingerprint("mx2", "rule", "k"),
            fingerprint("mx3", "rule", "k")
        );
        assert!(fingerprint("a", "b", "c").starts_with("b3:"));
    }

    #[test]
    fn crit_joining_an_open_crit_incident_is_sent_at_once() {
        let mut b = IncidentBuilder::new("mx2", timing());
        // Opens at 30 s as crit.
        run(&mut b, 0, 40, &[sig("disk", Severity::Crit)]);
        // A new crit joins at 50 s, within the group window: severity doesn't rise,
        // but it must not wait 15 minutes.
        let mut probe = sig("probe", Severity::Crit);
        probe.transport_sensitive = true;
        let e = run(&mut b, 40, 20, &[sig("disk", Severity::Crit), probe]);
        assert_eq!(e.len(), 1, "{e:?}");
        assert_eq!(e[0].1, EmitKind::Updated);
        assert!(b.active()[0].transport_sensitive);
        assert_eq!(b.active()[0].title, "t disk (+1 more)");
        // A warn joining later is still damped.
        let e = run(
            &mut b,
            60,
            50,
            &[sig("disk", Severity::Crit), sig("w", Severity::Warn)],
        );
        assert!(e.is_empty(), "{e:?}");
    }
}
