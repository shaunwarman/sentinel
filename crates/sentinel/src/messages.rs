//! Build outgoing messages: envelope, subject, threading ids and the plain-text
//! summary a person reads on a phone.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use sentinel_proto::{
    AgentInfo, Envelope, HeartbeatPayload, IncidentPayload, MessageType, Severity, StatusPayload,
    VERSION,
};

use crate::outbox::OutMessage;

/// Budget for the JSON payload; leaves room for text, signature and MIME overhead
/// (base64 grows the payload by a third) inside the 64 KB message cap.
pub const PAYLOAD_BUDGET: usize = 36 * 1024;

fn envelope(agent: &AgentInfo, kind: MessageType, seq: u64) -> Envelope {
    Envelope {
        v: VERSION,
        kind,
        agent: agent.clone(),
        seq,
        sent_at: String::new(),
        incident: None,
        heartbeat: None,
        status: None,
    }
}

pub fn message_id(local: &str, seq: u64, host: &str) -> String {
    format!("<{local}.{seq}@{host}>")
}

fn footer(agent: &AgentInfo, seq: u64) -> String {
    let cfg = agent.config.get(..19).unwrap_or(&agent.config);
    format!(
        "\n-- \nSentinel {} · {} · config {cfg}… · seq {seq}\n",
        agent.version, agent.host
    )
}

pub fn status(
    agent: &AgentInfo,
    shadow: bool,
    seq: u64,
    event: &str,
    severity: Severity,
    detail: &str,
    counts: BTreeMap<String, u64>,
) -> OutMessage {
    let mut env = envelope(agent, MessageType::AgentStatus, seq);
    let mut text = format!("Sentinel on {}: {event}\n\n{detail}\n", agent.host);
    for (k, v) in &counts {
        let _ = writeln!(text, "  {k}: {v}");
    }
    text.push_str(&footer(agent, seq));
    env.status = Some(StatusPayload {
        event: event.into(),
        severity,
        detail: detail.into(),
        counts,
    });
    OutMessage {
        envelope: env,
        subject: format!("[{}] {} · agent {event}", severity.tag(), agent.host),
        text,
        message_id: message_id(&format!("status-{event}"), seq, &agent.host),
        in_reply_to: None,
        shadow,
        cap_exempt: false,
        transport_sensitive: false,
    }
}

pub fn heartbeat(agent: &AgentInfo, shadow: bool, seq: u64, hb: HeartbeatPayload) -> OutMessage {
    let mut env = envelope(agent, MessageType::Heartbeat, seq);
    let mut text = format!(
        "Heartbeat from {}: up {}s, {} open incident(s), next in {}s.\n\n",
        agent.host, hb.uptime_s, hb.open_incidents, hb.interval_s
    );
    for (k, v) in &hb.stats {
        let _ = writeln!(text, "  {k}: {v}");
    }
    text.push_str(&footer(agent, seq));
    env.heartbeat = Some(hb);
    OutMessage {
        envelope: env,
        subject: format!("[INFO] {} · heartbeat", agent.host),
        text,
        message_id: message_id("hb", seq, &agent.host),
        in_reply_to: None,
        shadow,
        cap_exempt: false,
        transport_sensitive: false,
    }
}

pub fn incident(
    agent: &AgentInfo,
    shadow: bool,
    seq: u64,
    kind: MessageType,
    mut inc: IncidentPayload,
    root_message_id: Option<String>,
    transport_sensitive: bool,
) -> OutMessage {
    fit(&mut inc);
    let verb = match kind {
        MessageType::IncidentOpened => "opened",
        MessageType::IncidentResolved => "resolved",
        _ => "updated",
    };
    let subject = format!(
        "[{}] {} · {} · {verb}",
        inc.severity.tag(),
        agent.host,
        inc.title
    );
    let text = incident_text(agent, seq, verb, &inc);
    let mut env = envelope(agent, kind, seq);
    let message_id = message_id(&inc.id, seq, &agent.host);
    env.incident = Some(inc);
    OutMessage {
        envelope: env,
        subject,
        text,
        message_id,
        in_reply_to: root_message_id,
        shadow,
        cap_exempt: false,
        transport_sensitive,
    }
}

fn incident_text(agent: &AgentInfo, seq: u64, verb: &str, inc: &IncidentPayload) -> String {
    let mut t = String::new();
    let _ = writeln!(t, "{} on {} — {verb}", inc.title, agent.host);
    let _ = writeln!(t, "Severity: {}", inc.severity);
    let _ = writeln!(t, "Opened:   {}", inc.opened_at);
    if let Some(r) = &inc.resolved_at {
        let _ = writeln!(t, "Resolved: {r}");
    }
    if inc.reopened > 0 {
        let _ = writeln!(t, "Reopened: {} time(s) (flapping)", inc.reopened);
    }
    let _ = writeln!(t, "Incident: {}", inc.id);
    t.push_str("\nSignals:\n");
    for s in &inc.signals {
        let exp = s
            .expected
            .map(|e| format!(" (threshold {e})"))
            .unwrap_or_default();
        let _ = writeln!(
            t,
            "  [{}] {} {} = {}{exp}",
            s.severity, s.detector, s.key, s.value
        );
    }
    if !inc.context.is_empty() {
        t.push_str("\nContext:\n");
        for (k, v) in &inc.context {
            let _ = writeln!(t, "  {k}: {v}");
        }
    }
    if !inc.samples.is_empty() {
        let _ = writeln!(
            t,
            "\nRecent lines ({} of {} shown, redacted):",
            inc.samples.len().min(10),
            inc.samples.len()
        );
        for s in inc.samples.iter().take(10) {
            let line: String = s.chars().take(300).collect();
            let _ = writeln!(t, "  {line}");
        }
    }
    t.push_str(&footer(agent, seq));
    t
}

/// Trim samples, then series, until the payload fits its budget.
pub fn fit(inc: &mut IncidentPayload) {
    // Bound every free-text field first, so measuring is cheap...
    clip(&mut inc.title, MAX_TITLE);
    inc.samples.truncate(sentinel_proto::MAX_SAMPLES);
    for x in &mut inc.samples {
        clip(x, MAX_SAMPLE);
    }
    for t in &mut inc.templates {
        clip(&mut t.text, MAX_TEMPLATE_TEXT);
    }
    for s in &mut inc.signals {
        clip(&mut s.key, MAX_KEY);
        if let Some(k) = &mut s.series {
            clip(k, MAX_KEY);
        }
    }
    for c in &mut inc.changes {
        if let Some(o) = c.as_object_mut() {
            for v in o.values_mut() {
                if let serde_json::Value::String(t) = v {
                    clip(t, MAX_SAMPLE);
                }
            }
        }
    }
    // ...then measure each element once and drop the least useful until it
    // fits: samples (newest kept), series, changes, templates, extra signals.
    let len = |v: &dyn erased::Len| v.json_len() + 1;
    let mut total = json_len(inc);
    while total > PAYLOAD_BUDGET && !inc.samples.is_empty() {
        total -= len(&inc.samples.remove(0));
    }
    while total > PAYLOAD_BUDGET && !inc.series.is_empty() {
        let (k, v) = inc.series.pop_last().expect("non-empty");
        total -= len(&k) + len(&v);
    }
    while total > PAYLOAD_BUDGET && !inc.changes.is_empty() {
        total -= len(&inc.changes.pop().expect("non-empty"));
    }
    while total > PAYLOAD_BUDGET && !inc.templates.is_empty() {
        total -= len(&inc.templates.pop().expect("non-empty"));
    }
    while total > PAYLOAD_BUDGET && inc.signals.len() > 1 {
        total -= len(&inc.signals.pop().expect("non-empty"));
    }
    while total > PAYLOAD_BUDGET && !inc.context.is_empty() {
        let (k, v) = inc.context.pop_last().expect("non-empty");
        total -= len(&k) + len(&v);
    }
}

fn json_len<T: serde::Serialize + ?Sized>(v: &T) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX / 2, |b| b.len())
}

mod erased {
    pub trait Len {
        fn json_len(&self) -> usize;
    }
    impl<T: serde::Serialize> Len for T {
        fn json_len(&self) -> usize {
            super::json_len(self)
        }
    }
}

const MAX_SAMPLE: usize = 2048;
const MAX_KEY: usize = 512;
const MAX_TITLE: usize = 200;
const MAX_TEMPLATE_TEXT: usize = 1024;

fn clip(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
}

/// Build and render an incident whose every text field is `text`: either a
/// message under the cap or a clean error, never a panic. For fuzzing.
#[doc(hidden)]
pub fn fuzz_render(text: &str) {
    use sentinel_proto::{SignalPayload, TemplatePayload};
    let info = AgentInfo {
        host: "fuzz".into(),
        version: "0".into(),
        config: text.into(),
    };
    let inc = IncidentPayload {
        id: "01J".into(),
        fingerprint: "b3:x".into(),
        severity: Severity::Crit,
        title: text.into(),
        opened_at: text.into(),
        resolved_at: None,
        reopened: 0,
        signals: vec![SignalPayload {
            detector: "fuzz".into(),
            key: text.into(),
            severity: Severity::Warn,
            series: Some(text.into()),
            value: 1.0,
            expected: None,
            z: None,
        }],
        templates: vec![
            TemplatePayload {
                id: "t".into(),
                text: text.repeat(4),
                count_15m: 1,
                first_seen: text.into()
            };
            10
        ],
        samples: vec![text.into(); 60],
        context: BTreeMap::from([(text.into(), serde_json::json!(text))]),
        changes: vec![serde_json::json!({"what": text, "detail": text}); 20],
        series: BTreeMap::new(),
    };
    let msg = incident(
        &info,
        true,
        1,
        MessageType::IncidentOpened,
        inc,
        Some("<r@h>".into()),
        false,
    );
    let key = sentinel_proto::SigningKey::from_bytes(&[7; 32]);
    let signed = crate::transport::mime::sign(&msg, "2026-12-16T00:00:00Z", &key);
    let addrs = crate::transport::mime::Addresses::parse("a@b.example", "c@d.example")
        .expect("static addresses");
    if let Ok(m) = crate::transport::mime::render(&msg, &signed, &addrs) {
        assert!(
            m.formatted().len() < 96 * 1024,
            "rendered message too large"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_incident_is_trimmed() {
        let mut inc = IncidentPayload {
            id: "01J".into(),
            fingerprint: "b3:x".into(),
            severity: Severity::Crit,
            title: "t".into(),
            opened_at: "2026-12-16T21:02:40Z".into(),
            resolved_at: None,
            reopened: 0,
            signals: vec![],
            templates: vec![],
            samples: (0..200).map(|_| "y".repeat(8000)).collect(),
            context: Default::default(),
            changes: vec![],
            series: Default::default(),
        };
        fit(&mut inc);
        assert!(serde_json::to_vec(&inc).unwrap().len() <= PAYLOAD_BUDGET);
        assert!(!inc.samples.is_empty());
    }
}
