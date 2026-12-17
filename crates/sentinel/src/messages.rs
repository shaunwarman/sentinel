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
    inc.samples.truncate(sentinel_proto::MAX_SAMPLES);
    let size = |i: &IncidentPayload| serde_json::to_vec(i).map(|v| v.len()).unwrap_or(usize::MAX);
    while size(inc) > PAYLOAD_BUDGET && !inc.samples.is_empty() {
        let keep = inc.samples.len() / 2;
        inc.samples.truncate(keep);
    }
    while size(inc) > PAYLOAD_BUDGET && !inc.series.is_empty() {
        let last = inc.series.keys().next_back().cloned().expect("non-empty");
        inc.series.remove(&last);
    }
    while size(inc) > PAYLOAD_BUDGET && inc.signals.len() > 1 {
        inc.signals.pop();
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
