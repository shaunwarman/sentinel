//! Parse journald JSON records, Node JSON log lines and plain syslog lines into
//! one [`Event`]. Every input here is attacker-influenced, so parsing is
//! length-bounded and nothing is interpreted beyond picking out fields.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// Structured fields kept from a log line (after redaction). Everything else is dropped.
const KEPT_FIELDS: &[&str] = &[
    "err.code",
    "code",
    "domain",
    "receiving_domain",
    "status",
    "response_code",
];
const MAX_FIELD_LEN: usize = 256;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
            Level::Fatal => "fatal",
        }
    }

    /// syslog / journald PRIORITY.
    fn from_priority(p: u64) -> Level {
        match p {
            0..=2 => Level::Fatal,
            3 => Level::Error,
            4 => Level::Warn,
            5 | 6 => Level::Info,
            _ => Level::Debug,
        }
    }

    /// pino numbers (10..60) or names.
    fn from_value(v: &Value) -> Option<Level> {
        match v {
            Value::Number(n) => n.as_u64().map(|n| match n {
                0..=20 => Level::Debug,
                21..=30 => Level::Info,
                31..=40 => Level::Warn,
                41..=50 => Level::Error,
                _ => Level::Fatal,
            }),
            Value::String(s) => Some(match s.to_ascii_lowercase().as_str() {
                "trace" | "debug" => Level::Debug,
                "info" | "notice" | "log" => Level::Info,
                "warn" | "warning" => Level::Warn,
                "error" | "err" => Level::Error,
                "fatal" | "crit" | "critical" | "alert" | "emerg" | "panic" => Level::Fatal,
                _ => return None,
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub ts: SystemTime,
    pub unit: String,
    pub level: Level,
    pub msg: String,
    pub fields: BTreeMap<String, String>,
    /// How many real lines this event stands for (> 1 when a log storm is sampled).
    pub weight: u32,
}

/// One journald record from `journalctl --output=json`.
pub fn parse_journal_record(line: &str) -> Option<Event> {
    let rec: Value = serde_json::from_str(line).ok()?;
    let obj = rec.as_object()?;
    let msg = match obj.get("MESSAGE")? {
        Value::String(s) => s.clone(),
        // Non-UTF-8 messages arrive as byte arrays.
        Value::Array(bytes) => {
            let raw: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().map(|b| b as u8))
                .collect();
            String::from_utf8_lossy(&raw).into_owned()
        }
        _ => return None,
    };
    let unit = obj
        .get("_SYSTEMD_UNIT")
        .or_else(|| obj.get("SYSLOG_IDENTIFIER"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .trim_end_matches(".service")
        .to_string();
    let priority = obj
        .get("PRIORITY")
        .and_then(|p| {
            p.as_str()
                .and_then(|s| s.parse().ok())
                .or_else(|| p.as_u64())
        })
        .unwrap_or(6);
    let ts = obj
        .get("__REALTIME_TIMESTAMP")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .map(|us| UNIX_EPOCH + Duration::from_micros(us))
        .unwrap_or_else(SystemTime::now);

    // Node apps write JSON lines; journald stores them as MESSAGE.
    if let Some(mut ev) = parse_app_json(&msg, &unit, ts) {
        if ev.level < Level::from_priority(priority) {
            ev.level = Level::from_priority(priority);
        }
        return Some(ev);
    }
    Some(Event {
        ts,
        unit,
        level: Level::from_priority(priority),
        msg,
        fields: BTreeMap::new(),
        weight: 1,
    })
}

/// A JSON line from a Node app: `{level, msg|message, time, err: {code}, ...}`.
pub fn parse_app_json(line: &str, unit: &str, ts: SystemTime) -> Option<Event> {
    let t = line.trim_start();
    if !t.starts_with('{') {
        return None;
    }
    let v: Value = serde_json::from_str(t).ok()?;
    let obj = v.as_object()?;
    let level = obj
        .get("level")
        .and_then(Level::from_value)
        .unwrap_or(Level::Info);
    let mut msg = obj
        .get("msg")
        .or_else(|| obj.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let err = obj.get("err").and_then(Value::as_object);
    if let Some(m) = err.and_then(|e| e.get("message")).and_then(Value::as_str) {
        if msg.is_empty() {
            msg = m.to_string();
        } else {
            msg = format!("{msg}: {m}");
        }
    }
    let mut fields = BTreeMap::new();
    for key in KEPT_FIELDS {
        let val = if let Some(sub) = key.strip_prefix("err.") {
            err.and_then(|e| e.get(sub))
        } else {
            obj.get(*key)
        };
        if let Some(val) = val.and_then(scalar) {
            fields.insert((*key).to_string(), truncate(val, MAX_FIELD_LEN));
        }
    }
    Some(Event {
        ts,
        unit: unit.to_string(),
        level,
        msg,
        fields,
        weight: 1,
    })
}

/// Plain syslog-ish line from a tailed file: optional `<PRI>`, otherwise level guessed from words.
pub fn parse_plain(line: &str, unit: &str, ts: SystemTime) -> Event {
    let (level, rest) = match line.strip_prefix('<').and_then(|r| r.split_once('>')) {
        Some((pri, rest)) if pri.len() <= 3 => match pri.parse::<u64>() {
            Ok(p) => (Level::from_priority(p % 8), rest),
            Err(_) => (guess_level(line), line),
        },
        _ => (guess_level(line), line),
    };
    Event {
        ts,
        unit: unit.to_string(),
        level,
        msg: rest.to_string(),
        fields: BTreeMap::new(),
        weight: 1,
    }
}

fn guess_level(line: &str) -> Level {
    let head: String = line
        .chars()
        .take(200)
        .collect::<String>()
        .to_ascii_lowercase();
    if head.contains("fatal") || head.contains("panic") || head.contains("crit") {
        Level::Fatal
    } else if head.contains("error") || head.contains(" err ") {
        Level::Error
    } else if head.contains("warn") {
        Level::Warn
    } else {
        Level::Info
    }
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_with_node_json() {
        let rec = r#"{"__REALTIME_TIMESTAMP":"1766000000000000","PRIORITY":"6","_SYSTEMD_UNIT":"forward-email-smtp.service","MESSAGE":"{\"level\":50,\"msg\":\"send failed\",\"err\":{\"code\":\"ECONNREFUSED\",\"message\":\"connect ECONNREFUSED 10.0.0.1:27017\"},\"password\":\"x\"}"}"#;
        let ev = parse_journal_record(rec).unwrap();
        assert_eq!(ev.unit, "forward-email-smtp");
        assert_eq!(ev.level, Level::Error);
        assert_eq!(ev.msg, "send failed: connect ECONNREFUSED 10.0.0.1:27017");
        assert_eq!(ev.fields.get("err.code").unwrap(), "ECONNREFUSED");
        assert!(!ev.fields.contains_key("password"));
    }

    #[test]
    fn journal_plain_and_bytes() {
        let rec = r#"{"PRIORITY":"3","SYSLOG_IDENTIFIER":"kernel","MESSAGE":[104,105,255]}"#;
        let ev = parse_journal_record(rec).unwrap();
        assert_eq!(ev.unit, "kernel");
        assert_eq!(ev.level, Level::Error);
        assert!(ev.msg.starts_with("hi"));
    }

    #[test]
    fn garbage_is_ignored() {
        assert!(parse_journal_record("not json").is_none());
        assert!(parse_journal_record("[]").is_none());
        assert!(parse_journal_record("{}").is_none());
    }

    #[test]
    fn plain_priority() {
        let ev = parse_plain("<11>disk exploded", "app", UNIX_EPOCH);
        assert_eq!(ev.level, Level::Error);
        assert_eq!(ev.msg, "disk exploded");
    }

    #[test]
    fn truncate_respects_utf8() {
        assert_eq!(truncate("héllo".into(), 2), "h…");
    }
}
