//! Read numbers from a local JSON endpoint into series, e.g. queue depth and
//! the age of the oldest queued message from an app's health endpoint.

use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

use serde_json::Value;

const MAX_BODY: u64 = 1 << 20;

pub fn extract(
    doc: &Value,
    fields: &BTreeMap<String, String>,
) -> (Vec<(String, f64)>, Vec<String>) {
    let mut got = Vec::new();
    let mut missing = Vec::new();
    for (series, pointer) in fields {
        let v = doc.pointer(pointer).and_then(|v| match v {
            Value::Number(n) => n.as_f64(),
            Value::Bool(b) => Some(*b as u8 as f64),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        });
        match v {
            Some(v) => got.push((series.clone(), v)),
            None => missing.push(pointer.clone()),
        }
    }
    (got, missing)
}

/// Blocking: run on the blocking pool.
pub fn fetch(url: &str, timeout: Duration) -> Result<Value, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .build();
    let resp = agent.get(url).call().map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    resp.into_reader()
        .take(MAX_BODY)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&body).map_err(|e| format!("not JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointers() {
        let doc =
            serde_json::json!({"queue": {"depth": 18211, "oldest_age_s": "905.5", "paused": true}});
        let fields: BTreeMap<String, String> = [
            ("smtp.queue.depth", "/queue/depth"),
            ("smtp.queue.oldest_seconds", "/queue/oldest_age_s"),
            ("smtp.queue.paused", "/queue/paused"),
            ("x", "/nope"),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let (got, missing) = extract(&doc, &fields);
        assert_eq!(got.len(), 3);
        assert!(got.contains(&("smtp.queue.oldest_seconds".into(), 905.5)));
        assert_eq!(missing, ["/nope"]);
    }
}
