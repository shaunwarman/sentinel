//! Sentinel: a one-way local monitoring agent. It watches the host, decides
//! locally what matters, and emails only signed incident reports.
#![forbid(unsafe_code)]

pub mod agent;
pub mod checks;
pub mod collect;
pub mod config;
pub mod detect;
pub mod event;
pub mod incident;
pub mod messages;
pub mod metrics;
pub mod outbox;
pub mod pipeline;
pub mod redact;
pub mod replay;
pub mod secrets;
pub mod stats;
pub mod templates;
pub mod transport;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub fn rfc3339(unix: i64) -> String {
    humantime::format_rfc3339_seconds(UNIX_EPOCH + Duration::from_secs(unix.max(0) as u64))
        .to_string()
}
