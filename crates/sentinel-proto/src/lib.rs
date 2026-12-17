//! Wire format shared by the Sentinel agent and the brain box.
//!
//! A Sentinel message is a JSON [`Envelope`] (MIME part `sentinel.json`) plus a
//! detached Ed25519 signature over its exact bytes ([`SigPart`], MIME part
//! `sentinel.sig`). The envelope carries host, sequence number and send time,
//! so the signature covers all three.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, Verifier};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Payload schema version.
pub const VERSION: u32 = 1;
/// MIME type of the payload part.
pub const PAYLOAD_MIME: &str = "application/vnd.sentinel+json";
/// MIME type of the signature part.
pub const SIG_MIME: &str = "application/vnd.sentinel.sig";
/// Hard cap on a whole message, all parts included.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// Most redacted sample lines an incident may carry.
pub const MAX_SAMPLES: usize = 50;

const PUBKEY_PREFIX: &str = "sentinel-ed25519";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Crit,
}

impl Severity {
    pub fn tag(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Crit => "CRIT",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Crit => "crit",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageType {
    #[serde(rename = "incident.opened")]
    IncidentOpened,
    #[serde(rename = "incident.updated")]
    IncidentUpdated,
    #[serde(rename = "incident.resolved")]
    IncidentResolved,
    #[serde(rename = "heartbeat")]
    Heartbeat,
    #[serde(rename = "digest")]
    Digest,
    #[serde(rename = "agent.status")]
    AgentStatus,
}

impl MessageType {
    pub fn as_str(self) -> &'static str {
        match self {
            MessageType::IncidentOpened => "incident.opened",
            MessageType::IncidentUpdated => "incident.updated",
            MessageType::IncidentResolved => "incident.resolved",
            MessageType::Heartbeat => "heartbeat",
            MessageType::Digest => "digest",
            MessageType::AgentStatus => "agent.status",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInfo {
    pub host: String,
    pub version: String,
    /// `sha256:<hex>` of the active config file.
    pub config: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub v: u32,
    #[serde(rename = "type")]
    pub kind: MessageType,
    pub agent: AgentInfo,
    pub seq: u64,
    /// RFC 3339, UTC, set when the message is signed for sending.
    pub sent_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident: Option<IncidentPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<HeartbeatPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusPayload>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentPayload {
    /// ULID; stable across reopen within the flap window.
    pub id: String,
    pub fingerprint: String,
    pub severity: Severity,
    pub title: String,
    pub opened_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    #[serde(default)]
    pub reopened: u32,
    pub signals: Vec<SignalPayload>,
    #[serde(default)]
    pub templates: Vec<TemplatePayload>,
    #[serde(default)]
    pub samples: Vec<String>,
    #[serde(default)]
    pub context: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub changes: Vec<serde_json::Value>,
    /// Related series over the last 15 minutes: `[unix_seconds, value]` points.
    #[serde(default)]
    pub series: BTreeMap<String, Vec<(i64, f64)>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalPayload {
    pub detector: String,
    pub key: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series: Option<String>,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub z: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplatePayload {
    pub id: String,
    pub text: String,
    pub count_15m: u64,
    pub first_seen: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatPayload {
    pub uptime_s: u64,
    pub interval_s: u64,
    pub open_incidents: u32,
    /// The agent's own counters: lines read/dropped, outbox depth, RSS, ...
    pub stats: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusPayload {
    /// start, stop, config_change, config_rejected, dropped_data, storm
    pub event: String,
    pub severity: Severity,
    pub detail: String,
    #[serde(default)]
    pub counts: BTreeMap<String, u64>,
}

impl Envelope {
    pub fn severity(&self) -> Severity {
        if let Some(i) = &self.incident {
            return i.severity;
        }
        if let Some(s) = &self.status {
            return s.severity;
        }
        Severity::Info
    }
}

// ---------------------------------------------------------------- signing

#[derive(Debug, thiserror::Error)]
pub enum SigError {
    #[error("malformed signature part: {0}")]
    Malformed(String),
    #[error("signature made by key {got}, expected {want}")]
    WrongKey { got: String, want: String },
    #[error("bad signature")]
    Bad,
    #[error("malformed public key: {0}")]
    BadKey(String),
}

/// Contents of the `sentinel.sig` MIME part.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigPart {
    pub v: u32,
    pub alg: String,
    pub key_id: String,
    /// Base64 Ed25519 signature over the exact bytes of `sentinel.json`.
    pub sig: String,
}

/// Short id of a public key: first 16 hex chars of SHA-256 over its bytes.
pub fn key_id(key: &VerifyingKey) -> String {
    let digest = Sha256::digest(key.as_bytes());
    hex::encode(&digest[..8])
}

pub fn sign(key: &SigningKey, payload: &[u8]) -> SigPart {
    let sig = key.sign(payload);
    SigPart {
        v: 1,
        alg: "ed25519".into(),
        key_id: key_id(&key.verifying_key()),
        sig: B64.encode(sig.to_bytes()),
    }
}

pub fn verify(key: &VerifyingKey, payload: &[u8], sig_part: &[u8]) -> Result<(), SigError> {
    let part: SigPart =
        serde_json::from_slice(sig_part).map_err(|e| SigError::Malformed(e.to_string()))?;
    if part.v != 1 || part.alg != "ed25519" {
        return Err(SigError::Malformed(format!(
            "unsupported v={} alg={}",
            part.v, part.alg
        )));
    }
    let want = key_id(key);
    if part.key_id != want {
        return Err(SigError::WrongKey {
            got: part.key_id,
            want,
        });
    }
    let raw = B64
        .decode(part.sig.trim())
        .map_err(|e| SigError::Malformed(e.to_string()))?;
    let bytes: [u8; 64] = raw
        .try_into()
        .map_err(|_| SigError::Malformed("signature is not 64 bytes".into()))?;
    key.verify(payload, &Signature::from_bytes(&bytes))
        .map_err(|_| SigError::Bad)
}

/// Public key line: `sentinel-ed25519 <base64> [comment]`.
pub fn format_public_key(key: &VerifyingKey, comment: &str) -> String {
    format!("{PUBKEY_PREFIX} {} {comment}", B64.encode(key.as_bytes()))
        .trim_end()
        .to_string()
        + "\n"
}

pub fn parse_public_key(text: &str) -> Result<VerifyingKey, SigError> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| SigError::BadKey("empty".into()))?;
    let mut parts = line.split_whitespace();
    if parts.next() != Some(PUBKEY_PREFIX) {
        return Err(SigError::BadKey(format!(
            "expected '{PUBKEY_PREFIX} <base64>'"
        )));
    }
    let b64 = parts
        .next()
        .ok_or_else(|| SigError::BadKey("missing key".into()))?;
    let raw = B64
        .decode(b64)
        .map_err(|e| SigError::BadKey(e.to_string()))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| SigError::BadKey("not 32 bytes".into()))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| SigError::BadKey(e.to_string()))
}

/// Secret key file: the 32-byte seed in base64 on one line.
pub fn format_secret_key(key: &SigningKey) -> String {
    B64.encode(key.to_bytes()) + "\n"
}

pub fn parse_secret_key(text: &str) -> Result<SigningKey, SigError> {
    let raw = B64
        .decode(text.trim())
        .map_err(|e| SigError::BadKey(e.to_string()))?;
    let seed: [u8; 32] = raw
        .try_into()
        .map_err(|_| SigError::BadKey("not 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn sign_verify_roundtrip() {
        let k = key();
        let sig = serde_json::to_vec(&sign(&k, b"hello")).unwrap();
        verify(&k.verifying_key(), b"hello", &sig).unwrap();
        assert!(matches!(
            verify(&k.verifying_key(), b"hellO", &sig),
            Err(SigError::Bad)
        ));
        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert!(matches!(
            verify(&other.verifying_key(), b"hello", &sig),
            Err(SigError::WrongKey { .. })
        ));
    }

    #[test]
    fn key_text_roundtrip() {
        let k = key();
        let pubtext = format_public_key(&k.verifying_key(), "mx2");
        assert_eq!(parse_public_key(&pubtext).unwrap(), k.verifying_key());
        assert_eq!(
            parse_secret_key(&format_secret_key(&k)).unwrap().to_bytes(),
            k.to_bytes()
        );
    }

    #[test]
    fn envelope_rejects_unknown_fields() {
        let j = r#"{"v":1,"type":"heartbeat","agent":{"host":"a","version":"0","config":"x"},
                   "seq":1,"sent_at":"2026-12-16T21:04:11Z","evil":true}"#;
        assert!(serde_json::from_str::<Envelope>(j).is_err());
    }
}
