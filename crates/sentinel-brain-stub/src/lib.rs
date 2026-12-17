//! Brain stub: verify Sentinel messages the way the brain box will, and print them.
//!
//! Checks, in order: MIME parts present; payload parses against the schema;
//! a key for the payload's host is in the allowlist; the signature verifies;
//! `sent_at` is within the allowed skew; the sequence number is not a replay.
//! Mail and the HTTPS fallback carry the same signed bytes and share one
//! sequence state, so a crit that arrives both ways is accepted once.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use base64::Engine as _;
use mail_parser::{MessageParser, MimeHeaders};
use sentinel_proto::{Envelope, VerifyingKey};
use serde::{Deserialize, Serialize};

pub use sentinel_proto;

/// Accept out-of-order sequence numbers this far below the highest seen.
/// Crit can overtake held warn/info (rate cap, fallback path), so a strict
/// high-water mark would reject legitimate late mail.
pub const SEQ_WINDOW: u64 = 4096;

/// Why a message was not accepted.
#[derive(Debug, Clone, PartialEq)]
pub enum Rejection {
    /// Valid but already seen: expected when a crit arrives over HTTPS and by mail.
    Duplicate(String),
    /// Unsigned, forged, malformed, stale, or a replay outside the window.
    Invalid(String),
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rejection::Duplicate(s) | Rejection::Invalid(s) => f.write_str(s),
        }
    }
}

impl From<String> for Rejection {
    fn from(s: String) -> Self {
        Rejection::Invalid(s)
    }
}

impl From<&str> for Rejection {
    fn from(s: &str) -> Self {
        Rejection::Invalid(s.to_string())
    }
}

pub struct KeyStore {
    keys: HashMap<String, VerifyingKey>,
}

impl KeyStore {
    /// Every `<host>.pub` file in `dir`.
    pub fn load_dir(dir: &Path) -> Result<Self> {
        let mut keys = HashMap::new();
        for entry in
            fs::read_dir(dir).with_context(|| format!("reading key dir {}", dir.display()))?
        {
            let p = entry?.path();
            if p.extension().and_then(|e| e.to_str()) != Some("pub") {
                continue;
            }
            let host = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            let key = sentinel_proto::parse_public_key(&fs::read_to_string(&p)?)
                .with_context(|| format!("parsing {}", p.display()))?;
            keys.insert(host, key);
        }
        Ok(Self { keys })
    }

    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, VerifyingKey)>) -> Self {
        Self {
            keys: pairs.into_iter().collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Body of the HTTPS fallback POST: the same signed bytes the mail carries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestBody {
    pub payload: String,
    pub sig: String,
}

impl IngestBody {
    pub fn decode(&self) -> Result<(Vec<u8>, Vec<u8>), Rejection> {
        let b = base64::engine::general_purpose::STANDARD;
        let p = b
            .decode(&self.payload)
            .map_err(|e| Rejection::Invalid(format!("payload: {e}")))?;
        let s = b
            .decode(&self.sig)
            .map_err(|e| Rejection::Invalid(format!("sig: {e}")))?;
        Ok((p, s))
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct HostSeq {
    pub high: u64,
    /// Seen sequence numbers within the window below `high`.
    pub recent: BTreeSet<u64>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct SeqState {
    pub hosts: BTreeMap<String, HostSeq>,
}

impl SeqState {
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(b) => Ok(serde_json::from_slice(&b)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    /// Would this seq be accepted? Does not record it.
    pub fn check(&self, host: &str, seq: u64) -> Result<(), Rejection> {
        let Some(h) = self.hosts.get(host) else {
            return Ok(());
        };
        if seq > h.high {
            return Ok(());
        }
        if seq + SEQ_WINDOW <= h.high {
            return Err(Rejection::Invalid(format!(
                "seq {seq} is too old (highest seen {})",
                h.high
            )));
        }
        if h.recent.contains(&seq) {
            return Err(Rejection::Duplicate(format!("seq {seq} already seen")));
        }
        Ok(())
    }

    pub fn record(&mut self, host: &str, seq: u64) {
        let h = self.hosts.entry(host.to_string()).or_default();
        h.recent.insert(seq);
        h.high = h.high.max(seq);
        let floor = h.high.saturating_sub(SEQ_WINDOW);
        h.recent = h.recent.split_off(&floor);
    }
}

#[derive(Debug, Clone)]
pub struct Verified {
    pub envelope: Envelope,
    pub subject: String,
    pub shadow: bool,
}

pub struct Verifier<'a> {
    pub keys: &'a KeyStore,
    pub max_skew: Duration,
}

impl Verifier<'_> {
    /// Verify one raw RFC 5322 message. Records the seq on success.
    pub fn verify_mail(
        &self,
        raw: &[u8],
        seqs: &mut SeqState,
        now: SystemTime,
    ) -> Result<Verified, Rejection> {
        let msg = MessageParser::default()
            .parse(raw)
            .ok_or(Rejection::from("not a MIME message"))?;
        let mut payload = None;
        let mut sig = None;
        for part in &msg.parts {
            let Some(ct) = part.content_type() else {
                continue;
            };
            let mime =
                format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or_default()).to_ascii_lowercase();
            if mime == sentinel_proto::PAYLOAD_MIME {
                payload = Some(part.contents().to_vec());
            } else if mime == sentinel_proto::SIG_MIME {
                sig = Some(part.contents().to_vec());
            }
        }
        let payload = payload.ok_or(Rejection::from("no sentinel.json part"))?;
        let sig = sig.ok_or(Rejection::from("no sentinel.sig part"))?;
        let shadow = msg
            .header_raw("X-Sentinel-Mode")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("shadow"));
        let envelope = self.check_parts(&payload, &sig, seqs, now)?;
        if let Some(h) = msg.header_raw("X-Sentinel-Host") {
            if h.trim() != envelope.agent.host {
                return Err(format!(
                    "X-Sentinel-Host {:?} does not match signed host {:?}",
                    h.trim(),
                    envelope.agent.host
                )
                .into());
            }
        }
        seqs.record(&envelope.agent.host, envelope.seq);
        Ok(Verified {
            envelope,
            subject: msg.subject().unwrap_or_default().to_string(),
            shadow,
        })
    }

    /// Verify payload + signature (the HTTPS fallback carries exactly these)
    /// and record the seq.
    pub fn verify_parts(
        &self,
        payload: &[u8],
        sig: &[u8],
        seqs: &mut SeqState,
        now: SystemTime,
    ) -> Result<Envelope, Rejection> {
        let env = self.check_parts(payload, sig, seqs, now)?;
        seqs.record(&env.agent.host, env.seq);
        Ok(env)
    }

    /// Every check, without recording the seq: a message that fails a later
    /// check must not advance the replay state.
    fn check_parts(
        &self,
        payload: &[u8],
        sig: &[u8],
        seqs: &SeqState,
        now: SystemTime,
    ) -> Result<Envelope, Rejection> {
        if payload.len() > sentinel_proto::MAX_MESSAGE_BYTES {
            return Err("payload over size cap".into());
        }
        let env: Envelope =
            serde_json::from_slice(payload).map_err(|e| format!("payload fails schema: {e}"))?;
        if env.v != sentinel_proto::VERSION {
            return Err(format!("unsupported payload version {}", env.v).into());
        }
        let key = self
            .keys
            .keys
            .get(&env.agent.host)
            .ok_or_else(|| format!("no key for host {:?}", env.agent.host))?;
        sentinel_proto::verify(key, payload, sig).map_err(|e| Rejection::Invalid(e.to_string()))?;
        let sent =
            humantime::parse_rfc3339(&env.sent_at).map_err(|e| format!("bad sent_at: {e}"))?;
        let skew = now
            .duration_since(sent)
            .or_else(|_| sent.duration_since(now))
            .unwrap_or_default();
        if skew > self.max_skew {
            return Err(format!(
                "sent_at {} is {}s from our clock",
                env.sent_at,
                skew.as_secs()
            )
            .into());
        }
        seqs.check(&env.agent.host, env.seq)?;
        Ok(env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seq_window() {
        let mut s = SeqState::default();
        assert!(s.check("a", 5).is_ok());
        s.record("a", 5);
        assert!(matches!(s.check("a", 5), Err(Rejection::Duplicate(_))));
        assert!(s.check("a", 4).is_ok(), "late but unseen is accepted");
        s.record("a", 4);
        assert!(s.check("a", 4).is_err());
        s.record("a", 10_000);
        assert!(
            matches!(s.check("a", 5), Err(Rejection::Invalid(_))),
            "outside window"
        );
        assert!(s.check("b", 1).is_ok());
    }

    #[test]
    fn ingest_body_decodes() {
        let b = IngestBody {
            payload: "e30=".into(),
            sig: "e30=".into(),
        };
        let (p, s) = b.decode().unwrap();
        assert_eq!(p, b"{}");
        assert_eq!(s, b"{}");
        assert!(IngestBody {
            payload: "!".into(),
            sig: "".into()
        }
        .decode()
        .is_err());
    }
}
