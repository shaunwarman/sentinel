//! Append-only store of outgoing messages, keyed by the per-host sequence number.
//!
//! * Capped by size and age. When full it drops info before warn and never
//!   drops crit, and counts what it dropped so the agent can report it.
//! * Only the newest unsent heartbeat is kept; older ones are superseded.
//! * Messages are signed at send time (see `transport`), so one that waited
//!   out a long outage still carries a fresh `sent_at`.
//! * If the disk write fails (disk full) messages are held in memory, up to
//!   8 MB, and retried from there.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use redb::{Database, ReadableTable, TableDefinition};
use sentinel_proto::{Envelope, MessageType, Severity};
use serde::{Deserialize, Serialize};

const MESSAGES: TableDefinition<u64, &[u8]> = TableDefinition::new("messages");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const NEXT_SEQ: &str = "next_seq";
pub const MEM_CAP: usize = 8 * 1024 * 1024;

/// A message waiting to go out. Everything except `sent_at` and the signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutMessage {
    pub envelope: Envelope,
    pub subject: String,
    pub text: String,
    pub message_id: String,
    pub in_reply_to: Option<String>,
    pub shadow: bool,
    /// Exempt from the hourly cap (the one storm summary per window).
    #[serde(default)]
    pub cap_exempt: bool,
    /// Also send over the fallback path (crit about mail delivery itself).
    #[serde(default)]
    pub transport_sensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    created: i64,
    msg: OutMessage,
}

#[derive(Debug, Clone)]
pub struct Meta {
    pub kind: MessageType,
    pub severity: Severity,
    pub created: i64,
    pub size: usize,
    pub attempts: u32,
    pub next_attempt: i64,
    pub cap_exempt: bool,
    in_memory: bool,
}

pub struct Outbox {
    db: Database,
    index: BTreeMap<u64, Meta>,
    mem: BTreeMap<u64, Vec<u8>>,
    next_seq: u64,
    max_bytes: u64,
    max_age: i64,
    bytes: u64,
    dropped: BTreeMap<Severity, u64>,
}

impl Outbox {
    pub fn open(path: &Path, max_bytes: u64, max_age_s: i64) -> Result<Self> {
        let db =
            Database::create(path).with_context(|| format!("opening outbox {}", path.display()))?;
        let w = db.begin_write()?;
        {
            w.open_table(MESSAGES)?;
            w.open_table(META)?;
        }
        w.commit()?;

        let mut index = BTreeMap::new();
        let mut bytes = 0u64;
        let mut corrupt = Vec::new();
        let next_seq;
        {
            let r = db.begin_read()?;
            let t = r.open_table(MESSAGES)?;
            for item in t.iter()? {
                let (k, v) = item?;
                let seq = k.value();
                let raw = v.value();
                match serde_json::from_slice::<Stored>(raw) {
                    Ok(s) => {
                        bytes += raw.len() as u64;
                        index.insert(seq, meta_of(&s, raw.len(), false));
                    }
                    Err(_) => corrupt.push(seq),
                }
            }
            let m = r.open_table(META)?;
            let stored = m.get(NEXT_SEQ)?.map(|v| v.value()).unwrap_or(1);
            next_seq = stored.max(index.keys().next_back().map_or(1, |s| s + 1));
        }
        let ob = Self {
            db,
            index,
            mem: BTreeMap::new(),
            next_seq,
            max_bytes,
            max_age: max_age_s,
            bytes,
            dropped: BTreeMap::new(),
        };
        for seq in corrupt {
            tracing::warn!(seq, "dropping unreadable outbox entry");
            ob.delete_db(seq);
        }
        Ok(ob)
    }

    pub fn set_limits(&mut self, max_bytes: u64, max_age_s: i64) {
        self.max_bytes = max_bytes;
        self.max_age = max_age_s;
    }

    /// Allocate the next sequence number and store the message `build` makes for it.
    pub fn enqueue(&mut self, now: i64, build: impl FnOnce(u64) -> OutMessage) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let msg = build(seq);
        if msg.envelope.kind == MessageType::Heartbeat {
            let old: Vec<u64> = self
                .index
                .iter()
                .filter(|(_, m)| m.kind == MessageType::Heartbeat)
                .map(|(s, _)| *s)
                .collect();
            for s in old {
                self.remove(s);
            }
        }
        let stored = Stored { created: now, msg };
        let raw = serde_json::to_vec(&stored).expect("outbox entries serialise");
        self.make_room(raw.len() as u64);
        let mut meta = meta_of(&stored, raw.len(), false);
        meta.next_attempt = now;
        if let Err(e) = self.put_db(seq, &raw) {
            tracing::error!(error = %e, seq, "outbox write failed; holding message in memory");
            let mem_used: usize = self.mem.values().map(Vec::len).sum();
            if mem_used + raw.len() > MEM_CAP && stored.msg.envelope.severity() != Severity::Crit {
                *self
                    .dropped
                    .entry(stored.msg.envelope.severity())
                    .or_default() += 1;
                return seq;
            }
            meta.in_memory = true;
            self.mem.insert(seq, raw.clone());
        }
        self.bytes += raw.len() as u64;
        self.index.insert(seq, meta);
        seq
    }

    fn put_db(&self, seq: u64, raw: &[u8]) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(MESSAGES)?;
            t.insert(seq, raw)?;
            let mut m = w.open_table(META)?;
            m.insert(NEXT_SEQ, self.next_seq)?;
        }
        w.commit()?;
        Ok(())
    }

    fn delete_db(&self, seq: u64) {
        let res = (|| -> Result<()> {
            let w = self.db.begin_write()?;
            {
                let mut t = w.open_table(MESSAGES)?;
                t.remove(seq)?;
            }
            w.commit()?;
            Ok(())
        })();
        if let Err(e) = res {
            tracing::warn!(error = %e, seq, "outbox delete failed");
        }
    }

    fn remove(&mut self, seq: u64) {
        if let Some(m) = self.index.remove(&seq) {
            self.bytes = self.bytes.saturating_sub(m.size as u64);
            if m.in_memory {
                self.mem.remove(&seq);
            } else {
                self.delete_db(seq);
            }
        }
    }

    /// Drop oldest info, then oldest warn, until `incoming` fits. Never crit.
    fn make_room(&mut self, incoming: u64) {
        for sev in [Severity::Info, Severity::Warn] {
            while self.bytes + incoming > self.max_bytes {
                let victim = self
                    .index
                    .iter()
                    .find(|(_, m)| m.severity == sev)
                    .map(|(s, _)| *s);
                match victim {
                    Some(s) => {
                        self.remove(s);
                        *self.dropped.entry(sev).or_default() += 1;
                    }
                    None => break,
                }
            }
        }
    }

    /// Drop non-crit messages older than the age cap.
    pub fn expire(&mut self, now: i64) {
        let old: Vec<(u64, Severity)> = self
            .index
            .iter()
            .filter(|(_, m)| m.severity != Severity::Crit && now - m.created > self.max_age)
            .map(|(s, m)| (*s, m.severity))
            .collect();
        for (s, sev) in old {
            self.remove(s);
            *self.dropped.entry(sev).or_default() += 1;
        }
        // Retry spilled messages on disk once there is room again.
        let spilled: Vec<u64> = self.mem.keys().copied().collect();
        for seq in spilled {
            let raw = self.mem[&seq].clone();
            if self.put_db(seq, &raw).is_ok() {
                self.mem.remove(&seq);
                if let Some(m) = self.index.get_mut(&seq) {
                    m.in_memory = false;
                }
            } else {
                break;
            }
        }
    }

    /// The lowest-seq message that is due and that `allow` lets through.
    pub fn next_ready(
        &self,
        now: i64,
        mut allow: impl FnMut(&Meta) -> bool,
    ) -> Option<(u64, OutMessage)> {
        let seq = self
            .index
            .iter()
            .find(|(_, m)| m.next_attempt <= now && allow(m))
            .map(|(s, _)| *s)?;
        self.load(seq).map(|m| (seq, m))
    }

    /// Non-crit, non-exempt messages that are due but held back.
    pub fn held(&self, now: i64) -> usize {
        self.index
            .values()
            .filter(|m| m.next_attempt <= now && m.severity != Severity::Crit && !m.cap_exempt)
            .count()
    }

    fn load(&self, seq: u64) -> Option<OutMessage> {
        let raw = match self.mem.get(&seq) {
            Some(r) => r.clone(),
            None => {
                let r = self.db.begin_read().ok()?;
                let t = r.open_table(MESSAGES).ok()?;
                let v = t.get(seq).ok()??;
                v.value().to_vec()
            }
        };
        serde_json::from_slice::<Stored>(&raw).ok().map(|s| s.msg)
    }

    pub fn ack(&mut self, seq: u64) {
        self.remove(seq);
    }

    pub fn fail(&mut self, seq: u64, now: i64) {
        if let Some(m) = self.index.get_mut(&seq) {
            m.attempts += 1;
            m.next_attempt = now + backoff(m.attempts);
        }
    }

    pub fn depth(&self) -> usize {
        self.index.len()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn oldest_age(&self, now: i64) -> i64 {
        self.index
            .values()
            .map(|m| now - m.created)
            .max()
            .unwrap_or(0)
    }

    pub fn take_dropped(&mut self) -> BTreeMap<Severity, u64> {
        std::mem::take(&mut self.dropped)
    }
}

fn meta_of(s: &Stored, size: usize, in_memory: bool) -> Meta {
    Meta {
        kind: s.msg.envelope.kind,
        severity: s.msg.envelope.severity(),
        created: s.created,
        size,
        attempts: 0,
        next_attempt: 0,
        cap_exempt: s.msg.cap_exempt,
        in_memory,
    }
}

/// 5 s, 10 s, 20 s ... capped at 5 minutes.
pub fn backoff(attempts: u32) -> i64 {
    (5i64 << attempts.saturating_sub(1).min(6)).min(300)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_proto::{AgentInfo, StatusPayload};

    fn msg(seq: u64, kind: MessageType, sev: Severity, pad: usize) -> OutMessage {
        OutMessage {
            envelope: Envelope {
                v: 1,
                kind,
                agent: AgentInfo {
                    host: "h".into(),
                    version: "0".into(),
                    config: "c".into(),
                },
                seq,
                sent_at: String::new(),
                incident: None,
                heartbeat: None,
                status: Some(StatusPayload {
                    event: "x".into(),
                    severity: sev,
                    detail: "p".repeat(pad),
                    counts: Default::default(),
                }),
            },
            subject: "s".into(),
            text: "t".into(),
            message_id: format!("<{seq}@h>"),
            in_reply_to: None,
            shadow: false,
            cap_exempt: false,
            transport_sensitive: false,
        }
    }

    #[test]
    fn seq_persists_and_messages_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("outbox.redb");
        {
            let mut o = Outbox::open(&p, 1 << 20, 3600).unwrap();
            assert_eq!(
                o.enqueue(0, |s| msg(s, MessageType::AgentStatus, Severity::Warn, 1)),
                1
            );
            assert_eq!(
                o.enqueue(0, |s| msg(s, MessageType::AgentStatus, Severity::Warn, 1)),
                2
            );
            o.ack(2);
        }
        let mut o = Outbox::open(&p, 1 << 20, 3600).unwrap();
        assert_eq!(o.depth(), 1);
        assert_eq!(
            o.enqueue(0, |s| msg(s, MessageType::AgentStatus, Severity::Warn, 1)),
            3
        );
        let (seq, m) = o.next_ready(0, |_| true).unwrap();
        assert_eq!((seq, m.envelope.seq), (1, 1));
    }

    #[test]
    fn drops_info_then_warn_never_crit() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = Outbox::open(&dir.path().join("o.redb"), 6000, 3600).unwrap();
        for _ in 0..3 {
            o.enqueue(0, |s| {
                msg(s, MessageType::AgentStatus, Severity::Crit, 1000)
            });
        }
        o.enqueue(0, |s| {
            msg(s, MessageType::AgentStatus, Severity::Info, 1000)
        });
        o.enqueue(0, |s| {
            msg(s, MessageType::AgentStatus, Severity::Warn, 1000)
        });
        o.enqueue(0, |s| {
            msg(s, MessageType::AgentStatus, Severity::Crit, 1000)
        });
        let d = o.take_dropped();
        assert_eq!(d.get(&Severity::Info), Some(&1));
        assert_eq!(d.get(&Severity::Warn), Some(&1));
        assert_eq!(d.get(&Severity::Crit), None);
        assert_eq!(o.depth(), 4);
    }

    #[test]
    fn heartbeats_supersede_and_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = Outbox::open(&dir.path().join("o.redb"), 1 << 20, 3600).unwrap();
        o.enqueue(0, |s| msg(s, MessageType::Heartbeat, Severity::Info, 1));
        o.enqueue(0, |s| msg(s, MessageType::Heartbeat, Severity::Info, 1));
        assert_eq!(o.depth(), 1);
        let (seq, _) = o.next_ready(0, |_| true).unwrap();
        o.fail(seq, 0);
        assert!(o.next_ready(1, |_| true).is_none());
        assert!(o.next_ready(5, |_| true).is_some());
        assert_eq!(backoff(1), 5);
        assert_eq!(backoff(20), 300);
    }

    #[test]
    fn expiry_spares_crit() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = Outbox::open(&dir.path().join("o.redb"), 1 << 20, 100).unwrap();
        o.enqueue(0, |s| msg(s, MessageType::AgentStatus, Severity::Warn, 1));
        o.enqueue(0, |s| msg(s, MessageType::AgentStatus, Severity::Crit, 1));
        o.expire(1000);
        assert_eq!(o.depth(), 1);
        assert_eq!(o.take_dropped().get(&Severity::Warn), Some(&1));
    }
}
