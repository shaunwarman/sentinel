//! `sentinel replay`: run recorded logs through the real pipeline on the
//! recording's own clock and report the incidents Sentinel would have sent.
//!
//! Inputs are `journalctl --output=json` exports (one record per line).
//! Optional training logs run first with output discarded, so templates and
//! baselines are warm when the fixture starts. Time is simulated: a 10-second
//! tick runs between events exactly as the agent's would, so hours of logs
//! replay in seconds. Storm sampling and redaction apply as on a host.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sentinel_proto::{AgentInfo, IncidentPayload, MessageType, SigningKey};

use crate::collect::Sampler;
use crate::config::Config;
use crate::event::{parse_journal_record, Event};
use crate::incident::{Book, EmitKind};
use crate::messages;
use crate::pipeline::Pipeline;
use crate::redact::Redactor;
use crate::transport::mime;

const TICK: i64 = 10;

pub struct Options {
    pub config: Config,
    pub journals: Vec<PathBuf>,
    pub train: Vec<PathBuf>,
    /// Treat the template miner as past its warm-up from the first event.
    pub warm: bool,
    /// Keep ticking this long after the last event, to see resolutions.
    pub tail: i64,
    /// Write the emails that would be sent to this maildir.
    pub out: Option<PathBuf>,
    pub redact_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub at: i64,
    pub kind: EmitKind,
    pub payload: IncidentPayload,
}

impl Record {
    /// One stable line per emit, for humans and snapshot files.
    pub fn line(&self) -> String {
        let p = &self.payload;
        let kind = match self.kind {
            EmitKind::Opened => "opened",
            EmitKind::Updated => "updated",
            EmitKind::Resolved => "resolved",
        };
        let mut sigs: Vec<String> = p
            .signals
            .iter()
            .map(|s| format!("{}:{}", s.detector, s.key))
            .collect();
        sigs.sort();
        format!(
            "{} {kind:<8} [{}] {} | {}",
            crate::rfc3339(self.at),
            p.severity,
            p.title,
            sigs.join(", ")
        )
    }
}

fn read_events(path: &Path, redactor: &Redactor, lps: u32) -> Result<(Vec<(i64, Event)>, u64)> {
    let f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut out = Vec::new();
    let mut bad = 0;
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match parse_journal_record(&line) {
            Some(mut ev) => {
                ev.msg = redactor.redact(&ev.msg);
                let ts = ev
                    .ts
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                out.push((ts, ev));
            }
            None => bad += 1,
        }
    }
    // Journal exports are in order, but merged sources may not be.
    out.sort_by_key(|(ts, _)| *ts);
    // Storm sampling per source, as each collector does.
    let mut sampler = Sampler::new(lps);
    out.retain_mut(|(ts, ev)| match sampler.admit(*ts) {
        Some(w) => {
            ev.weight = w;
            true
        }
        None => false,
    });
    Ok((out, bad))
}

fn load_all(paths: &[PathBuf], redactor: &Redactor, lps: u32) -> Result<Vec<(i64, Event)>> {
    let mut all = Vec::new();
    for p in paths {
        let (evs, bad) = read_events(p, redactor, lps)?;
        if bad > 0 {
            tracing::warn!(file = %p.display(), bad, "skipped unparseable records");
        }
        all.extend(evs);
    }
    all.sort_by_key(|(ts, _)| *ts);
    Ok(all)
}

/// Drive the pipeline over `events`, ticking every 10 s of recorded time.
fn drive(
    pipe: &mut Pipeline,
    events: &[(i64, Event)],
    from: i64,
    until: i64,
    mut on_tick: impl FnMut(&mut Pipeline, i64),
) -> i64 {
    let mut next = from - from.rem_euclid(TICK) + TICK;
    for (ts, ev) in events {
        while next <= *ts {
            on_tick(pipe, next);
            next += TICK;
        }
        pipe.on_event(ev, *ts);
    }
    while next <= until {
        on_tick(pipe, next);
        next += TICK;
    }
    next
}

pub fn run(opts: &Options) -> Result<Vec<Record>> {
    let cfg = &opts.config;
    let redactor = Redactor::new(opts.redact_key.clone(), &cfg.redact.keep_ips)?;
    let lps = cfg.limits.lines_per_sec;
    let train = load_all(&opts.train, &redactor, lps)?;
    let events = load_all(&opts.journals, &redactor, lps)?;
    let Some(first) = train.first().or(events.first()).map(|e| e.0) else {
        return Ok(Vec::new());
    };
    let start = if opts.warm {
        first - cfg.templates.warmup.as_secs() as i64
    } else {
        first
    };
    let mut pipe = Pipeline::new(cfg, Book::default(), start)?;

    let mut clock = first;
    if !train.is_empty() {
        let last = train.last().map_or(first, |e| e.0);
        clock = drive(&mut pipe, &train, first, last, |p, t| {
            p.record_rates(t);
            p.detect(t);
        });
        // Forget training incidents; keep what was learned.
        pipe.templates.forget_signals();
        pipe.incidents = crate::incident::IncidentBuilder::with_book(
            &cfg.host,
            crate::pipeline::timing(cfg),
            Book::default(),
        );
    }

    let mut out = Vec::new();
    let from = events.first().map_or(clock, |e| e.0).max(clock);
    let until = events.last().map_or(from, |e| e.0) + opts.tail;
    drive(&mut pipe, &events, from, until, |p, t| {
        p.record_rates(t);
        for emit in p.detect(t) {
            out.push(Record {
                at: t,
                kind: emit.kind,
                payload: p.incident_payload(&emit.incident, t),
            });
        }
    });

    if let Some(dir) = &opts.out {
        write_maildir(dir, cfg, &out)?;
    }
    Ok(out)
}

/// Render each record as the agent would (shadow-marked, signed with a
/// throwaway key) into `dir/new`.
fn write_maildir(dir: &Path, cfg: &Config, records: &[Record]) -> Result<()> {
    for sub in ["tmp", "new", "cur"] {
        fs::create_dir_all(dir.join(sub))?;
    }
    let key = SigningKey::from_bytes(&rand_seed()?);
    let info = AgentInfo {
        host: cfg.host.clone(),
        version: crate::VERSION.into(),
        config: "replay".into(),
    };
    let addrs = mime::Addresses::parse(
        &format!("sentinel@{}.replay", cfg.host),
        "alerts@replay.invalid",
    )?;
    let mut roots = std::collections::HashMap::new();
    for (i, r) in records.iter().enumerate() {
        let seq = i as u64 + 1;
        let mt = match r.kind {
            EmitKind::Opened => MessageType::IncidentOpened,
            EmitKind::Updated => MessageType::IncidentUpdated,
            EmitKind::Resolved => MessageType::IncidentResolved,
        };
        let root = roots.get(&r.payload.id).cloned();
        let msg = messages::incident(&info, true, seq, mt, r.payload.clone(), root, false);
        roots
            .entry(r.payload.id.clone())
            .or_insert_with(|| msg.message_id.clone());
        let signed = mime::sign(&msg, &crate::rfc3339(r.at), &key);
        let mail = mime::render(&msg, &signed, &addrs)?;
        let name = format!("{}.{seq:05}.replay", r.at);
        fs::write(dir.join("tmp").join(&name), mail.formatted())?;
        fs::rename(dir.join("tmp").join(&name), dir.join("new").join(&name))?;
    }
    Ok(())
}

fn rand_seed() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
    Ok(b)
}
