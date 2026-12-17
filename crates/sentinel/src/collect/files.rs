//! Tail log files by inode and offset, for apps that don't log to journald.
//!
//! * Rotation by rename: the old file is read to its end, then the new one
//!   from the start.
//! * Rotation by truncation: start again from offset 0.
//! * A file seen for the first time is followed from its end (no replay).
//! * Offsets persist in the state directory, so a restart resumes exactly.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::Intake;
use crate::config::{FileSourceConfig, LogFormat};
use crate::event::{parse_app_json, parse_plain};
use crate::now_unix;

const POLL: Duration = Duration::from_secs(1);
/// Most bytes read from one file per poll, so one busy file can't starve the loop.
const READ_PER_POLL: usize = 1 << 20;
const SAVE_EVERY: u32 = 10;

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Position {
    pub inode: u64,
    pub offset: u64,
}

struct Tail {
    path: PathBuf,
    file: Option<File>,
    pos: Position,
    partial: Vec<u8>,
    overflow: bool,
}

/// A complete line and whether it was cut at the length cap.
type Line = (Vec<u8>, bool);

impl Tail {
    fn open(&mut self, ino: u64, len: u64) -> bool {
        let Ok(mut f) = File::open(&self.path) else {
            return false;
        };
        let offset = if self.pos.inode == ino && self.pos.offset <= len {
            self.pos.offset // resume
        } else if self.pos.inode == 0 {
            len // first sight: follow from the end
        } else {
            0 // rotated while we were not looking
        };
        if f.seek(SeekFrom::Start(offset)).is_err() {
            return false;
        }
        self.pos = Position { inode: ino, offset };
        self.file = Some(f);
        true
    }

    fn poll(&mut self, line_max: usize) -> Vec<Line> {
        let mut out = Vec::new();
        let meta = fs::metadata(&self.path).ok();
        match (&meta, self.file.is_some()) {
            // Gone (mid-rotation): finish what the old handle still has.
            (None, true) => self.read(&mut out, line_max, READ_PER_POLL),
            (None, false) => {}
            (Some(m), false) => {
                if self.open(m.ino(), m.len()) {
                    self.read(&mut out, line_max, READ_PER_POLL);
                }
            }
            (Some(m), true) if m.ino() != self.pos.inode => {
                // Renamed away: drain the old file, then start on the new one.
                self.read(&mut out, line_max, usize::MAX);
                self.flush_partial(&mut out);
                self.file = None;
                self.pos = Position {
                    inode: m.ino(),
                    offset: 0,
                };
                if self.open(m.ino(), m.len()) {
                    self.read(&mut out, line_max, READ_PER_POLL);
                }
            }
            (Some(m), true) => {
                if m.len() < self.pos.offset {
                    // Truncated in place.
                    if let Some(f) = self.file.as_mut() {
                        let _ = f.seek(SeekFrom::Start(0));
                    }
                    self.pos.offset = 0;
                    self.partial.clear();
                    self.overflow = false;
                }
                self.read(&mut out, line_max, READ_PER_POLL);
            }
        }
        out
    }

    fn read(&mut self, out: &mut Vec<Line>, line_max: usize, limit: usize) {
        let Some(f) = self.file.as_mut() else { return };
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0usize;
        while total < limit {
            let n = match f.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            total += n;
            self.pos.offset += n as u64;
            for &b in &buf[..n] {
                if b == b'\n' {
                    let line = std::mem::take(&mut self.partial);
                    out.push((line, std::mem::take(&mut self.overflow)));
                } else if self.partial.len() < line_max {
                    self.partial.push(b);
                } else {
                    self.overflow = true;
                }
            }
        }
    }

    fn flush_partial(&mut self, out: &mut Vec<Line>) {
        if !self.partial.is_empty() {
            out.push((
                std::mem::take(&mut self.partial),
                std::mem::take(&mut self.overflow),
            ));
        }
    }
}

pub struct FileTailer {
    tails: Vec<(Tail, FileSourceConfig)>,
    state: PathBuf,
    intake: Intake,
}

impl FileTailer {
    pub fn new(sources: Vec<FileSourceConfig>, state: PathBuf, intake: Intake) -> Self {
        let saved: BTreeMap<PathBuf, Position> = fs::read(&state)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let tails = sources
            .into_iter()
            .map(|cfg| {
                let pos = saved.get(&cfg.path).copied().unwrap_or_default();
                let t = Tail {
                    path: cfg.path.clone(),
                    file: None,
                    pos,
                    partial: Vec::new(),
                    overflow: false,
                };
                (t, cfg)
            })
            .collect();
        Self {
            tails,
            state,
            intake,
        }
    }

    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        let mut n = 0u32;
        loop {
            self.poll();
            n = n.wrapping_add(1);
            if n % SAVE_EVERY == 0 {
                self.save();
            }
            tokio::select! {
                _ = tokio::time::sleep(POLL) => {}
                _ = shutdown.changed() => {
                    self.save();
                    return;
                }
            }
        }
    }

    pub fn save(&self) {
        let map: BTreeMap<&Path, Position> = self
            .tails
            .iter()
            .map(|(t, _)| (t.path.as_path(), t.pos))
            .collect();
        let tmp = self.state.with_extension("tmp");
        let ok = serde_json::to_vec(&map).ok().is_some_and(|b| {
            fs::write(&tmp, b)
                .and_then(|_| fs::rename(&tmp, &self.state))
                .is_ok()
        });
        if !ok {
            tracing::warn!("cannot save file offsets");
        }
    }

    pub fn poll(&mut self) {
        let line_max = self.intake.line_max;
        for (tail, cfg) in &mut self.tails {
            for (raw, overflow) in tail.poll(line_max) {
                if !self.intake.admit() {
                    continue;
                }
                if overflow {
                    crate::stats::Stats::inc(&self.intake.stats.lines_truncated);
                }
                let line = String::from_utf8_lossy(&raw);
                let line = line.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                let ts = UNIX_EPOCH + Duration::from_secs(now_unix() as u64);
                let ev = match cfg.format {
                    LogFormat::Json => parse_app_json(line, &cfg.unit, ts)
                        .unwrap_or_else(|| parse_plain(line, &cfg.unit, ts)),
                    LogFormat::Plain => parse_plain(line, &cfg.unit, ts),
                };
                self.intake.push(ev);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tail(path: &Path) -> Tail {
        Tail {
            path: path.to_path_buf(),
            file: None,
            pos: Position::default(),
            partial: vec![],
            overflow: false,
        }
    }

    fn lines(v: Vec<Line>) -> Vec<String> {
        v.into_iter()
            .map(|(l, _)| String::from_utf8(l).unwrap())
            .collect()
    }

    fn append(p: &Path, s: &str) {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap()
            .write_all(s.as_bytes())
            .unwrap();
    }

    #[test]
    fn follows_from_end_then_new_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app.log");
        append(&p, "old history\n");
        let mut t = tail(&p);
        assert!(t.poll(100).is_empty(), "history is not replayed");
        append(&p, "one\ntw");
        assert_eq!(lines(t.poll(100)), ["one"]);
        append(&p, "o\n");
        assert_eq!(lines(t.poll(100)), ["two"]);
    }

    #[test]
    fn rename_rotation_drains_old_then_reads_new() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app.log");
        append(&p, "");
        let mut t = tail(&p);
        t.poll(100);
        append(&p, "before\n");
        fs::rename(&p, d.path().join("app.log.1")).unwrap();
        // Writer still has the old file open and writes one more line.
        append(&d.path().join("app.log.1"), "late\n");
        append(&p, "fresh\n");
        assert_eq!(lines(t.poll(100)), ["before", "late", "fresh"]);
    }

    #[test]
    fn truncation_restarts_and_long_lines_are_cut() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app.log");
        append(&p, "");
        let mut t = tail(&p);
        t.poll(5);
        append(&p, "abcdefghij\nxy\n");
        let got = t.poll(5);
        assert_eq!(got[0], (b"abcde".to_vec(), true));
        assert_eq!(got[1], (b"xy".to_vec(), false));
        fs::write(&p, "n\n").unwrap();
        assert_eq!(lines(t.poll(5)), ["n"]);
    }

    #[test]
    fn resumes_saved_position() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app.log");
        append(&p, "a\nb\n");
        let ino = fs::metadata(&p).unwrap().ino();
        let mut t = tail(&p);
        t.pos = Position {
            inode: ino,
            offset: 2,
        };
        assert_eq!(lines(t.poll(100)), ["b"]);
    }
}
