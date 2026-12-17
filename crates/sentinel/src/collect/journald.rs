//! journald via a `journalctl --follow --output=json` child process: no
//! libsystemd link, and `--cursor-file` resumes exactly where it stopped.
//!
//! Lines are parsed and redacted here, before they reach anything that stores
//! them. Lines over the length cap are truncated (and counted); above the
//! per-second cap lines are dropped (and counted).

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};

use crate::event::{parse_journal_record, truncate, Event};
use crate::now_unix;
use crate::redact::Redactor;
use crate::stats::Stats;

pub struct Journald {
    pub journalctl: PathBuf,
    pub units: Vec<String>,
    pub cursor_file: PathBuf,
    pub line_max: usize,
    pub lines_per_sec: u32,
    pub redactor: Arc<Redactor>,
    pub stats: Arc<Stats>,
    pub tx: mpsc::Sender<Event>,
}

/// Read one line of at most `max` bytes; the rest of a longer line is skipped.
/// Returns Ok(None) at EOF, Ok(Some((line, truncated))) otherwise.
pub async fn read_bounded<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Option<bool>> {
    buf.clear();
    let mut truncated = false;
    let mut any = false;
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(any.then_some(truncated));
        }
        any = true;
        let (used, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        let content = &chunk[..if done { used - 1 } else { used }];
        let room = max.saturating_sub(buf.len());
        if content.len() > room {
            truncated = true;
        }
        buf.extend_from_slice(&content[..content.len().min(room)]);
        r.consume(used);
        if done {
            return Ok(Some(truncated));
        }
    }
}

impl Journald {
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let mut delay = Duration::from_secs(1);
        loop {
            match self.spawn() {
                Ok(mut child) => {
                    let started = now_unix();
                    let stdout = child.stdout.take().expect("piped stdout");
                    let stopped = tokio::select! {
                        _ = self.pump(BufReader::with_capacity(64 * 1024, stdout)) => false,
                        _ = shutdown.changed() => true,
                    };
                    stop_child(&mut child).await;
                    if stopped {
                        return;
                    }
                    if now_unix() - started > 60 {
                        delay = Duration::from_secs(1);
                    }
                    tracing::warn!("journalctl exited; restarting in {delay:?}");
                }
                Err(e) => {
                    tracing::error!(error = %e, "cannot start journalctl; retrying in {delay:?}")
                }
            }
            Stats::inc(&self.stats.collector_restarts);
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = shutdown.changed() => return,
            }
            delay = (delay * 2).min(Duration::from_secs(60));
        }
    }

    fn spawn(&self) -> std::io::Result<Child> {
        let mut cmd = Command::new(&self.journalctl);
        cmd.arg("--follow")
            .arg("--output=json")
            .arg("--no-pager")
            .arg(format!("--cursor-file={}", self.cursor_file.display()));
        for u in &self.units {
            cmd.arg(format!("--unit={u}"));
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        cmd.spawn()
    }

    async fn pump<R: AsyncBufRead + Unpin>(&self, mut r: R) {
        let mut buf = Vec::with_capacity(self.line_max);
        let mut second = 0i64;
        let mut in_second = 0u32;
        // journald JSON wraps the message, so allow room for the envelope.
        let record_max = self.line_max + 4096;
        loop {
            let truncated = match read_bounded(&mut r, &mut buf, record_max).await {
                Ok(Some(t)) => t,
                Ok(None) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "journalctl read failed");
                    return;
                }
            };
            Stats::inc(&self.stats.lines_read);
            let now = now_unix();
            if now != second {
                second = now;
                in_second = 0;
            }
            in_second += 1;
            if in_second > self.lines_per_sec {
                Stats::inc(&self.stats.lines_dropped);
                continue;
            }
            if truncated {
                // A truncated JSON record no longer parses; count it and move on.
                Stats::inc(&self.stats.lines_truncated);
                continue;
            }
            let Some(mut ev) = std::str::from_utf8(&buf)
                .ok()
                .and_then(parse_journal_record)
            else {
                Stats::inc(&self.stats.lines_unparsed);
                continue;
            };
            if ev.msg.len() > self.line_max {
                Stats::inc(&self.stats.lines_truncated);
                ev.msg = truncate(ev.msg, self.line_max);
            }
            ev.msg = self.redactor.redact(&ev.msg);
            for v in ev.fields.values_mut() {
                *v = self.redactor.redact(v);
            }
            if self.tx.try_send(ev).is_err() {
                Stats::inc(&self.stats.lines_dropped);
            }
        }
    }
}

/// SIGTERM first so journalctl writes its cursor file, then SIGKILL.
async fn stop_child(child: &mut Child) {
    if let Some(pid) = child
        .id()
        .and_then(|id| rustix::process::Pid::from_raw(id as i32))
    {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        if tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_reader_truncates_and_continues() {
        let data = format!("short\n{}\nnext\nlast-no-newline", "x".repeat(100));
        let mut r = BufReader::with_capacity(7, data.as_bytes());
        let mut buf = vec![];
        assert_eq!(
            read_bounded(&mut r, &mut buf, 10).await.unwrap(),
            Some(false)
        );
        assert_eq!(buf, b"short");
        assert_eq!(
            read_bounded(&mut r, &mut buf, 10).await.unwrap(),
            Some(true)
        );
        assert_eq!(buf, b"xxxxxxxxxx");
        assert_eq!(
            read_bounded(&mut r, &mut buf, 10).await.unwrap(),
            Some(false)
        );
        assert_eq!(buf, b"next");
        assert_eq!(
            read_bounded(&mut r, &mut buf, 100).await.unwrap(),
            Some(false)
        );
        assert_eq!(buf, b"last-no-newline");
        assert_eq!(read_bounded(&mut r, &mut buf, 100).await.unwrap(), None);
    }
}
