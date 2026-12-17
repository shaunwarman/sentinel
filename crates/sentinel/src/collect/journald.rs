//! journald via a `journalctl --follow --output=json` child process: no
//! libsystemd link, and `--cursor-file` resumes exactly where it stopped.
//!
//! Lines are parsed and redacted here, before they reach anything that stores
//! them. Lines over the length cap are truncated (and counted); above the
//! per-second cap lines are dropped (and counted).

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;

use super::Intake;
use crate::event::parse_journal_record;
use crate::now_unix;
use crate::stats::Stats;

pub struct Journald {
    pub journalctl: PathBuf,
    /// Extra journalctl arguments selecting what to follow (`--unit=x`, `--dmesg`).
    pub selectors: Vec<String>,
    pub cursor_file: PathBuf,
    pub intake: Intake,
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
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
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
            Stats::inc(&self.intake.stats.collector_restarts);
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
        cmd.args(&self.selectors);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        cmd.spawn()
    }

    async fn pump<R: AsyncBufRead + Unpin>(&mut self, mut r: R) {
        let mut buf = Vec::with_capacity(self.intake.line_max);
        // journald JSON wraps the message, so allow room for the envelope.
        let record_max = self.intake.line_max + 4096;
        loop {
            let truncated = match read_bounded(&mut r, &mut buf, record_max).await {
                Ok(Some(t)) => t,
                Ok(None) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "journalctl read failed");
                    return;
                }
            };
            if !self.intake.admit() {
                continue;
            }
            if truncated {
                // A truncated JSON record no longer parses; count it and move on.
                Stats::inc(&self.intake.stats.lines_truncated);
                continue;
            }
            match std::str::from_utf8(&buf)
                .ok()
                .and_then(parse_journal_record)
            {
                Some(ev) => self.intake.push(ev),
                None => Stats::inc(&self.intake.stats.lines_unparsed),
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
