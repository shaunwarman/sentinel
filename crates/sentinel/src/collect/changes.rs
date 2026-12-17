//! Integrity: what changed on the host since the last check.
//!
//! * `files`: BLAKE3 of the content (up to 16 MB), plus mode and owner.
//! * `dirs`: every regular file under the directory (at most 20 000, symlinks
//!   not followed) by size, mtime and mode; a deploy shows up as one change
//!   per directory with counts and a few example paths.
//! * `packages`: name and version of every installed package in dpkg's status
//!   file.
//!
//! The snapshot is persisted so a change made while the agent was down is
//! still reported at the next start. The first snapshot reports nothing.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::ChangesConfig;

const MAX_HASH_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DIR_FILES: usize = 20_000;
const EXAMPLES: usize = 5;
const MAX_PACKAGE_CHANGES: usize = 20;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub at: i64,
    /// `file:/etc/postfix/main.cf`, `dir:/srv/app`, `package:openssl`, `packages`.
    pub what: String,
    /// added | removed | modified
    pub kind: String,
    pub detail: String,
    /// True when it happened inside a deploy window.
    pub expected: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    files: BTreeMap<String, String>,
    dirs: BTreeMap<String, BTreeMap<String, String>>,
    packages: Option<BTreeMap<String, String>>,
}

pub struct ChangeWatcher {
    cfg: ChangesConfig,
    state: PathBuf,
    last: Option<Snapshot>,
}

fn file_digest(p: &Path) -> String {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return "missing".into();
    };
    let mut h = blake3::Hasher::new();
    if meta.is_file() {
        if let Ok(f) = fs::File::open(p) {
            let mut buf = [0u8; 64 * 1024];
            let mut r = f.take(MAX_HASH_BYTES);
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
        }
    } else if meta.file_type().is_symlink() {
        if let Ok(t) = fs::read_link(p) {
            h.update(t.as_os_str().as_encoded_bytes());
        }
    }
    format!(
        "{} mode={:o} uid={} gid={}",
        &h.finalize().to_hex()[..16],
        meta.mode() & 0o7777,
        meta.uid(),
        meta.gid()
    )
}

fn walk_dir(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            if out.len() >= MAX_DIR_FILES {
                return out;
            }
            let Ok(meta) = e.metadata() else { continue };
            let p = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(p);
            } else if meta.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .into_owned();
                out.insert(
                    rel,
                    format!(
                        "{}:{}:{:o}",
                        meta.size(),
                        meta.mtime(),
                        meta.mode() & 0o7777
                    ),
                );
            }
        }
    }
    out
}

/// Installed packages from a dpkg status file: name (with arch if multi-arch) → version.
pub fn parse_dpkg_status(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for stanza in text.split("\n\n") {
        let (mut name, mut arch, mut version, mut installed) = (None, None, None, false);
        for line in stanza.lines() {
            if let Some(v) = line.strip_prefix("Package: ") {
                name = Some(v.trim());
            } else if let Some(v) = line.strip_prefix("Architecture: ") {
                arch = Some(v.trim());
            } else if let Some(v) = line.strip_prefix("Version: ") {
                version = Some(v.trim());
            } else if let Some(v) = line.strip_prefix("Status: ") {
                installed = v.trim().ends_with(" installed");
            }
        }
        if let (Some(n), Some(v), true) = (name, version, installed) {
            let key = match arch {
                Some(a) if a != "all" && out.contains_key(n) => format!("{n}:{a}"),
                _ => n.to_string(),
            };
            out.insert(key, v.to_string());
        }
    }
    out
}

fn diff<'a>(
    old: &'a BTreeMap<String, String>,
    new: &'a BTreeMap<String, String>,
) -> (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>) {
    let added = new
        .keys()
        .filter(|k| !old.contains_key(*k))
        .map(String::as_str)
        .collect();
    let removed = old
        .keys()
        .filter(|k| !new.contains_key(*k))
        .map(String::as_str)
        .collect();
    let modified = new
        .iter()
        .filter(|(k, v)| old.get(*k).is_some_and(|o| o != *v))
        .map(|(k, _)| k.as_str())
        .collect();
    (added, removed, modified)
}

impl ChangeWatcher {
    pub fn new(cfg: ChangesConfig, state: PathBuf) -> Self {
        let last = fs::read(&state)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        Self { cfg, state, last }
    }

    pub fn set_config(&mut self, cfg: ChangesConfig) {
        self.cfg = cfg;
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut s = Snapshot::default();
        for f in &self.cfg.files {
            s.files.insert(f.display().to_string(), file_digest(f));
        }
        for d in &self.cfg.dirs {
            s.dirs.insert(d.display().to_string(), walk_dir(d));
        }
        if self.cfg.packages {
            s.packages = fs::read_to_string(&self.cfg.dpkg_status)
                .ok()
                .map(|t| parse_dpkg_status(&t));
        }
        s
    }

    /// Take a snapshot, compare with the last one, persist it.
    pub fn poll(&mut self, now: i64, expected: bool) -> Vec<Change> {
        let snap = self.snapshot();
        let changes = match &self.last {
            Some(old) => compare(old, &snap, now, expected),
            None => Vec::new(),
        };
        if self.last.as_ref() != Some(&snap) {
            let tmp = self.state.with_extension("json.tmp");
            let res = serde_json::to_vec(&snap)
                .map_err(std::io::Error::other)
                .and_then(|b| fs::write(&tmp, b))
                .and_then(|_| fs::rename(&tmp, &self.state));
            if let Err(e) = res {
                tracing::warn!(error = %e, "cannot persist change snapshot");
            }
            self.last = Some(snap);
        }
        changes
    }
}

fn change(at: i64, what: String, kind: &str, detail: String, expected: bool) -> Change {
    Change {
        at,
        what,
        kind: kind.into(),
        detail,
        expected,
    }
}

pub fn compare(old: &Snapshot, new: &Snapshot, at: i64, expected: bool) -> Vec<Change> {
    let mut out = Vec::new();
    // Files and dirs only compare paths watched in both snapshots, so adding
    // one to the config isn't a "change".
    for (path, d) in &new.files {
        let Some(o) = old.files.get(path) else {
            continue;
        };
        if o == d {
            continue;
        }
        let kind = match (o.as_str(), d.as_str()) {
            ("missing", _) => "added",
            (_, "missing") => "removed",
            _ => "modified",
        };
        out.push(change(
            at,
            format!("file:{path}"),
            kind,
            format!("{o} → {d}"),
            expected,
        ));
    }
    for (path, files) in &new.dirs {
        let Some(o) = old.dirs.get(path) else {
            continue;
        };
        let (a, r, m) = diff(o, files);
        if a.len() + r.len() + m.len() == 0 {
            continue;
        }
        let examples: Vec<&str> = m
            .iter()
            .chain(&a)
            .chain(&r)
            .take(EXAMPLES)
            .copied()
            .collect();
        out.push(change(
            at,
            format!("dir:{path}"),
            "modified",
            format!(
                "{} added, {} modified, {} removed (e.g. {})",
                a.len(),
                m.len(),
                r.len(),
                examples.join(", ")
            ),
            expected,
        ));
    }
    if let (Some(o), Some(n)) = (&old.packages, &new.packages) {
        let (a, r, m) = diff(o, n);
        let total = a.len() + r.len() + m.len();
        if total > MAX_PACKAGE_CHANGES {
            out.push(change(
                at,
                "packages".into(),
                "modified",
                format!(
                    "{} installed, {} upgraded, {} removed",
                    a.len(),
                    m.len(),
                    r.len()
                ),
                expected,
            ));
        } else {
            for p in a {
                out.push(change(
                    at,
                    format!("package:{p}"),
                    "added",
                    n[p].clone(),
                    expected,
                ));
            }
            for p in r {
                out.push(change(
                    at,
                    format!("package:{p}"),
                    "removed",
                    o[p].clone(),
                    expected,
                ));
            }
            for p in m {
                out.push(change(
                    at,
                    format!("package:{p}"),
                    "modified",
                    format!("{} → {}", o[p], n[p]),
                    expected,
                ));
            }
        }
    }
    out
}

/// Is `now` inside a deploy window? The window file's first line is the
/// window's end (unix seconds or RFC 3339). An empty file means "until 30
/// minutes after the file was last touched". No file, no window.
pub fn in_deploy_window(path: Option<&Path>, now: i64) -> bool {
    let Some(path) = path else { return false };
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let text = fs::read_to_string(path).unwrap_or_default();
    let first = text.lines().next().unwrap_or("").trim();
    let end = if first.is_empty() {
        meta.mtime() + 30 * 60
    } else if let Ok(n) = first.parse::<i64>() {
        n
    } else if let Ok(t) = humantime::parse_rfc3339_weak(first) {
        t.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    } else {
        tracing::warn!(path = %path.display(), "unreadable deploy window file");
        return false;
    };
    now <= end
}

#[cfg(test)]
mod tests {
    use super::*;

    const DPKG: &str = "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-1\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: postfix\nStatus: install ok installed\nVersion: 3.8.6-1\n";

    #[test]
    fn dpkg_parsing() {
        let p = parse_dpkg_status(DPKG);
        assert_eq!(p.len(), 2);
        assert_eq!(p["openssl"], "3.0.13-1");
        assert!(
            !p.contains_key("gone"),
            "config-files only is not installed"
        );
    }

    #[test]
    fn detects_file_dir_and_package_changes() {
        let dir = tempfile::tempdir().unwrap();
        let cf = dir.path().join("main.cf");
        let app = dir.path().join("app");
        fs::create_dir_all(app.join("lib")).unwrap();
        fs::write(&cf, "relayhost = a\n").unwrap();
        fs::write(app.join("lib/index.js"), "v1").unwrap();
        let status = dir.path().join("status");
        fs::write(&status, DPKG).unwrap();
        let cfg = ChangesConfig {
            files: vec![cf.clone()],
            dirs: vec![app.clone()],
            packages: true,
            dpkg_status: status.clone(),
            ..Default::default()
        };
        let state = dir.path().join("changes.json");
        let mut w = ChangeWatcher::new(cfg.clone(), state.clone());
        assert!(
            w.poll(100, false).is_empty(),
            "first snapshot is the baseline"
        );
        assert!(w.poll(200, false).is_empty(), "nothing changed");

        fs::write(&cf, "relayhost = evil\n").unwrap();
        fs::write(app.join("lib/index.js"), "v2 longer").unwrap();
        fs::write(app.join("lib/new.js"), "x").unwrap();
        fs::write(&status, DPKG.replace("3.0.13-1", "3.0.13-2")).unwrap();
        // A restarted agent still sees what changed while it was down.
        let mut w = ChangeWatcher::new(cfg, state);
        let c = w.poll(300, false);
        let whats: Vec<&str> = c.iter().map(|c| c.what.as_str()).collect();
        assert_eq!(c.len(), 3, "{c:#?}");
        assert!(whats[0].starts_with("file:") && whats[0].ends_with("main.cf"));
        assert!(whats[1].starts_with("dir:"));
        assert!(
            c[1].detail.starts_with("1 added, 1 modified, 0 removed"),
            "{}",
            c[1].detail
        );
        assert_eq!(whats[2], "package:openssl");
        assert_eq!(c[2].detail, "3.0.13-1 → 3.0.13-2");
        assert!(w.poll(400, false).is_empty());
    }

    #[test]
    fn deploy_window_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("deploy");
        assert!(!in_deploy_window(Some(&p), 0), "no file");
        assert!(!in_deploy_window(None, 0));
        fs::write(&p, "1000\n").unwrap();
        assert!(in_deploy_window(Some(&p), 999));
        assert!(!in_deploy_window(Some(&p), 1001));
        fs::write(&p, "2026-12-16T12:00:00Z").unwrap();
        assert!(in_deploy_window(Some(&p), 1_797_422_400 - 1));
        fs::write(&p, "").unwrap();
        assert!(
            in_deploy_window(Some(&p), crate::now_unix()),
            "touched just now"
        );
    }
}
