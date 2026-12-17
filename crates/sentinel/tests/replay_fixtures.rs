//! Replay every fixture under `fixtures/` and compare the incidents with its
//! `expected.txt`. To accept new output after an intended change:
//!
//!     UPDATE_FIXTURES=1 cargo test --test replay_fixtures
//!
//! then review the diff of the expected files like any snapshot.

use std::fs;
use std::path::{Path, PathBuf};

use sentinel::config::Config;
use sentinel::replay::{run, Options};

#[derive(serde::Deserialize)]
struct Fixture {
    #[serde(default)]
    warm: bool,
    #[serde(default = "default_tail", with = "humantime_serde")]
    tail: std::time::Duration,
}

fn default_tail() -> std::time::Duration {
    std::time::Duration::from_secs(3600)
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn replay(dir: &Path, out: Option<PathBuf>) -> Vec<sentinel::replay::Record> {
    let fx: Fixture =
        toml::from_str(&fs::read_to_string(dir.join("fixture.toml")).unwrap()).unwrap();
    let config = Config::parse(&fs::read_to_string(dir.join("config.toml")).unwrap()).unwrap();
    let train = dir.join("train.json");
    run(&Options {
        config,
        journals: vec![dir.join("journal.json")],
        train: if train.exists() { vec![train] } else { vec![] },
        warm: fx.warm,
        tail: fx.tail.as_secs() as i64,
        out,
        redact_key: vec![0; 32],
    })
    .unwrap()
}

#[test]
fn fixtures_produce_expected_incidents() {
    let update = std::env::var_os("UPDATE_FIXTURES").is_some();
    let mut dirs: Vec<PathBuf> = fs::read_dir(fixtures_dir())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("journal.json").exists())
        .collect();
    dirs.sort();
    assert!(
        dirs.len() >= 4,
        "fixtures missing: run fixtures/generate.py"
    );
    let mut failures = Vec::new();
    for dir in dirs {
        let got: String = replay(&dir, None).iter().map(|r| r.line() + "\n").collect();
        let path = dir.join("expected.txt");
        if update {
            fs::write(&path, &got).unwrap();
            continue;
        }
        let want = fs::read_to_string(&path).unwrap_or_default();
        if got != want {
            failures.push(format!(
                "== {}\n-- expected\n{want}-- got\n{got}",
                dir.display()
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "replay output changed:\n{}",
        failures.join("\n")
    );
}

#[test]
fn replay_writes_signed_mail() {
    let out = tempfile::tempdir().unwrap();
    let recs = replay(
        &fixtures_dir().join("mongo-outage"),
        Some(out.path().to_path_buf()),
    );
    let mails: Vec<_> = fs::read_dir(out.path().join("new"))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(mails.len(), recs.len());
    let first = fs::read_to_string(mails.iter().map(|e| e.path()).min().unwrap()).unwrap();
    assert!(
        first.contains("Subject: [SHADOW] [WARN] mx-replay"),
        "{first}"
    );
    assert!(first.contains("application/vnd.sentinel.sig"));
}

/// 50 000 lines in 5 seconds of one new warning: storm sampling keeps the
/// work bounded, the weights keep the counts honest, and it is one incident.
#[test]
fn log_storm_is_one_incident() {
    let dir = tempfile::tempdir().unwrap();
    let j = dir.path().join("storm.json");
    let t0: u64 = 1_764_547_200;
    let mut s = String::new();
    for i in 0..600 {
        s += &format!(
            "{{\"__REALTIME_TIMESTAMP\":\"{}\",\"PRIORITY\":\"6\",\"_SYSTEMD_UNIT\":\"spamd.service\",\"MESSAGE\":\"scanned message {i} clean\"}}\n",
            (t0 + i) * 1_000_000
        );
    }
    for i in 0..50_000u64 {
        s += &format!(
            "{{\"__REALTIME_TIMESTAMP\":\"{}\",\"PRIORITY\":\"4\",\"_SYSTEMD_UNIT\":\"spamd.service\",\"MESSAGE\":\"upstream timeout talking to scanner pool member {}\"}}\n",
            (t0 + 600) * 1_000_000 + i * 100,
            i % 7
        );
    }
    fs::write(&j, s).unwrap();
    let config = Config::parse(
        "host = \"storm\"\n[transport.maildir]\npath = \"/x\"\nfrom = \"a@b.c\"\nto = \"d@e.f\"\n",
    )
    .unwrap();
    let recs = run(&Options {
        config,
        journals: vec![j],
        train: vec![],
        warm: true,
        tail: 3600,
        out: None,
        redact_key: vec![0; 32],
    })
    .unwrap();
    let lines: Vec<String> = recs.iter().map(|r| r.line()).collect();
    assert_eq!(recs.len(), 2, "one open, one resolve: {lines:#?}");
    assert!(
        lines[0].contains(
            "New warn pattern in spamd: upstream timeout talking to scanner pool member <*>"
        ),
        "{}",
        lines[0]
    );
    let t = &recs[0].payload.templates[0];
    assert!(
        t.count_15m > 45_000 && t.count_15m <= 50_000,
        "weighted count {}",
        t.count_15m
    );
}
