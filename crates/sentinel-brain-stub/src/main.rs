#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use clap::Parser;
use sentinel_brain_stub::{KeyStore, SeqState, Verifier};

/// Verify Sentinel mail (files or Maildirs) and print what arrived.
#[derive(Parser)]
#[command(name = "sentinel-brain-stub", version)]
struct Cli {
    /// Directory of allowlisted host keys: <host>.pub
    #[arg(long)]
    keys: PathBuf,
    /// Sequence-number state, kept between runs.
    #[arg(long, default_value = "brain-seq.json")]
    state: PathBuf,
    /// Maximum difference between sent_at and our clock.
    #[arg(long, default_value = "1h", value_parser = humantime::parse_duration)]
    max_skew: Duration,
    /// Print the full payload as JSON.
    #[arg(long)]
    json: bool,
    /// Move verified mail to <maildir>/.Processed and failures to <maildir>/.Quarantine.
    #[arg(long = "move")]
    move_files: bool,
    /// Keep scanning every N seconds.
    #[arg(long, value_parser = humantime::parse_duration)]
    watch: Option<Duration>,
    /// .eml files or Maildir directories (new/ and cur/ are scanned).
    #[arg(required = true)]
    paths: Vec<PathBuf>,
}

fn files(p: &Path) -> Vec<(PathBuf, Option<PathBuf>)> {
    if p.is_file() {
        return vec![(p.to_path_buf(), None)];
    }
    let mut out = vec![];
    for sub in ["new", "cur"] {
        if let Ok(rd) = fs::read_dir(p.join(sub)) {
            let mut v: Vec<_> = rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_file())
                .collect();
            v.sort();
            out.extend(v.into_iter().map(|f| (f, Some(p.to_path_buf()))));
        }
    }
    out
}

fn file_to(maildir: &Path, folder: &str, f: &Path) -> std::io::Result<()> {
    let dest = maildir.join(folder).join("cur");
    fs::create_dir_all(&dest)?;
    fs::create_dir_all(maildir.join(folder).join("new"))?;
    fs::create_dir_all(maildir.join(folder).join("tmp"))?;
    fs::rename(f, dest.join(f.file_name().unwrap_or_default()))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let keys = KeyStore::load_dir(&cli.keys)?;
    eprintln!(
        "loaded {} host key(s) from {}",
        keys.len(),
        cli.keys.display()
    );
    let verifier = Verifier {
        keys: &keys,
        max_skew: cli.max_skew,
    };
    let mut seqs = SeqState::load(&cli.state)?;
    let mut done: HashSet<PathBuf> = HashSet::new();
    loop {
        for root in &cli.paths {
            for (f, maildir) in files(root) {
                if done.contains(&f) {
                    continue;
                }
                let raw = fs::read(&f)?;
                let res = verifier.verify_mail(&raw, &mut seqs, SystemTime::now());
                let folder = match &res {
                    Ok(v) => {
                        let e = &v.envelope;
                        let shadow = if v.shadow { " (shadow)" } else { "" };
                        println!(
                            "OK     {} #{} {} [{}]{shadow} {}",
                            e.agent.host,
                            e.seq,
                            e.kind.as_str(),
                            e.severity(),
                            v.subject
                        );
                        if let Some(i) = &e.incident {
                            for s in &i.signals {
                                println!(
                                    "         signal {} {} = {} (expected {:?})",
                                    s.detector, s.key, s.value, s.expected
                                );
                            }
                            println!(
                                "         id {} fingerprint {} samples {}",
                                i.id,
                                i.fingerprint,
                                i.samples.len()
                            );
                        }
                        if cli.json {
                            println!("{}", serde_json::to_string_pretty(e)?);
                        }
                        ".Processed"
                    }
                    Err(why) => {
                        println!("REJECT {}: {why}", f.display());
                        ".Quarantine"
                    }
                };
                match (&maildir, cli.move_files) {
                    (Some(md), true) => file_to(md, folder, &f)?,
                    _ => {
                        done.insert(f);
                    }
                }
            }
        }
        seqs.save(&cli.state)?;
        match cli.watch {
            Some(d) => std::thread::sleep(d),
            None => return Ok(()),
        }
    }
}
