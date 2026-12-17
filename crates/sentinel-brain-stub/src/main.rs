#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use clap::Parser;
use sentinel_brain_stub::{IngestBody, KeyStore, Rejection, SeqState, Verifier};
use sentinel_proto::Envelope;

/// Verify Sentinel mail (files or Maildirs) and fallback POSTs, and print what arrived.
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
    /// Keep scanning every N (e.g. 5s).
    #[arg(long, value_parser = humantime::parse_duration)]
    watch: Option<Duration>,
    /// Accept the HTTPS fallback: POST /ingest {"payload","sig"} (base64).
    /// Bind to the tailnet address, or to 127.0.0.1 behind `tailscale serve`.
    #[arg(long)]
    listen: Option<String>,
    /// .eml files or Maildir directories (new/ and cur/ are scanned).
    paths: Vec<PathBuf>,
}

const MAX_BODY: u64 = 256 * 1024;

struct Brain {
    keys: KeyStore,
    max_skew: Duration,
    seqs: Mutex<SeqState>,
    state: PathBuf,
    json: bool,
}

impl Brain {
    fn verifier(&self) -> Verifier<'_> {
        Verifier {
            keys: &self.keys,
            max_skew: self.max_skew,
        }
    }

    fn print(&self, via: &str, e: &Envelope, subject: &str, shadow: bool) {
        let shadow = if shadow { " (shadow)" } else { "" };
        println!(
            "OK     [{via}] {} #{} {} [{}]{shadow} {subject}",
            e.agent.host,
            e.seq,
            e.kind.as_str(),
            e.severity()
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
        if let Some(st) = &e.status {
            println!(
                "         {}: {}",
                st.event,
                st.detail.lines().next().unwrap_or("")
            );
        }
        if self.json {
            println!("{}", serde_json::to_string_pretty(e).unwrap_or_default());
        }
    }

    fn save(&self, seqs: &SeqState) {
        if let Err(e) = seqs.save(&self.state) {
            eprintln!("cannot save {}: {e}", self.state.display());
        }
    }

    /// One HTTP request: 200 accepted or duplicate, 400 invalid, 404/405/413 otherwise.
    fn ingest(&self, req: &mut tiny_http::Request) -> (u16, String) {
        if req.url() != "/ingest" {
            return (404, "not found".into());
        }
        if *req.method() != tiny_http::Method::Post {
            return (405, "POST only".into());
        }
        let mut body = Vec::new();
        if req
            .as_reader()
            .take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .is_err()
            || body.len() as u64 > MAX_BODY
        {
            return (413, "body too large".into());
        }
        let parsed: Result<(Vec<u8>, Vec<u8>), Rejection> =
            serde_json::from_slice::<IngestBody>(&body)
                .map_err(|e| Rejection::Invalid(format!("bad body: {e}")))
                .and_then(|b| b.decode());
        let mut seqs = self.seqs.lock().expect("seq lock");
        let res = parsed.and_then(|(p, s)| {
            self.verifier()
                .verify_parts(&p, &s, &mut seqs, SystemTime::now())
        });
        match res {
            Ok(env) => {
                self.save(&seqs);
                self.print("https", &env, "", false);
                (200, "accepted".into())
            }
            Err(Rejection::Duplicate(why)) => {
                println!("DUP    [https] {why}");
                (200, "duplicate".into())
            }
            Err(Rejection::Invalid(why)) => {
                println!("REJECT [https] {why}");
                (400, "rejected".into())
            }
        }
    }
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
    for sub in ["cur", "new", "tmp"] {
        fs::create_dir_all(maildir.join(folder).join(sub))?;
    }
    fs::rename(
        f,
        maildir
            .join(folder)
            .join("cur")
            .join(f.file_name().unwrap_or_default()),
    )
}

fn scan(
    brain: &Brain,
    paths: &[PathBuf],
    move_files: bool,
    done: &mut HashSet<PathBuf>,
) -> Result<()> {
    for root in paths {
        for (f, maildir) in files(root) {
            if done.contains(&f) {
                continue;
            }
            let raw = fs::read(&f)?;
            let mut seqs = brain.seqs.lock().expect("seq lock");
            let res = brain
                .verifier()
                .verify_mail(&raw, &mut seqs, SystemTime::now());
            let folder = match &res {
                Ok(v) => {
                    brain.print("mail", &v.envelope, &v.subject, v.shadow);
                    ".Processed"
                }
                Err(Rejection::Duplicate(why)) => {
                    println!("DUP    [mail] {}: {why}", f.display());
                    ".Processed"
                }
                Err(Rejection::Invalid(why)) => {
                    println!("REJECT [mail] {}: {why}", f.display());
                    ".Quarantine"
                }
            };
            brain.save(&seqs);
            drop(seqs);
            match (&maildir, move_files) {
                (Some(md), true) => file_to(md, folder, &f)?,
                _ => {
                    done.insert(f);
                }
            }
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.paths.is_empty() && cli.listen.is_none() {
        anyhow::bail!("give mail paths to scan, --listen, or both");
    }
    let keys = KeyStore::load_dir(&cli.keys)?;
    eprintln!(
        "loaded {} host key(s) from {}",
        keys.len(),
        cli.keys.display()
    );
    let brain = Arc::new(Brain {
        keys,
        max_skew: cli.max_skew,
        seqs: Mutex::new(SeqState::load(&cli.state)?),
        state: cli.state.clone(),
        json: cli.json,
    });

    let server = match &cli.listen {
        Some(addr) => {
            let server =
                tiny_http::Server::http(addr).map_err(|e| anyhow::anyhow!("listen {addr}: {e}"))?;
            eprintln!("accepting fallback POSTs on http://{addr}/ingest");
            let b = brain.clone();
            Some(std::thread::spawn(move || {
                for mut req in server.incoming_requests() {
                    let (code, msg) = b.ingest(&mut req);
                    let _ =
                        req.respond(tiny_http::Response::from_string(msg).with_status_code(code));
                }
            }))
        }
        None => None,
    };

    let mut done = HashSet::new();
    loop {
        scan(&brain, &cli.paths, cli.move_files, &mut done)?;
        match (cli.watch, &server) {
            (Some(d), _) => std::thread::sleep(d),
            (None, Some(_)) => std::thread::sleep(Duration::from_secs(5)),
            (None, None) => return Ok(()),
        }
    }
}
