#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use sentinel::config::ConfigSource;

#[derive(Parser)]
#[command(name = "sentinel", version, about = "One-way local monitoring agent")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct ConfigArgs {
    /// Signed TOML config; its signature is <config>.minisig.
    #[arg(long, default_value = "/etc/sentinel/sentinel.toml")]
    config: PathBuf,
    /// Maintainer minisign public key that signs configs.
    #[arg(long, default_value = "/etc/sentinel/minisign.pub")]
    pubkey: PathBuf,
    /// Debug builds only: accept a config without a signature.
    #[arg(long, hide = !cfg!(debug_assertions))]
    allow_unsigned_config: bool,
}

impl ConfigArgs {
    fn source(&self) -> Result<ConfigSource> {
        if self.allow_unsigned_config && !cfg!(debug_assertions) {
            anyhow::bail!("--allow-unsigned-config is not available in release builds");
        }
        Ok(ConfigSource {
            path: self.config.clone(),
            pubkey: self.pubkey.clone(),
            allow_unsigned: self.allow_unsigned_config,
        })
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent.
    Run {
        #[command(flatten)]
        config: ConfigArgs,
        /// State: outbox, cursor, incidents, last good config.
        #[arg(long, default_value = "/var/lib/sentinel")]
        state_dir: PathBuf,
    },
    /// Verify and parse a config, print its hash and effective rules.
    CheckConfig {
        #[command(flatten)]
        config: ConfigArgs,
    },
    /// Run recorded journal exports through the detectors and print the
    /// incidents that would be sent. Offline: sends nothing.
    Replay {
        /// Config to replay with (a plain TOML file; it is not signature-checked).
        #[arg(long)]
        config: PathBuf,
        /// `journalctl --output=json` exports to replay.
        #[arg(long = "journal", required = true, num_args = 1..)]
        journals: Vec<PathBuf>,
        /// Exports to learn from first (templates, baselines); output discarded.
        #[arg(long, num_args = 1..)]
        train: Vec<PathBuf>,
        /// Start the template miner past its warm-up.
        #[arg(long)]
        warm: bool,
        /// Keep the clock running this long after the last line.
        #[arg(long, default_value = "1h", value_parser = humantime::parse_duration)]
        tail: std::time::Duration,
        /// Write the emails that would be sent to this maildir.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print each incident payload as a JSON line instead of a summary.
        #[arg(long)]
        json: bool,
    },
    /// Generate this host's signing key pair (and optionally the fleet redaction key).
    Keygen {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        host: String,
        /// Also generate a fleet-wide redaction key (do this once, then copy it).
        #[arg(long)]
        redact_key: bool,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "sentinel=info".into()),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run { config, state_dir } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(sentinel::agent::run(sentinel::agent::Options {
                source: config.source()?,
                state_dir,
            }))
        }
        Cmd::CheckConfig { config } => {
            let loaded = config.source()?.load()?;
            println!("ok {} {}", loaded.source.display(), loaded.sha256);
            for r in loaded.config.rule_specs() {
                let change = r
                    .change_over
                    .map(|d| format!(" change over {}", humantime::format_duration(d)))
                    .unwrap_or_default();
                println!(
                    "rule {:<20} {:<28} {} warn={:<8} crit={:<8} for={}{change}",
                    r.name,
                    r.series,
                    if r.op == sentinel::detect::rule::Op::Below {
                        "<"
                    } else {
                        ">"
                    },
                    r.warn.map_or("-".into(), |v| v.to_string()),
                    r.crit.map_or("-".into(), |v| v.to_string()),
                    humantime::format_duration(r.for_)
                );
            }
            let c = &loaded.config;
            for p in c.pattern_specs() {
                println!(
                    "pattern {:<17} [{}] unit={} window={} /{}/",
                    p.name,
                    p.severity.map_or("count".to_string(), |s| s.to_string()),
                    p.unit.as_deref().unwrap_or("*"),
                    humantime::format_duration(p.window),
                    p.regex
                );
            }
            for b in c.baseline_specs() {
                println!(
                    "baseline {:<16} {:<28} z>{} {:?} checks={} warmup={}",
                    b.name,
                    b.series,
                    b.z,
                    b.direction,
                    b.checks,
                    humantime::format_duration(b.warmup)
                );
            }
            for a in &c.absence {
                println!(
                    "absence {:<17} {} quiet {}{}",
                    a.name,
                    a.series,
                    humantime::format_duration(a.window),
                    a.while_series
                        .as_ref()
                        .map(|w| format!(" while {w} active"))
                        .unwrap_or_default()
                );
            }
            let t = &c.templates;
            println!(
                "templates {} max={} depth={} sim={} warmup={} spike={}x/floor {}/min",
                if t.enabled { "on" } else { "off" },
                t.max_templates,
                t.depth,
                t.similarity,
                humantime::format_duration(t.warmup),
                t.spike_factor,
                t.spike_floor_per_min
            );
            if !c.changes.is_empty() {
                println!(
                    "changes every {}: {} file(s), {} dir(s), packages={}",
                    humantime::format_duration(c.changes.every),
                    c.changes.files.len(),
                    c.changes.dirs.len(),
                    c.changes.packages
                );
            }
            for u in c.watched_units() {
                println!("unit {u}");
            }
            let k = &c.checks;
            for (name, pc) in [("smtp", &k.smtp), ("imap", &k.imap), ("pop3", &k.pop3)] {
                if let Some(pc) = pc {
                    println!(
                        "check {name:<19} every {} → {}",
                        humantime::format_duration(pc.every),
                        pc.targets.join(", ")
                    );
                }
            }
            if let Some(t) = &k.tls {
                println!(
                    "check tls                 every {} → {} endpoint(s), {} file(s)",
                    humantime::format_duration(t.every),
                    t.endpoints.len(),
                    t.files.len()
                );
            }
            if let Some(d) = &k.dnsbl {
                println!(
                    "check dnsbl               every {} → {} ip(s) × {}",
                    humantime::format_duration(d.every),
                    d.ips.len(),
                    d.lists.join(", ")
                );
            }
            if let Some(cl) = &k.clock {
                println!(
                    "check clock               every {} → {}",
                    humantime::format_duration(cl.every),
                    cl.server
                );
            }
            for h in &k.http_json {
                println!(
                    "check http_json {:<9} every {} → {} ({} field(s))",
                    h.name,
                    humantime::format_duration(h.every),
                    h.url,
                    h.fields.len()
                );
            }
            Ok(())
        }
        Cmd::Replay {
            config,
            journals,
            train,
            warm,
            tail,
            out,
            json,
        } => {
            let text = std::fs::read_to_string(&config)?;
            let records = sentinel::replay::run(&sentinel::replay::Options {
                config: sentinel::config::Config::parse(&text)?,
                journals,
                train,
                warm,
                tail: tail.as_secs() as i64,
                out,
                redact_key: vec![0; 32],
            })?;
            for r in &records {
                if json {
                    println!("{}", serde_json::to_string(&r.payload)?);
                } else {
                    println!("{}", r.line());
                }
            }
            eprintln!("{} message(s) would be sent", records.len());
            Ok(())
        }
        Cmd::Keygen {
            out_dir,
            host,
            redact_key,
        } => sentinel::secrets::keygen(&out_dir, &host, redact_key),
    }
}
