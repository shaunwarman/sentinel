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
                    p.severity,
                    p.unit.as_deref().unwrap_or("*"),
                    humantime::format_duration(p.window),
                    p.regex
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
        Cmd::Keygen {
            out_dir,
            host,
            redact_key,
        } => sentinel::secrets::keygen(&out_dir, &host, redact_key),
    }
}
