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
                println!(
                    "rule {:<20} {:<28} warn={:<8} crit={:<8} for={}",
                    r.name,
                    r.series,
                    r.warn.map_or("-".into(), |v| v.to_string()),
                    r.crit.map_or("-".into(), |v| v.to_string()),
                    humantime::format_duration(r.for_)
                );
            }
            for name in loaded.config.checks.keys() {
                println!("check {name:<19} (not implemented until M1)");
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
