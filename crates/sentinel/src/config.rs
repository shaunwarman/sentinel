//! Signed TOML configuration.
//!
//! The agent only runs a config whose minisign signature verifies against the
//! maintainer key. The last config that verified is copied into the state
//! directory, so a bad push leaves the previous good one running, across
//! restarts too.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::detect::rule::{Op, RuleSpec};

const LAST_GOOD: &str = "last-good.toml";
const LAST_GOOD_SIG: &str = "last-good.toml.minisig";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Mail is tagged so the ops mailbox files it in Shadow, not to people.
    #[default]
    Shadow,
    Live,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub host: String,
    #[serde(default)]
    pub role: Vec<String>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// Overrides `$CREDENTIALS_DIRECTORY` and `/etc/sentinel/secrets`.
    #[serde(default)]
    pub secrets_dir: Option<PathBuf>,
    pub transport: TransportConfig,
    #[serde(default)]
    pub sources: SourcesConfig,
    /// Active checks arrive in M1; parsed loosely so the documented config loads.
    #[serde(default)]
    pub checks: BTreeMap<String, toml::Value>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub redact: RedactConfig,
    #[serde(default)]
    pub limits: Limits,
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/sentinel")
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    pub smtp: Option<SmtpConfig>,
    /// Development and replay: write messages to a Maildir instead of SMTP.
    pub maildir: Option<MaildirConfig>,
    #[serde(default)]
    pub fallback: FallbackConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// host:port; 465 uses implicit TLS, anything else STARTTLS.
    pub server: String,
    pub from: String,
    pub to: String,
    /// Defaults to `from`.
    pub username: Option<String>,
    #[serde(default, with = "humantime_serde::option")]
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaildirConfig {
    pub path: PathBuf,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackConfig {
    pub https: Option<String>,
    pub ntfy: Option<String>,
    pub heartbeat_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesConfig {
    pub journald: Option<JournaldConfig>,
    #[serde(default)]
    pub proc: ProcConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournaldConfig {
    pub units: Vec<String>,
    #[serde(default = "default_journalctl")]
    pub journalctl: PathBuf,
}

fn default_journalctl() -> PathBuf {
    PathBuf::from("journalctl")
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcConfig {
    /// Mount points to watch. Empty: every local block-device filesystem.
    #[serde(default)]
    pub mounts: Vec<PathBuf>,
    #[serde(default = "default_proc_every", with = "humantime_serde")]
    pub every: Duration,
}

fn default_proc_every() -> Duration {
    Duration::from_secs(10)
}

impl Default for ProcConfig {
    fn default() -> Self {
        Self {
            mounts: Vec::new(),
            every: default_proc_every(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub name: String,
    pub series: String,
    pub warn: Option<f64>,
    pub crit: Option<f64>,
    #[serde(default, rename = "for", with = "humantime_serde")]
    pub for_: Duration,
    #[serde(default)]
    pub op: Op,
    pub title: Option<String>,
    /// Mail-delivery incidents also take the fallback path (M1).
    #[serde(default)]
    pub transport_sensitive: bool,
    /// Set to false to switch off a built-in rule of the same name.
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactConfig {
    /// The fleet's own server IPs: kept verbatim, never masked.
    #[serde(default)]
    pub keep_ips: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub emails_per_hour: u32,
    pub outbox_max: ByteSize,
    #[serde(with = "humantime_serde")]
    pub outbox_max_age: Duration,
    pub deploy_window_file: Option<PathBuf>,
    /// Minimum spacing between updates to one incident unless severity rises.
    #[serde(with = "humantime_serde")]
    pub update_every: Duration,
    /// Signals on one host this close to an incident's first signal join it.
    #[serde(with = "humantime_serde")]
    pub group_window: Duration,
    /// How long an incident stays pending, collecting signals, before it opens.
    #[serde(with = "humantime_serde")]
    pub group_wait: Duration,
    /// A resolved incident that fires again within this window keeps its id.
    #[serde(with = "humantime_serde")]
    pub reopen_window: Duration,
    #[serde(with = "humantime_serde")]
    pub heartbeat_email_every: Duration,
    #[serde(with = "humantime_serde")]
    pub heartbeat_ping_every: Duration,
    pub line_max_bytes: usize,
    pub lines_per_sec: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            emails_per_hour: 30,
            outbox_max: ByteSize(64 * 1024 * 1024),
            outbox_max_age: Duration::from_secs(7 * 86400),
            deploy_window_file: None,
            update_every: Duration::from_secs(15 * 60),
            group_window: Duration::from_secs(120),
            group_wait: Duration::from_secs(30),
            reopen_window: Duration::from_secs(30 * 60),
            heartbeat_email_every: Duration::from_secs(30 * 60),
            heartbeat_ping_every: Duration::from_secs(5 * 60),
            line_max_bytes: 8 * 1024,
            lines_per_sec: 5000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSize(pub u64);

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_size(&s)
            .map(ByteSize)
            .map_err(serde::de::Error::custom)
    }
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().map_err(|_| format!("bad size {s:?}"))?;
    let mult = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" | "K" | "KIB" => 1024,
        "MB" | "M" | "MIB" => 1024 * 1024,
        "GB" | "G" | "GIB" => 1024 * 1024 * 1024,
        u => return Err(format!("unknown size unit {u:?}")),
    };
    Ok(n * mult)
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text).context("invalid config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.host.is_empty()
            || !self
                .host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        {
            bail!("host must be a non-empty hostname (letters, digits, '-', '.')");
        }
        match (&self.transport.smtp, &self.transport.maildir) {
            (Some(_), Some(_)) => bail!("set exactly one of transport.smtp and transport.maildir"),
            (None, None) => bail!("set one of transport.smtp or transport.maildir"),
            _ => {}
        }
        for r in &self.rules {
            if r.enabled && r.warn.is_none() && r.crit.is_none() {
                bail!("rule {:?} needs warn, crit or both", r.name);
            }
        }
        if self.limits.emails_per_hour == 0 {
            bail!("limits.emails_per_hour must be at least 1");
        }
        Ok(())
    }

    /// Built-in host rules merged with the configured ones (config wins by name).
    pub fn rule_specs(&self) -> Vec<RuleSpec> {
        let mut out: BTreeMap<String, RuleSpec> = crate::detect::rule::builtin_rules()
            .into_iter()
            .map(|r| (r.name.clone(), r))
            .collect();
        for r in &self.rules {
            if !r.enabled {
                out.remove(&r.name);
                continue;
            }
            out.insert(
                r.name.clone(),
                RuleSpec {
                    name: r.name.clone(),
                    series: r.series.clone(),
                    warn: r.warn,
                    crit: r.crit,
                    for_: r.for_,
                    op: r.op,
                    title: r.title.clone(),
                    transport_sensitive: r.transport_sensitive,
                },
            );
        }
        out.into_values().collect()
    }
}

/// A config whose signature has been checked, with the hash every message carries.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub sha256: String,
    pub source: PathBuf,
}

#[derive(Debug, Clone)]
pub struct ConfigSource {
    pub path: PathBuf,
    pub pubkey: PathBuf,
    /// Development only: run without a signature. Compiled out of release builds.
    pub allow_unsigned: bool,
}

impl ConfigSource {
    fn sig_path(path: &Path) -> PathBuf {
        let mut s = path.as_os_str().to_owned();
        s.push(".minisig");
        PathBuf::from(s)
    }

    /// Read, verify and parse the configured file.
    pub fn load(&self) -> Result<LoadedConfig> {
        let text =
            fs::read(&self.path).with_context(|| format!("reading {}", self.path.display()))?;
        if self.allow_unsigned && cfg!(debug_assertions) {
            tracing::warn!(
                "running with an UNSIGNED config (debug build, --allow-unsigned-config)"
            );
        } else {
            let sig = fs::read_to_string(Self::sig_path(&self.path))
                .with_context(|| format!("reading signature for {}", self.path.display()))?;
            self.verify(&text, &sig)?;
        }
        let parsed = Config::parse(std::str::from_utf8(&text).context("config is not UTF-8")?)?;
        Ok(LoadedConfig {
            config: parsed,
            sha256: sha256_tag(&text),
            source: self.path.clone(),
        })
    }

    fn verify(&self, text: &[u8], sig: &str) -> Result<()> {
        let pk_text = fs::read_to_string(&self.pubkey)
            .with_context(|| format!("reading maintainer key {}", self.pubkey.display()))?;
        let pk = minisign_verify::PublicKey::decode(pk_text.trim())
            .or_else(|_| minisign_verify::PublicKey::from_base64(last_line(&pk_text)))
            .map_err(|e| anyhow::anyhow!("bad maintainer key: {e}"))?;
        let sig = minisign_verify::Signature::decode(sig)
            .map_err(|e| anyhow::anyhow!("bad config signature: {e}"))?;
        pk.verify(text, &sig, false)
            .map_err(|e| anyhow::anyhow!("config signature does not verify: {e}"))
    }

    /// Load the configured file; if it is bad, fall back to the last good copy.
    /// Returns the config and, when the fallback was used, why the file was rejected.
    pub fn load_or_last_good(&self, state_dir: &Path) -> Result<(LoadedConfig, Option<String>)> {
        match self.load() {
            Ok(c) => Ok((c, None)),
            Err(e) => {
                let fallback = ConfigSource {
                    path: state_dir.join(LAST_GOOD),
                    pubkey: self.pubkey.clone(),
                    allow_unsigned: self.allow_unsigned,
                };
                match fallback.load() {
                    Ok(c) => Ok((c, Some(format!("{e:#}")))),
                    Err(_) => Err(e),
                }
            }
        }
    }

    /// Copy the current file (and signature) into the state dir as the last good config.
    pub fn save_last_good(&self, state_dir: &Path) -> Result<()> {
        if self.path.starts_with(state_dir) {
            return Ok(());
        }
        fs::create_dir_all(state_dir)?;
        atomic_copy(&self.path, &state_dir.join(LAST_GOOD))?;
        let sig = Self::sig_path(&self.path);
        if sig.exists() {
            atomic_copy(&sig, &state_dir.join(LAST_GOOD_SIG))?;
        }
        Ok(())
    }
}

fn last_line(s: &str) -> &str {
    s.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("")
}

fn atomic_copy(from: &Path, to: &Path) -> Result<()> {
    let tmp = to.with_extension("tmp");
    fs::copy(from, &tmp)?;
    fs::rename(&tmp, to)?;
    Ok(())
}

pub fn sha256_tag(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const EXAMPLE: &str = include_str!("../../../config/sentinel.example.toml");

    #[test]
    fn example_config_parses() {
        let c = Config::parse(EXAMPLE).unwrap();
        assert_eq!(c.host, "mx2");
        assert_eq!(c.limits.outbox_max, ByteSize(64 * 1024 * 1024));
        assert!(c.rule_specs().iter().any(|r| r.name == "queue-age"));
        assert!(c.rule_specs().iter().any(|r| r.name == "disk-usage"));
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("64MB").unwrap(), 64 << 20);
        assert_eq!(parse_size("512").unwrap(), 512);
        assert!(parse_size("5 parsecs").is_err());
    }

    #[test]
    fn rejects_two_transports() {
        let t = r#"host="a"
[transport.smtp]
server="s:465"
from="a@b"
to="c@d"
[transport.maildir]
path="/tmp/x"
from="a@b"
to="c@d"
"#;
        assert!(Config::parse(t).is_err());
    }
}

#[cfg(test)]
mod signing_tests {
    use super::*;
    use minisign::{KeyAlgorithm, KeyPair};
    use std::io::Cursor;

    const CFG: &str = "host = \"mx2\"\n[transport.maildir]\npath = \"/tmp/x\"\nfrom = \"a@ops.example\"\nto = \"b@ops.example\"\n";

    fn setup(alg: KeyAlgorithm, text: &str) -> (tempfile::TempDir, ConfigSource, KeyPair) {
        let dir = tempfile::tempdir().unwrap();
        let kp = KeyPair::generate_unencrypted_keypair(alg).unwrap();
        fs::write(
            dir.path().join("minisign.pub"),
            kp.pk.to_box().unwrap().to_string(),
        )
        .unwrap();
        let src = ConfigSource {
            path: dir.path().join("sentinel.toml"),
            pubkey: dir.path().join("minisign.pub"),
            allow_unsigned: false,
        };
        write_signed(&src, &kp, text);
        (dir, src, kp)
    }

    fn write_signed(src: &ConfigSource, kp: &KeyPair, text: &str) {
        fs::write(&src.path, text).unwrap();
        let sig = minisign::sign(
            Some(&kp.pk),
            &kp.sk,
            Cursor::new(text.as_bytes()),
            None,
            None,
        )
        .unwrap();
        fs::write(ConfigSource::sig_path(&src.path), sig.to_string()).unwrap();
    }

    #[test]
    fn signed_config_loads_with_both_minisign_algorithms() {
        for alg in [KeyAlgorithm::Ed25519, KeyAlgorithm::SlhDsa] {
            let (_d, src, _) = setup(alg, CFG);
            let l = src.load().unwrap_or_else(|e| panic!("{alg}: {e:#}"));
            assert_eq!(l.config.host, "mx2");
            assert_eq!(l.sha256, sha256_tag(CFG.as_bytes()));
        }
    }

    #[test]
    fn tampered_or_unsigned_config_is_refused_and_last_good_is_used() {
        let (dir, src, kp) = setup(KeyAlgorithm::Ed25519, CFG);
        let state = dir.path().join("state");
        src.load().unwrap();
        src.save_last_good(&state).unwrap();

        // Edited after signing.
        fs::write(&src.path, CFG.replace("mx2", "mx3")).unwrap();
        assert!(src.load().is_err());
        let (l, why) = src.load_or_last_good(&state).unwrap();
        assert_eq!(l.config.host, "mx2");
        assert!(why.unwrap().contains("signature"));

        // Signed by someone else.
        let other = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        write_signed(&src, &other, CFG);
        assert!(src.load().is_err());

        // Signature missing.
        fs::remove_file(ConfigSource::sig_path(&src.path)).unwrap();
        assert!(src.load().is_err());

        // Validly signed but invalid content is refused too.
        write_signed(&src, &kp, "host = \"\"\n");
        assert!(src.load().is_err());
        assert_eq!(src.load_or_last_good(&state).unwrap().0.config.host, "mx2");
    }
}
