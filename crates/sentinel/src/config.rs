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
    /// Overrides `$CREDENTIALS_DIRECTORY` and `/etc/sentinel/secrets`.
    #[serde(default)]
    pub secrets_dir: Option<PathBuf>,
    pub transport: TransportConfig,
    #[serde(default)]
    pub sources: SourcesConfig,
    #[serde(default)]
    pub checks: ChecksConfig,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub patterns: Vec<PatternConfig>,
    #[serde(default)]
    pub templates: TemplatesConfig,
    #[serde(default)]
    pub baselines: Vec<BaselineConfig>,
    #[serde(default)]
    pub absence: Vec<AbsenceConfig>,
    #[serde(default)]
    pub changes: ChangesConfig,
    #[serde(default)]
    pub redact: RedactConfig,
    #[serde(default)]
    pub limits: Limits,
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
    /// Log files for apps that don't log to journald.
    #[serde(default)]
    pub files: Vec<FileSourceConfig>,
    #[serde(default)]
    pub systemd: SystemdConfig,
    #[serde(default)]
    pub hardware: HardwareConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournaldConfig {
    pub units: Vec<String>,
    #[serde(default = "default_journalctl")]
    pub journalctl: PathBuf,
    /// Also follow the kernel log (OOM kills, hardware errors).
    #[serde(default = "yes")]
    pub kernel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line (Node apps).
    Json,
    /// syslog-style text.
    #[default]
    Plain,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSourceConfig {
    pub path: PathBuf,
    /// Name the events carry, as a systemd unit would.
    pub unit: String,
    #[serde(default)]
    pub format: LogFormat,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdConfig {
    /// Watched in addition to the journald units.
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default = "default_systemd_every", with = "humantime_serde")]
    pub every: Duration,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_systemd_every() -> Duration {
    Duration::from_secs(30)
}

impl Default for SystemdConfig {
    fn default() -> Self {
        Self {
            units: Vec::new(),
            every: default_systemd_every(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Where the root oneshot timer writes SMART/NVMe JSON.
    #[serde(default = "default_root_facts")]
    pub root_facts_dir: PathBuf,
    #[serde(default = "default_sysfs")]
    pub sysfs: PathBuf,
}

fn default_root_facts() -> PathBuf {
    PathBuf::from("/var/lib/sentinel/root-facts")
}

fn default_sysfs() -> PathBuf {
    PathBuf::from("/sys")
}

impl Default for HardwareConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            root_facts_dir: default_root_facts(),
            sysfs: default_sysfs(),
        }
    }
}

// ------------------------------------------------------------------ checks

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecksConfig {
    pub smtp: Option<ProbeConfig>,
    pub imap: Option<ProbeConfig>,
    pub pop3: Option<ProbeConfig>,
    pub tls: Option<TlsCheckConfig>,
    pub dnsbl: Option<DnsblConfig>,
    pub clock: Option<ClockConfig>,
    #[serde(default)]
    pub http_json: Vec<HttpJsonConfig>,
}

impl ChecksConfig {
    pub fn is_empty(&self) -> bool {
        self.smtp.is_none()
            && self.imap.is_none()
            && self.pop3.is_none()
            && self.tls.is_none()
            && self.dnsbl.is_none()
            && self.clock.is_none()
            && self.http_json.is_empty()
    }
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}
fn d60() -> Duration {
    secs(60)
}
fn d10() -> Duration {
    secs(10)
}
fn d30() -> Duration {
    secs(30)
}
fn d5m() -> Duration {
    secs(300)
}
fn d30m() -> Duration {
    secs(1800)
}
fn d1h() -> Duration {
    secs(3600)
}
fn d10m() -> Duration {
    secs(600)
}

/// SMTP, IMAP or POP3 probe.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfig {
    /// host:port. 465/993/995 use implicit TLS; other ports plain then STARTTLS.
    pub targets: Vec<String>,
    #[serde(default = "d60", with = "humantime_serde")]
    pub every: Duration,
    #[serde(default = "d10", with = "humantime_serde")]
    pub timeout: Duration,
    /// Name the certificate must match; also sent as SNI. Unset: chain is not verified,
    /// only expiry is recorded.
    pub server_name: Option<String>,
    /// For plain ports: require STARTTLS to be offered and to succeed.
    #[serde(default = "yes")]
    pub require_starttls: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsCheckConfig {
    /// PEM certificate files to read for expiry.
    #[serde(default)]
    pub files: Vec<PathBuf>,
    /// host:port endpoints speaking TLS directly (e.g. HTTPS on 443).
    #[serde(default)]
    pub endpoints: Vec<String>,
    pub server_name: Option<String>,
    #[serde(default = "d1h", with = "humantime_serde")]
    pub every: Duration,
    #[serde(default = "d10", with = "humantime_serde")]
    pub timeout: Duration,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsblConfig {
    pub ips: Vec<String>,
    pub lists: Vec<String>,
    #[serde(default = "d30m", with = "humantime_serde")]
    pub every: Duration,
    /// Resolvers to ask (ip or ip:port). Empty: the system's. Spamhaus refuses
    /// queries from large public resolvers, so point this at a local one.
    #[serde(default)]
    pub nameservers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockConfig {
    /// NTP server, host:port.
    pub server: String,
    #[serde(default = "d5m", with = "humantime_serde")]
    pub every: Duration,
}

/// Read numbers from a local JSON endpoint into series (e.g. queue depth and age).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpJsonConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "d30", with = "humantime_serde")]
    pub every: Duration,
    #[serde(default = "d10", with = "humantime_serde")]
    pub timeout: Duration,
    /// series name -> JSON pointer, e.g. "smtp.queue.oldest_seconds" = "/queue/oldest_age_s"
    pub fields: BTreeMap<String, String>,
}

/// Fire on log lines matching a regex.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternConfig {
    pub name: String,
    pub regex: String,
    /// Only lines from this unit ("kernel" for the kernel log).
    pub unit: Option<String>,
    /// Omit to only count matches (series `log.pattern_count{pattern}`), e.g.
    /// for an absence rule.
    pub severity: Option<sentinel_proto::Severity>,
    pub title: Option<String>,
    /// Matches are counted over this window; the incident resolves after twice it.
    #[serde(default = "d10m", with = "humantime_serde")]
    pub window: Duration,
    #[serde(default = "one")]
    pub min_count: u64,
    #[serde(default)]
    pub transport_sensitive: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn one() -> u64 {
    1
}

// ------------------------------------------------------- learning detectors

fn d7d() -> Duration {
    secs(7 * 86400)
}
fn d24h() -> Duration {
    secs(86400)
}

/// Log template mining (Drain) and the detectors built on it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TemplatesConfig {
    pub enabled: bool,
    pub max_templates: usize,
    /// Drain parse-tree depth (prefix tokens = depth - 2).
    pub depth: usize,
    pub similarity: f64,
    /// New templates at or above this level can raise "new pattern" signals.
    pub min_level: crate::event::Level,
    /// No "new pattern" signals until the miner has run this long.
    #[serde(with = "humantime_serde")]
    pub warmup: Duration,
    /// A template must be this old before it can spike.
    #[serde(with = "humantime_serde")]
    pub spike_warmup: Duration,
    /// Spike when the 5-minute rate exceeds max(factor × baseline, floor).
    pub spike_factor: f64,
    pub spike_floor_per_min: f64,
    /// Templates matching any of these are crit instead of warn (e.g. policy rejections).
    pub crit_regex: Vec<String>,
    /// Most "new pattern" signals per hour; the rest are counted, not sent.
    pub new_per_hour: u32,
}

impl Default for TemplatesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_templates: 5000,
            depth: 4,
            similarity: 0.5,
            min_level: crate::event::Level::Warn,
            warmup: d7d(),
            spike_warmup: d24h(),
            spike_factor: 10.0,
            spike_floor_per_min: 10.0,
            crit_regex: vec![
                r"(?i)\b5\d\d\b.*\b(reputation|policy|blocked|blocklist|spamhaus)\b".into(),
            ],
            new_per_hour: 10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    #[default]
    Above,
    Below,
    Both,
}

/// Seasonal baseline: hour-of-week median and MAD over the last 4 weeks.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineConfig {
    pub name: String,
    /// Bare name, or name{labels} matching keys that carry those labels.
    pub series: String,
    #[serde(default = "default_z")]
    pub z: f64,
    #[serde(default)]
    pub direction: Direction,
    /// Also require |value - median| to be at least this (quiet series).
    #[serde(default)]
    pub min_delta: f64,
    /// Consecutive one-minute checks over the threshold before firing.
    #[serde(default = "three")]
    pub checks: u32,
    #[serde(default = "d7d", with = "humantime_serde")]
    pub warmup: Duration,
    #[serde(default = "warn_sev")]
    pub severity: sentinel_proto::Severity,
    pub title: Option<String>,
    #[serde(default)]
    pub transport_sensitive: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_z() -> f64 {
    4.0
}
fn three() -> u32 {
    3
}
fn warn_sev() -> sentinel_proto::Severity {
    sentinel_proto::Severity::Warn
}
fn crit_sev() -> sentinel_proto::Severity {
    sentinel_proto::Severity::Crit
}

/// Something that should keep happening stops: `series` sums to zero over
/// `window` while `while_series` (if set) still shows activity.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbsenceConfig {
    pub name: String,
    pub series: String,
    #[serde(default = "d10m", with = "humantime_serde")]
    pub window: Duration,
    pub while_series: Option<String>,
    /// `while_series` must sum to more than this over the window.
    #[serde(default)]
    pub while_min: f64,
    #[serde(default = "crit_sev")]
    pub severity: sentinel_proto::Severity,
    pub title: Option<String>,
    #[serde(default)]
    pub transport_sensitive: bool,
}

/// Integrity: watched files, app directories and packages changing outside a
/// deploy window (`limits.deploy_window_file`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChangesConfig {
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
    /// Watch the dpkg package database.
    pub packages: bool,
    pub dpkg_status: PathBuf,
    #[serde(with = "humantime_serde")]
    pub every: Duration,
    /// How long an out-of-window change keeps its incident open.
    #[serde(with = "humantime_serde")]
    pub window: Duration,
}

impl Default for ChangesConfig {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            dirs: Vec::new(),
            packages: false,
            dpkg_status: PathBuf::from("/var/lib/dpkg/status"),
            every: d5m(),
            window: d30m(),
        }
    }
}

impl ChangesConfig {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty() && !self.packages
    }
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
    /// Compare the change over this window instead of the value (counters rising).
    #[serde(default, with = "humantime_serde::option")]
    pub change_over: Option<Duration>,
    /// Mail-delivery incidents also take the fallback path.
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
        for p in &self.patterns {
            regex::Regex::new(&p.regex)
                .with_context(|| format!("pattern {:?} has an invalid regex", p.name))?;
        }
        for r in &self.templates.crit_regex {
            regex::Regex::new(r)
                .with_context(|| format!("templates.crit_regex {r:?} is invalid"))?;
        }
        if !(0.0..=1.0).contains(&self.templates.similarity) || self.templates.depth < 3 {
            bail!("templates.similarity must be in 0..1 and templates.depth at least 3");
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
                    change_over: r.change_over,
                    transport_sensitive: r.transport_sensitive,
                },
            );
        }
        out.into_values().collect()
    }

    /// Built-in log patterns merged with the configured ones (config wins by name).
    pub fn pattern_specs(&self) -> Vec<PatternConfig> {
        let mut out: BTreeMap<String, PatternConfig> = crate::detect::pattern::builtin_patterns()
            .into_iter()
            .map(|p| (p.name.clone(), p))
            .collect();
        for p in &self.patterns {
            if p.enabled {
                out.insert(p.name.clone(), p.clone());
            } else {
                out.remove(&p.name);
            }
        }
        out.into_values().collect()
    }

    /// Built-in baselines merged with the configured ones (config wins by name).
    pub fn baseline_specs(&self) -> Vec<BaselineConfig> {
        let mut out: BTreeMap<String, BaselineConfig> =
            crate::detect::baseline::builtin_baselines()
                .into_iter()
                .map(|b| (b.name.clone(), b))
                .collect();
        for b in &self.baselines {
            if b.enabled {
                out.insert(b.name.clone(), b.clone());
            } else {
                out.remove(&b.name);
            }
        }
        out.into_values().collect()
    }

    /// Units watched over D-Bus: journald units plus any extra ones.
    pub fn watched_units(&self) -> Vec<String> {
        let mut u: Vec<String> = self
            .sources
            .journald
            .iter()
            .flat_map(|j| j.units.iter().cloned())
            .chain(self.sources.systemd.units.iter().cloned())
            .map(|u| {
                if u.contains('.') {
                    u
                } else {
                    format!("{u}.service")
                }
            })
            .collect();
        u.sort();
        u.dedup();
        u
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
