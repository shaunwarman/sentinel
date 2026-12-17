//! Delivery: the outbox drains through SMTP (or a Maildir in development).
//! Crit messages also take the fallback path, HTTPS to the brain plus an ntfy
//! push, when submission has been failing for 2 minutes or when the incident
//! is about mail delivery itself.

pub mod mime;

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use sentinel_proto::{AgentInfo, Severity};
use tokio::sync::{watch, Notify};

use crate::config::{FallbackConfig, TransportConfig};
use crate::outbox::{backoff, OutMessage, Outbox};
use crate::stats::Stats;
use crate::{messages, now_unix, rfc3339};

/// How long submission must fail before crit also takes the fallback path.
const FALLBACK_AFTER: i64 = 120;
const HOUR: i64 = 3600;

pub enum Sink {
    Smtp(AsyncSmtpTransport<Tokio1Executor>),
    Maildir(PathBuf),
}

/// Everything the sender needs; swapped as a whole on config reload.
pub struct SendConfig {
    pub sink: Sink,
    pub addrs: mime::Addresses,
    pub fallback: FallbackConfig,
    pub emails_per_hour: u32,
    pub agent: AgentInfo,
    pub shadow: bool,
}

impl SendConfig {
    pub fn new(
        cfg: &TransportConfig,
        smtp_password: Option<&str>,
        emails_per_hour: u32,
        agent: AgentInfo,
        shadow: bool,
    ) -> Result<Self> {
        let (sink, addrs) = if let Some(s) = &cfg.smtp {
            let (host, port) = s
                .server
                .rsplit_once(':')
                .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h, p)))
                .with_context(|| {
                    format!("transport.smtp.server {:?} must be host:port", s.server)
                })?;
            let builder = if port == 465 {
                AsyncSmtpTransport::<Tokio1Executor>::relay(host)?
            } else {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?
            };
            let password = smtp_password.context("SMTP transport needs the 'smtp' credential")?;
            let user = s.username.clone().unwrap_or_else(|| s.from.clone());
            let t = builder
                .port(port)
                .credentials(Credentials::new(user, password.to_string()))
                .timeout(Some(s.timeout.unwrap_or(Duration::from_secs(30))))
                .build();
            (Sink::Smtp(t), mime::Addresses::parse(&s.from, &s.to)?)
        } else if let Some(m) = &cfg.maildir {
            for sub in ["tmp", "new", "cur"] {
                std::fs::create_dir_all(m.path.join(sub))
                    .with_context(|| format!("creating maildir {}", m.path.display()))?;
            }
            (
                Sink::Maildir(m.path.clone()),
                mime::Addresses::parse(&m.from, &m.to)?,
            )
        } else {
            anyhow::bail!("no transport configured");
        };
        Ok(Self {
            sink,
            addrs,
            fallback: cfg.fallback.clone(),
            emails_per_hour,
            agent,
            shadow,
        })
    }

    async fn deliver(&self, msg: Message, seq: u64) -> Result<()> {
        match &self.sink {
            Sink::Smtp(t) => {
                t.send(msg).await?;
            }
            Sink::Maildir(dir) => {
                let name = format!("{}.{seq}.{}", now_unix(), self.agent.host);
                let tmp = dir.join("tmp").join(&name);
                std::fs::write(&tmp, msg.formatted())?;
                std::fs::rename(&tmp, dir.join("new").join(&name))?;
            }
        }
        Ok(())
    }
}

/// Sliding one-hour window over non-crit sends.
#[derive(Default)]
struct RateLimiter {
    sent: VecDeque<i64>,
    storm_announced: bool,
}

impl RateLimiter {
    fn budget(&mut self, now: i64, cap: u32) -> u32 {
        while self.sent.front().is_some_and(|t| now - t >= HOUR) {
            self.sent.pop_front();
        }
        let left = cap.saturating_sub(self.sent.len() as u32);
        if left > 0 {
            self.storm_announced = false;
        }
        left
    }
}

pub struct Sender {
    pub outbox: Arc<Mutex<Outbox>>,
    pub config: watch::Receiver<Arc<SendConfig>>,
    pub key: Arc<SigningKey>,
    pub stats: Arc<Stats>,
    pub notify: Arc<Notify>,
    pub shutdown: watch::Receiver<bool>,
}

impl Sender {
    pub async fn run(mut self) {
        let mut limiter = RateLimiter::default();
        let mut failing_since: Option<i64> = None;
        let mut consecutive_failures = 0u32;
        let mut down_until = 0i64;
        let mut fallback_done: HashSet<u64> = HashSet::new();
        loop {
            tokio::select! {
                _ = self.notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = self.shutdown.changed() => {}
            }
            if now_unix() < down_until {
                continue;
            }
            loop {
                let now = now_unix();
                let cfg = self.config.borrow().clone();
                let picked = {
                    let mut ob = self.outbox.lock().expect("outbox lock");
                    let budget = limiter.budget(now, cfg.emails_per_hour);
                    let pick = ob.next_ready(now, |m| {
                        m.severity == Severity::Crit || m.cap_exempt || budget > 0
                    });
                    if pick.is_none() && budget == 0 && !limiter.storm_announced {
                        let held = ob.held(now);
                        if held > 0 {
                            limiter.storm_announced = true;
                            tracing::warn!(held, "hourly email cap reached; holding info and warn");
                            ob.enqueue(now, |seq| {
                                let mut m = messages::status(
                                    &cfg.agent,
                                    cfg.shadow,
                                    seq,
                                    "storm",
                                    Severity::Warn,
                                    &format!(
                                        "Hourly cap of {} emails reached; holding {held} info/warn messages. Crit still goes out.",
                                        cfg.emails_per_hour
                                    ),
                                    [("held".to_string(), held as u64)].into(),
                                );
                                m.cap_exempt = true;
                                m
                            });
                            continue;
                        }
                    }
                    pick
                };
                let Some((seq, msg)) = picked else { break };
                let sev = msg.envelope.severity();
                let signed = mime::sign(&msg, &rfc3339(now), &self.key);

                let wants_fallback = sev == Severity::Crit
                    && (msg.transport_sensitive
                        || failing_since.is_some_and(|f| now - f >= FALLBACK_AFTER));
                if wants_fallback
                    && !fallback_done.contains(&seq)
                    && fallback_configured(&cfg.fallback)
                {
                    fallback_done.insert(seq);
                    self.fallback(&cfg.fallback, &signed, &msg).await;
                }

                let rendered = match mime::render(&msg, &signed, &cfg.addrs) {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::error!(error = %e, seq, "cannot render message; dropping it");
                        self.outbox.lock().expect("outbox lock").ack(seq);
                        Stats::inc(&self.stats.render_errors);
                        continue;
                    }
                };
                match cfg.deliver(rendered, seq).await {
                    Ok(()) => {
                        let mut ob = self.outbox.lock().expect("outbox lock");
                        ob.ack(seq);
                        fallback_done.remove(&seq);
                        if sev != Severity::Crit && !msg.cap_exempt {
                            limiter.sent.push_back(now);
                        }
                        failing_since = None;
                        consecutive_failures = 0;
                        Stats::inc(&self.stats.send_ok);
                        tracing::debug!(seq, kind = msg.envelope.kind.as_str(), "sent");
                    }
                    Err(e) => {
                        consecutive_failures += 1;
                        failing_since.get_or_insert(now);
                        down_until = now + backoff(consecutive_failures);
                        self.outbox.lock().expect("outbox lock").fail(seq, now);
                        Stats::inc(&self.stats.send_fail);
                        tracing::warn!(error = %e, seq, retry_in = down_until - now, "send failed");
                        break;
                    }
                }
            }
            if *self.shutdown.borrow()
                && self
                    .outbox
                    .lock()
                    .expect("outbox lock")
                    .next_ready(now_unix(), |_| true)
                    .is_none()
            {
                return;
            }
        }
    }

    async fn fallback(&self, fb: &FallbackConfig, signed: &mime::Signed, msg: &OutMessage) {
        let https = fb.https.clone();
        let ntfy = fb.ntfy.clone();
        let body = serde_json::json!({
            "payload": B64.encode(&signed.payload),
            "sig": B64.encode(&signed.sig),
        })
        .to_string();
        let title: String = msg
            .subject
            .chars()
            .map(|c| {
                if c.is_ascii() && !c.is_control() {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let text = msg.text.chars().take(3000).collect::<String>();
        let stats = self.stats.clone();
        let res = tokio::task::spawn_blocking(move || {
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(15))
                .build();
            if let Some(url) = https {
                match agent
                    .post(&url)
                    .set("Content-Type", "application/json")
                    .send_string(&body)
                {
                    Ok(_) => Stats::inc(&stats.fallback_ok),
                    Err(e) => {
                        Stats::inc(&stats.fallback_fail);
                        tracing::warn!(error = %e, "fallback HTTPS post failed");
                    }
                }
            }
            if let Some(url) = ntfy {
                match agent
                    .post(&url)
                    .set("Title", &title)
                    .set("Priority", "urgent")
                    .set("Tags", "rotating_light")
                    .send_string(&text)
                {
                    Ok(_) => Stats::inc(&stats.fallback_ok),
                    Err(e) => {
                        Stats::inc(&stats.fallback_fail);
                        tracing::warn!(error = %e, "fallback ntfy push failed");
                    }
                }
            }
        })
        .await;
        if let Err(e) = res {
            tracing::error!(error = %e, "fallback task panicked");
        }
    }
}

fn fallback_configured(fb: &FallbackConfig) -> bool {
    fb.https.is_some() || fb.ntfy.is_some()
}

/// Ping the external heartbeat service, but only while the main loop is alive.
/// Runs on its own OS thread so a hung runtime stops the pings.
pub fn spawn_heartbeat_pinger(url: Arc<Mutex<Option<String>>>, every: Duration, stats: Arc<Stats>) {
    std::thread::Builder::new()
        .name("sentinel-hb-ping".into())
        .spawn(move || {
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(10))
                .build();
            loop {
                let target = url.lock().expect("hb url lock").clone();
                let alive =
                    now_unix() - stats.last_tick.load(std::sync::atomic::Ordering::Relaxed) < 120;
                if let (Some(u), true) = (target, alive) {
                    match agent.get(&u).call() {
                        Ok(_) => Stats::inc(&stats.ping_ok),
                        Err(e) => {
                            Stats::inc(&stats.ping_fail);
                            tracing::warn!(error = %e, "heartbeat ping failed");
                        }
                    }
                }
                std::thread::sleep(every);
            }
        })
        .expect("spawn heartbeat thread");
}
