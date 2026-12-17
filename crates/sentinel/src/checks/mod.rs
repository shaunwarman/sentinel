//! Active checks, each on its own schedule. Results land in [`Gauges`] and
//! from there in the metric store, where the built-in rules judge them:
//!
//! | series | rule |
//! |---|---|
//! | `probe.ok{check,target}` | `probe-failed`: 0 for two runs in a row → crit |
//! | `tls.expires_in_days{target}` | `tls-expiry`: < 14 warn, < 3 crit |
//! | `tls.verify_ok{target}` | `tls-invalid`: chain doesn't verify for `server_name` |
//! | `dnsbl.listed{ip,list}` | `dnsbl-listed`: crit |
//! | `clock.offset_ms_abs` | `clock-offset`: > 500 ms warn |
//! | `check.error{check,target}` | `check-broken`: failing to run for an hour |
//! | `http_json` fields | your own `[[rules]]` (e.g. `queue-age`) |

pub mod clock;
pub mod dnsbl;
pub mod http_json;
pub mod probe;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::collect::Gauges;
use crate::config::{ChecksConfig, ProbeConfig};
use crate::metrics::key;
use crate::now_unix;
use probe::Proto;

fn valid(every: Duration, timeout: Duration) -> Duration {
    every * 3 + timeout
}

/// Sleep for `d` unless shutdown comes first; false means stop.
async fn pause(d: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(d) => true,
        _ = shutdown.changed() => false,
    }
}

/// Log a check's state only when it changes, so a broken check doesn't spam.
#[derive(Default)]
struct Transitions(HashMap<String, bool>);

impl Transitions {
    fn note(&mut self, what: &str, ok: bool, err: Option<&str>) {
        if self.0.insert(what.to_string(), ok) != Some(ok) {
            match (ok, err) {
                (true, _) => tracing::info!(check = what, "check ok"),
                (false, e) => {
                    tracing::warn!(check = what, error = e.unwrap_or("failed"), "check failing")
                }
            }
        }
    }
}

pub fn spawn(
    cfg: &ChecksConfig,
    gauges: &Gauges,
    shutdown: &watch::Receiver<bool>,
) -> Vec<JoinHandle<()>> {
    let mut tasks = Vec::new();
    for (proto, pc) in [
        (Proto::Smtp, &cfg.smtp),
        (Proto::Imap, &cfg.imap),
        (Proto::Pop3, &cfg.pop3),
    ] {
        if let Some(pc) = pc {
            tasks.push(tokio::spawn(run_probes(
                proto,
                pc.clone(),
                gauges.clone(),
                shutdown.clone(),
            )));
        }
    }
    if let Some(t) = &cfg.tls {
        let pc = ProbeConfig {
            targets: t.endpoints.clone(),
            every: t.every,
            timeout: t.timeout,
            server_name: t.server_name.clone(),
            require_starttls: false,
        };
        if !pc.targets.is_empty() {
            tasks.push(tokio::spawn(run_probes(
                Proto::Tls,
                pc,
                gauges.clone(),
                shutdown.clone(),
            )));
        }
        if !t.files.is_empty() {
            let (files, every, g, mut sd) =
                (t.files.clone(), t.every, gauges.clone(), shutdown.clone());
            tasks.push(tokio::spawn(async move {
                loop {
                    for f in &files {
                        cert_file(f, &g, every);
                    }
                    if !pause(every, &mut sd).await {
                        return;
                    }
                }
            }));
        }
    }
    if let Some(d) = &cfg.dnsbl {
        tasks.push(tokio::spawn(run_dnsbl(
            d.clone(),
            gauges.clone(),
            shutdown.clone(),
        )));
    }
    if let Some(c) = &cfg.clock {
        let (c, g, mut sd) = (c.clone(), gauges.clone(), shutdown.clone());
        tasks.push(tokio::spawn(async move {
            let mut t = Transitions::default();
            let timeout = Duration::from_secs(5);
            loop {
                let v = valid(c.every, timeout);
                let ek = key("check.error", &[("check", "clock"), ("target", &c.server)]);
                match clock::measure(&c.server, timeout).await {
                    Ok(ms) => {
                        g.set("clock.offset_ms".into(), ms, v);
                        g.set("clock.offset_ms_abs".into(), ms.abs(), v);
                        g.set(ek, 0.0, v);
                        t.note("clock", true, None);
                    }
                    Err(e) => {
                        g.set(ek, 1.0, v);
                        t.note("clock", false, Some(&e));
                    }
                }
                if !pause(c.every, &mut sd).await {
                    return;
                }
            }
        }));
    }
    for h in &cfg.http_json {
        let (h, g, mut sd) = (h.clone(), gauges.clone(), shutdown.clone());
        tasks.push(tokio::spawn(async move {
            let mut t = Transitions::default();
            loop {
                let v = valid(h.every, h.timeout);
                let ek = key(
                    "check.error",
                    &[("check", "http_json"), ("target", &h.name)],
                );
                let (url, timeout) = (h.url.clone(), h.timeout);
                let res = tokio::task::spawn_blocking(move || http_json::fetch(&url, timeout))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()));
                match res {
                    Ok(doc) => {
                        let (got, missing) = http_json::extract(&doc, &h.fields);
                        for (series, val) in got {
                            g.set(series, val, v);
                        }
                        let err = (!missing.is_empty())
                            .then(|| format!("missing fields: {}", missing.join(", ")));
                        g.set(ek, err.is_some() as u8 as f64, v);
                        t.note(&h.name, err.is_none(), err.as_deref());
                    }
                    Err(e) => {
                        g.set(ek, 1.0, v);
                        t.note(&h.name, false, Some(&e));
                    }
                }
                if !pause(h.every, &mut sd).await {
                    return;
                }
            }
        }));
    }
    tasks
}

async fn run_probes(proto: Proto, pc: ProbeConfig, g: Gauges, mut shutdown: watch::Receiver<bool>) {
    let mut t = Transitions::default();
    let v = valid(pc.every, pc.timeout);
    loop {
        for target in &pc.targets {
            let r = probe::probe(
                proto,
                target,
                pc.server_name.as_deref(),
                pc.require_starttls,
                pc.timeout,
            )
            .await;
            let labels = [("check", proto.name()), ("target", target.as_str())];
            g.set(key("probe.ok", &labels), r.ok as u8 as f64, v);
            if r.ok {
                g.set(key("probe.latency_ms", &labels), r.latency_ms.round(), v);
            }
            if let Some(c) = &r.cert {
                let tl = format!("{}://{target}", proto.name());
                let days = (c.not_after - now_unix()) as f64 / 86400.0;
                g.set(
                    key("tls.expires_in_days", &[("target", &tl)]),
                    (days * 10.0).round() / 10.0,
                    v,
                );
                if let Some(ok) = c.verified {
                    g.set(key("tls.verify_ok", &[("target", &tl)]), ok as u8 as f64, v);
                }
            }
            t.note(
                &format!("{}:{target}", proto.name()),
                r.ok,
                r.error.as_deref(),
            );
        }
        if !pause(pc.every, &mut shutdown).await {
            return;
        }
    }
}

fn cert_file(path: &Path, g: &Gauges, every: Duration) {
    let target = format!("file:{}", path.display());
    let v = valid(every, Duration::ZERO);
    let ek = key("check.error", &[("check", "tls_file"), ("target", &target)]);
    match cert_file_expiry(path) {
        Ok(not_after) => {
            let days = (not_after - now_unix()) as f64 / 86400.0;
            g.set(
                key("tls.expires_in_days", &[("target", &target)]),
                (days * 10.0).round() / 10.0,
                v,
            );
            g.set(ek, 0.0, v);
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot read certificate");
            g.set(ek, 1.0, v);
        }
    }
}

/// Expiry of the first certificate in a PEM file.
pub fn cert_file_expiry(path: &Path) -> Result<i64, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&bytes).map_err(|e| format!("not PEM: {e}"))?;
    let cert = pem
        .parse_x509()
        .map_err(|e| format!("bad certificate: {e}"))?;
    Ok(cert.validity().not_after.timestamp())
}

async fn run_dnsbl(
    cfg: crate::config::DnsblConfig,
    g: Gauges,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut t = Transitions::default();
    let v = valid(cfg.every, Duration::from_secs(30));
    let resolver = match dnsbl::resolver(&cfg.nameservers) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "cannot build DNS resolver; blocklist checks disabled");
            return;
        }
    };
    let ips: Vec<IpAddr> = cfg.ips.iter().filter_map(|s| s.parse().ok()).collect();
    loop {
        for ip in &ips {
            for list in &cfg.lists {
                let ipl = ip.to_string();
                let ek = key("check.error", &[("check", "dnsbl"), ("target", list)]);
                match dnsbl::lookup(&resolver, *ip, list).await {
                    Ok(l) => {
                        let listed = matches!(l, dnsbl::Listing::Listed(_));
                        g.set(
                            key("dnsbl.listed", &[("ip", &ipl), ("list", list)]),
                            listed as u8 as f64,
                            v,
                        );
                        g.set(ek, 0.0, v);
                        t.note(&format!("dnsbl:{list}"), true, None);
                    }
                    Err(e) => {
                        g.set(ek, 1.0, v);
                        t.note(&format!("dnsbl:{list}"), false, Some(&e));
                    }
                }
            }
        }
        if !pause(cfg.every, &mut shutdown).await {
            return;
        }
    }
}
