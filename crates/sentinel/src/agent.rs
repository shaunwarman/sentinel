//! The agent's main loop: one current-thread runtime, a fixed pipeline.
//!
//! collect → parse → redact (in the collector) → metrics → detect → incidents
//! → outbox → sender. The loop owns all mutable state; collectors talk to it
//! over a bounded channel and the sender shares only the outbox.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use sentinel_proto::{AgentInfo, HeartbeatPayload, IncidentPayload, MessageType, Severity};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;

use crate::collect::files::FileTailer;
use crate::collect::hardware::HardwareCollector;
use crate::collect::journald::Journald;
use crate::collect::procfs::{self, ProcCollector};
use crate::collect::systemd::SystemdCollector;
use crate::collect::{Gauges, Intake};
use crate::config::{ConfigSource, LoadedConfig, Mode};
use crate::detect::pattern::PatternDetector;
use crate::detect::rule::RuleDetector;
use crate::event::{Event, Level};
use crate::incident::{Book, EmitKind, Incident, IncidentBuilder, Timing};
use crate::metrics::{key, MetricStore};
use crate::outbox::Outbox;
use crate::redact::Redactor;
use crate::secrets::{self, Secrets};
use crate::stats::Stats;
use crate::transport::{spawn_heartbeat_pinger, SendConfig, Sender};
use crate::{messages, now_unix, rfc3339, VERSION};

const TICK: Duration = Duration::from_secs(10);
const SAMPLE_RING: usize = 500;
const CONTEXT_WINDOW: i64 = 15 * 60;
const EVENT_QUEUE: usize = 4096;
const HARDWARE_EVERY: i64 = 60;

pub struct Options {
    pub source: ConfigSource,
    pub state_dir: PathBuf,
}

/// Every background task that a config reload restarts: log sources, the
/// D-Bus poller and active checks. They share one stop signal.
struct Workers {
    tasks: Vec<JoinHandle<()>>,
    stop: watch::Sender<bool>,
}

impl Workers {
    async fn stop(self) {
        let _ = self.stop.send(true);
        for t in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
        }
    }
}

struct Agent {
    opts: Options,
    loaded: LoadedConfig,
    info: AgentInfo,
    secrets: Secrets,
    stats: Arc<Stats>,
    outbox: Arc<Mutex<Outbox>>,
    notify: Arc<Notify>,
    send_cfg: watch::Sender<Arc<SendConfig>>,
    hb_url: Arc<Mutex<Option<String>>>,
    ev_tx: mpsc::Sender<Event>,
    workers: Option<Workers>,
    gauges: Gauges,
    metrics: MetricStore,
    proc: ProcCollector,
    last_proc: i64,
    hardware: HardwareCollector,
    last_hw: i64,
    rules: RuleDetector,
    patterns: PatternDetector,
    incidents: IncidentBuilder,
    samples: VecDeque<(i64, String)>,
    log_counts: HashMap<(String, Level), u64>,
    last_tick: i64,
    started: i64,
    next_heartbeat: i64,
    last_lines_dropped: u64,
    next_drop_report: i64,
}

fn timing(c: &crate::config::Config) -> Timing {
    Timing {
        group_window: c.limits.group_window,
        group_wait: c.limits.group_wait,
        reopen_window: c.limits.reopen_window,
        update_every: c.limits.update_every,
    }
}

fn agent_info(l: &LoadedConfig) -> AgentInfo {
    AgentInfo {
        host: l.config.host.clone(),
        version: VERSION.into(),
        config: l.sha256.clone(),
    }
}

fn send_config(l: &LoadedConfig, s: &Secrets, info: AgentInfo) -> Result<SendConfig> {
    let c = &l.config;
    SendConfig::new(
        &c.transport,
        s.smtp.as_deref(),
        c.limits.emails_per_hour,
        info,
        c.mode == Mode::Shadow,
    )
}

fn hardware(c: &crate::config::Config) -> HardwareCollector {
    HardwareCollector {
        proc_root: PathBuf::from("/proc"),
        sysfs: c.sources.hardware.sysfs.clone(),
        root_facts: c.sources.hardware.root_facts_dir.clone(),
    }
}

fn load_book(path: &Path) -> Book {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "ignoring unreadable incident state");
            Book::default()
        }),
        Err(_) => Book::default(),
    }
}

pub async fn run(opts: Options) -> Result<()> {
    fs::create_dir_all(&opts.state_dir)
        .with_context(|| format!("creating state dir {}", opts.state_dir.display()))?;
    let (loaded, rejected) = opts.source.load_or_last_good(&opts.state_dir)?;
    if rejected.is_none() {
        opts.source.save_last_good(&opts.state_dir)?;
    }
    let cfg = loaded.config.clone();
    let secrets = secrets::load(
        &secrets::dir(cfg.secrets_dir.as_deref()),
        cfg.transport.smtp.is_some(),
    )?;
    let info = agent_info(&loaded);
    let stats = Arc::new(Stats::default());
    let outbox = Arc::new(Mutex::new(Outbox::open(
        &opts.state_dir.join("outbox.redb"),
        cfg.limits.outbox_max.0,
        cfg.limits.outbox_max_age.as_secs() as i64,
    )?));
    let notify = Arc::new(Notify::new());
    let (send_tx, send_rx) =
        watch::channel(Arc::new(send_config(&loaded, &secrets, info.clone())?));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sender = tokio::spawn(
        Sender {
            outbox: outbox.clone(),
            config: send_rx,
            key: Arc::new(secrets.signing.clone()),
            stats: stats.clone(),
            notify: notify.clone(),
            shutdown: shutdown_rx,
        }
        .run(),
    );
    let hb_url = Arc::new(Mutex::new(cfg.transport.fallback.heartbeat_url.clone()));
    stats
        .last_tick
        .store(now_unix(), std::sync::atomic::Ordering::Relaxed);
    spawn_heartbeat_pinger(
        hb_url.clone(),
        cfg.limits.heartbeat_ping_every,
        stats.clone(),
    );

    let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_QUEUE);
    let now = now_unix();
    let book_path = opts.state_dir.join("incidents.json");
    let mut agent = Agent {
        incidents: IncidentBuilder::with_book(&cfg.host, timing(&cfg), load_book(&book_path)),
        rules: RuleDetector::new(cfg.rule_specs()),
        patterns: PatternDetector::new(cfg.pattern_specs())?,
        proc: ProcCollector::new(cfg.sources.proc.mounts.clone()),
        last_proc: 0,
        hardware: hardware(&cfg),
        last_hw: 0,
        gauges: Gauges::default(),
        metrics: MetricStore::default(),
        samples: VecDeque::new(),
        log_counts: HashMap::new(),
        last_tick: now,
        started: now,
        next_heartbeat: now + cfg.limits.heartbeat_email_every.as_secs() as i64,
        last_lines_dropped: 0,
        next_drop_report: now,
        workers: None,
        opts,
        loaded,
        info,
        secrets,
        stats,
        outbox,
        notify,
        send_cfg: send_tx,
        hb_url,
        ev_tx,
    };
    agent.start_workers()?;

    let c = agent.cfg();
    let detail = format!(
        "Sentinel {VERSION} started in {:?} mode: {} rule(s), {} log pattern(s), {} watched unit(s).",
        c.mode,
        c.rule_specs().len(),
        c.pattern_specs().len(),
        c.watched_units().len(),
    );
    agent.status("start", Severity::Info, &detail);
    if let Some(why) = rejected {
        tracing::error!(%why, "configured file rejected; running the last good config");
        agent.status(
            "config_rejected",
            Severity::Warn,
            &format!("Configured file rejected at start; running the last good config.\n{why}"),
        );
    }
    tracing::info!(host = %agent.info.host, config = %agent.info.config, "sentinel running");

    let mut hup = signal(SignalKind::hangup())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            Some(ev) = ev_rx.recv() => agent.on_event(ev),
            _ = tick.tick() => agent.tick(),
            _ = hup.recv() => agent.reload().await,
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }

    tracing::info!("shutting down");
    agent.status("stop", Severity::Info, "Sentinel stopping (signal).");
    agent.persist_incidents();
    if let Some(w) = agent.workers.take() {
        w.stop().await;
    }
    let _ = shutdown_tx.send(true);
    agent.notify.notify_one();
    if tokio::time::timeout(Duration::from_secs(5), sender)
        .await
        .is_err()
    {
        tracing::warn!("outbox not fully drained at shutdown; it will be sent on next start");
    }
    Ok(())
}

impl Agent {
    fn cfg(&self) -> &crate::config::Config {
        &self.loaded.config
    }

    fn intake(&self, redactor: &Arc<Redactor>) -> Intake {
        let l = &self.cfg().limits;
        Intake::new(
            redactor.clone(),
            self.stats.clone(),
            self.ev_tx.clone(),
            l.line_max_bytes,
            l.lines_per_sec,
        )
    }

    fn start_workers(&mut self) -> Result<()> {
        let c = self.cfg().clone();
        let redactor = Arc::new(Redactor::new(
            self.secrets.redact.clone(),
            &c.redact.keep_ips,
        )?);
        let (stop, stop_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        if let Some(j) = &c.sources.journald {
            let mut sources: Vec<(Vec<String>, &str)> = Vec::new();
            if !j.units.is_empty() {
                sources.push((
                    j.units.iter().map(|u| format!("--unit={u}")).collect(),
                    "journal.cursor",
                ));
            }
            if j.kernel {
                sources.push((vec!["--dmesg".into()], "journal-kernel.cursor"));
            }
            for (selectors, cursor) in sources {
                let collector = Journald {
                    journalctl: j.journalctl.clone(),
                    selectors,
                    cursor_file: self.opts.state_dir.join(cursor),
                    intake: self.intake(&redactor),
                };
                tasks.push(tokio::spawn(collector.run(stop_rx.clone())));
            }
        }
        if !c.sources.files.is_empty() {
            let t = FileTailer::new(
                c.sources.files.clone(),
                self.opts.state_dir.join("file-offsets.json"),
                self.intake(&redactor),
            );
            tasks.push(tokio::spawn(t.run(stop_rx.clone())));
        }
        if c.sources.systemd.enabled {
            let s = SystemdCollector {
                units: c.watched_units(),
                every: c.sources.systemd.every,
                gauges: self.gauges.clone(),
            };
            tasks.push(tokio::spawn(s.run(stop_rx.clone())));
        }
        tasks.extend(crate::checks::spawn(&c.checks, &self.gauges, &stop_rx));
        self.workers = Some(Workers { tasks, stop });
        Ok(())
    }

    fn on_event(&mut self, ev: Event) {
        *self
            .log_counts
            .entry((ev.unit.clone(), ev.level))
            .or_default() += 1;
        let ts = ev
            .ts
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let matched = self.patterns.observe(&ev, ts.max(now_unix() - 1));
        if ev.level >= Level::Warn || matched {
            if self.samples.len() == SAMPLE_RING {
                self.samples.pop_front();
            }
            self.samples
                .push_back((ts, format!("{} {}: {}", ev.unit, ev.level.as_str(), ev.msg)));
        }
    }

    fn tick(&mut self) {
        let started = Instant::now();
        let now = now_unix();
        let dt = (now - self.last_tick).max(1) as f64;
        self.last_tick = now;
        self.stats
            .last_tick
            .store(now, std::sync::atomic::Ordering::Relaxed);

        for ((unit, level), n) in self.log_counts.iter_mut() {
            let k = key(
                "log.lines_per_s",
                &[("unit", unit), ("level", level.as_str())],
            );
            self.metrics.record(&k, now, *n as f64 / dt);
            *n = 0;
        }
        if now - self.last_proc >= self.cfg().sources.proc.every.as_secs() as i64 {
            self.proc.collect(&mut self.metrics, now);
            self.last_proc = now;
        }
        if self.cfg().sources.hardware.enabled && now - self.last_hw >= HARDWARE_EVERY {
            self.hardware.collect(&mut self.metrics, now);
            self.last_hw = now;
        }
        self.gauges.flush(&mut self.metrics, now);

        let mut signals = self.rules.evaluate(&self.metrics, now);
        signals.extend(self.patterns.evaluate(now));
        self.incidents.observe(&signals, now);
        for emit in self.incidents.tick(now) {
            self.send_incident(emit.kind, &emit.incident, now);
        }
        if self.incidents.take_changed() {
            self.persist_incidents();
        }

        if now >= self.next_heartbeat {
            self.heartbeat(now);
        }
        self.report_drops(now);

        let (depth, bytes, oldest) = {
            let mut ob = self.outbox.lock().expect("outbox lock");
            ob.expire(now);
            (ob.depth(), ob.bytes(), ob.oldest_age(now))
        };
        Stats::set(&self.stats.outbox_depth, depth as u64);
        Stats::set(&self.stats.outbox_bytes, bytes);
        Stats::set(&self.stats.outbox_oldest_s, oldest.max(0) as u64);
        Stats::set(&self.stats.series, self.metrics.len() as u64);
        Stats::set(&self.stats.series_dropped, self.metrics.dropped_series);
        Stats::set(
            &self.stats.detector_us,
            started.elapsed().as_micros() as u64,
        );
        self.notify.notify_one();
    }

    fn send_incident(&mut self, kind: EmitKind, inc: &Incident, now: i64) {
        let payload = self.incident_payload(inc, now);
        let mt = match kind {
            EmitKind::Opened => MessageType::IncidentOpened,
            EmitKind::Updated => MessageType::IncidentUpdated,
            EmitKind::Resolved => MessageType::IncidentResolved,
        };
        let shadow = self.cfg().mode == Mode::Shadow;
        let info = self.info.clone();
        let root = inc.root_message_id.clone();
        let ts = inc.transport_sensitive;
        let mut msg_id = String::new();
        self.outbox
            .lock()
            .expect("outbox lock")
            .enqueue(now, |seq| {
                let m = messages::incident(&info, shadow, seq, mt, payload, root, ts);
                msg_id = m.message_id.clone();
                m
            });
        tracing::info!(id = %inc.id, kind = mt.as_str(), severity = %inc.severity, title = %inc.title, "incident");
        if kind == EmitKind::Opened {
            self.incidents.set_root_message_id(&inc.id, msg_id);
        }
    }

    fn incident_payload(&self, inc: &Incident, now: i64) -> IncidentPayload {
        let signals: Vec<_> = inc.signals_by_recency().into_iter().collect();
        let mut series = BTreeMap::new();
        for s in &signals {
            if let Some(k) = &s.series {
                series.insert(
                    k.clone(),
                    self.metrics.range_step(k, now - CONTEXT_WINDOW, 60),
                );
            }
        }
        let samples: Vec<String> = {
            let recent: Vec<&String> = self
                .samples
                .iter()
                .filter(|(t, _)| now - t <= CONTEXT_WINDOW)
                .map(|(_, s)| s)
                .collect();
            let skip = recent.len().saturating_sub(sentinel_proto::MAX_SAMPLES);
            recent.into_iter().skip(skip).cloned().collect()
        };
        let mut context = BTreeMap::new();
        for (name, k) in [
            ("load1", "load.1"),
            ("load5", "load.5"),
            ("uptime_s", "host.uptime_s"),
            ("mem_used_ratio", "mem.used_ratio"),
            ("cpu_used_ratio", "cpu.used_ratio"),
        ] {
            if let Some((_, v)) = self.metrics.latest(k) {
                context.insert(
                    name.to_string(),
                    serde_json::json!(crate::metrics::round4(v)),
                );
            }
        }
        context.insert("signals".into(), serde_json::json!(inc.signals.len()));
        IncidentPayload {
            id: inc.id.clone(),
            fingerprint: inc.fingerprint.clone(),
            severity: inc.severity,
            title: inc.title.clone(),
            opened_at: rfc3339(inc.opened_at.unwrap_or(inc.first_signal_at)),
            resolved_at: inc.resolved_at.map(rfc3339),
            reopened: inc.reopened,
            signals: signals
                .iter()
                .map(|s| sentinel_proto::SignalPayload {
                    detector: s.detector.clone(),
                    key: s.key.clone(),
                    severity: s.severity,
                    series: s.series.clone(),
                    value: crate::metrics::round4(s.value),
                    expected: s.expected,
                    z: s.z,
                })
                .collect(),
            templates: vec![],
            samples,
            context,
            changes: vec![],
            series,
        }
    }

    fn status(&mut self, event: &str, severity: Severity, detail: &str) {
        let (info, shadow) = (self.info.clone(), self.cfg().mode == Mode::Shadow);
        self.outbox
            .lock()
            .expect("outbox lock")
            .enqueue(now_unix(), |seq| {
                messages::status(&info, shadow, seq, event, severity, detail, BTreeMap::new())
            });
        self.notify.notify_one();
    }

    fn heartbeat(&mut self, now: i64) {
        let every = self.cfg().limits.heartbeat_email_every.as_secs();
        self.next_heartbeat = now + every as i64;
        if let Some(rss) = procfs::self_rss() {
            Stats::set(&self.stats.rss_bytes, rss);
        }
        let hb = HeartbeatPayload {
            uptime_s: (now - self.started).max(0) as u64,
            interval_s: every,
            open_incidents: self.incidents.active().len() as u32,
            stats: self.stats.snapshot(),
        };
        let (info, shadow) = (self.info.clone(), self.cfg().mode == Mode::Shadow);
        self.outbox
            .lock()
            .expect("outbox lock")
            .enqueue(now, |seq| messages::heartbeat(&info, shadow, seq, hb));
    }

    /// Report outbox drops at once, and dropped log lines at most hourly.
    fn report_drops(&mut self, now: i64) {
        let dropped = self.outbox.lock().expect("outbox lock").take_dropped();
        let info_n = dropped.get(&Severity::Info).copied().unwrap_or(0);
        let warn_n = dropped.get(&Severity::Warn).copied().unwrap_or(0);
        Stats::add(&self.stats.dropped_info, info_n);
        Stats::add(&self.stats.dropped_warn, warn_n);
        let lines = self
            .stats
            .lines_dropped
            .load(std::sync::atomic::Ordering::Relaxed);
        let new_lines = lines - self.last_lines_dropped.min(lines);
        let lines_due = new_lines > 0 && now >= self.next_drop_report;
        if info_n + warn_n == 0 && !lines_due {
            return;
        }
        let mut counts = BTreeMap::new();
        counts.insert("outbox_dropped_info".to_string(), info_n);
        counts.insert("outbox_dropped_warn".to_string(), warn_n);
        if lines_due {
            counts.insert("log_lines_dropped".to_string(), new_lines);
            self.last_lines_dropped = lines;
            self.next_drop_report = now + 3600;
        }
        let (info, shadow) = (self.info.clone(), self.cfg().mode == Mode::Shadow);
        self.outbox
            .lock()
            .expect("outbox lock")
            .enqueue(now, |seq| {
                messages::status(
                    &info,
                    shadow,
                    seq,
                    "dropped_data",
                    Severity::Warn,
                    "Sentinel dropped data to stay inside its limits.",
                    counts,
                )
            });
    }

    fn persist_incidents(&mut self) {
        let path = self.opts.state_dir.join("incidents.json");
        let tmp = path.with_extension("json.tmp");
        let res = serde_json::to_vec(self.incidents.book())
            .map_err(anyhow::Error::from)
            .and_then(|b| fs::write(&tmp, b).map_err(Into::into))
            .and_then(|_| fs::rename(&tmp, &path).map_err(Into::into));
        if let Err(e) = res {
            tracing::warn!(error = %e, "cannot persist incident state");
        }
    }

    async fn reload(&mut self) {
        tracing::info!("SIGHUP: reloading config");
        let loaded = match self.opts.source.load() {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "config rejected; keeping the current one");
                self.status(
                    "config_rejected",
                    Severity::Warn,
                    &format!(
                        "Reload rejected; keeping config {}.\n{e:#}",
                        self.info.config
                    ),
                );
                return;
            }
        };
        if loaded.sha256 == self.loaded.sha256 {
            tracing::info!("config unchanged");
            return;
        }
        // Re-read secrets too, so credential rotation needs only a reload.
        let secrets = match secrets::load(
            &secrets::dir(loaded.config.secrets_dir.as_deref()),
            loaded.config.transport.smtp.is_some(),
        ) {
            Ok(s) => s,
            Err(e) => {
                self.status(
                    "config_rejected",
                    Severity::Warn,
                    &format!("Reload rejected: secrets unusable.\n{e:#}"),
                );
                return;
            }
        };
        let info = agent_info(&loaded);
        let send = match send_config(&loaded, &secrets, info.clone()) {
            Ok(s) => s,
            Err(e) => {
                self.status(
                    "config_rejected",
                    Severity::Warn,
                    &format!("Reload rejected: transport invalid.\n{e:#}"),
                );
                return;
            }
        };
        if let Err(e) = self.opts.source.save_last_good(&self.opts.state_dir) {
            tracing::warn!(error = %e, "cannot save last good config");
        }
        let old = std::mem::replace(&mut self.loaded, loaded);
        self.info = info;
        self.secrets = secrets;
        let _ = self.send_cfg.send(Arc::new(send));
        let c = self.loaded.config.clone();
        if c.host != old.config.host {
            tracing::warn!(old = %old.config.host, new = %c.host, "host name changed");
        }
        self.rules.set_rules(c.rule_specs());
        match PatternDetector::new(c.pattern_specs()) {
            Ok(p) => self.patterns = p,
            Err(e) => tracing::error!(error = %e, "patterns rejected; keeping the previous ones"),
        }
        self.hardware = hardware(&c);
        self.incidents.timing = timing(&c);
        self.proc.set_mounts(c.sources.proc.mounts.clone());
        self.outbox.lock().expect("outbox lock").set_limits(
            c.limits.outbox_max.0,
            c.limits.outbox_max_age.as_secs() as i64,
        );
        *self.hb_url.lock().expect("hb url lock") = c.transport.fallback.heartbeat_url.clone();
        if let Some(w) = self.workers.take() {
            w.stop().await;
        }
        if let Err(e) = self.start_workers() {
            tracing::error!(error = %e, "cannot restart collectors and checks");
        }
        self.status(
            "config_change",
            Severity::Info,
            &format!(
                "Config changed from {} to {}.",
                old.sha256, self.info.config
            ),
        );
    }
}
