//! The agent's main loop: one current-thread runtime, a fixed pipeline.
//!
//! collect → parse → redact (in the collector) → metrics → detect → incidents
//! → outbox → sender. The loop owns all mutable state; collectors talk to it
//! over a bounded channel and the sender shares only the outbox.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use sentinel_proto::{AgentInfo, HeartbeatPayload, MessageType, Severity};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;

use crate::collect::changes::{in_deploy_window, ChangeWatcher};
use crate::collect::files::FileTailer;
use crate::collect::hardware::HardwareCollector;
use crate::collect::journald::Journald;
use crate::collect::procfs::{self, ProcCollector};
use crate::collect::systemd::SystemdCollector;
use crate::collect::{Gauges, Intake};
use crate::config::{ConfigSource, LoadedConfig, Mode};
use crate::event::Event;
use crate::incident::{Book, EmitKind, Incident};
use crate::outbox::Outbox;
use crate::pipeline::Pipeline;
use crate::redact::Redactor;
use crate::secrets::{self, Secrets};
use crate::stats::Stats;
use crate::transport::{spawn_heartbeat_pinger, SendConfig, Sender};
use crate::{messages, now_unix, VERSION};

const TICK: Duration = Duration::from_secs(10);
const SAVE_EVERY: i64 = 600;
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
    pipe: Pipeline,
    changes: Option<ChangeWatcher>,
    last_changes: i64,
    last_save: i64,
    proc: ProcCollector,
    last_proc: i64,
    hardware: HardwareCollector,
    last_hw: i64,
    last_tick: i64,
    started: i64,
    next_heartbeat: i64,
    last_lines_dropped: u64,
    next_drop_report: i64,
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

fn change_watcher(c: &crate::config::Config, state_dir: &Path) -> Option<ChangeWatcher> {
    (!c.changes.is_empty())
        .then(|| ChangeWatcher::new(c.changes.clone(), state_dir.join("changes.json")))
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
    let mut pipe = Pipeline::new(&cfg, load_book(&book_path), now)?;
    pipe.load(&opts.state_dir, now);
    let mut agent = Agent {
        pipe,
        changes: change_watcher(&cfg, &opts.state_dir),
        last_changes: 0,
        last_save: now,
        proc: ProcCollector::new(cfg.sources.proc.mounts.clone()),
        last_proc: 0,
        hardware: hardware(&cfg),
        last_hw: 0,
        gauges: Gauges::default(),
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
    agent.save_learned();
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
        let ts = ev
            .ts
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        // Journal timestamps can lag; never let one land before the last tick.
        self.pipe
            .on_event(&ev, ts.clamp(self.last_tick - 60, now_unix()));
    }

    fn tick(&mut self) {
        let started = Instant::now();
        let now = now_unix();
        self.last_tick = now;
        self.stats
            .last_tick
            .store(now, std::sync::atomic::Ordering::Relaxed);

        self.pipe.record_rates(now);
        if now - self.last_proc >= self.cfg().sources.proc.every.as_secs() as i64 {
            self.proc.collect(&mut self.pipe.metrics, now);
            self.last_proc = now;
        }
        if self.cfg().sources.hardware.enabled && now - self.last_hw >= HARDWARE_EVERY {
            self.hardware.collect(&mut self.pipe.metrics, now);
            self.last_hw = now;
        }
        self.gauges.flush(&mut self.pipe.metrics, now);
        self.poll_changes(now);

        for emit in self.pipe.detect(now) {
            self.send_incident(emit.kind, &emit.incident, now);
        }
        if self.pipe.incidents.take_changed() {
            self.persist_incidents();
        }
        if now - self.last_save >= SAVE_EVERY {
            self.last_save = now;
            self.save_learned();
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
        Stats::set(&self.stats.series, self.pipe.metrics.len() as u64);
        Stats::set(&self.stats.series_dropped, self.pipe.metrics.dropped_series);
        Stats::set(
            &self.stats.templates,
            self.pipe.templates.miner.len() as u64,
        );
        Stats::set(
            &self.stats.baseline_series,
            self.pipe.baselines.tracked() as u64,
        );
        Stats::set(
            &self.stats.detector_us,
            started.elapsed().as_micros() as u64,
        );
        self.notify.notify_one();
    }

    fn poll_changes(&mut self, now: i64) {
        let every = self.cfg().changes.every.as_secs() as i64;
        let window = self.cfg().limits.deploy_window_file.clone();
        let Some(w) = self.changes.as_mut() else {
            return;
        };
        if now - self.last_changes < every {
            return;
        }
        self.last_changes = now;
        let found = w.poll(now, in_deploy_window(window.as_deref(), now));
        self.pipe.note_changes(found);
    }

    fn save_learned(&self) {
        if let Err(e) = self.pipe.save(&self.opts.state_dir) {
            tracing::warn!(error = %e, "cannot persist templates and baselines");
        }
    }

    fn send_incident(&mut self, kind: EmitKind, inc: &Incident, now: i64) {
        let payload = self.pipe.incident_payload(inc, now);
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
            self.pipe.incidents.set_root_message_id(&inc.id, msg_id);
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
            open_incidents: self.pipe.incidents.active().len() as u32,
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
        let res = serde_json::to_vec(self.pipe.incidents.book())
            .map_err(anyhow::Error::from)
            .and_then(|b| crate::pipeline::write_atomic(&path, &b).map_err(Into::into));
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
        if let Err(e) = self.pipe.reconfigure(&c) {
            tracing::error!(error = %e, "detectors rejected; keeping the previous ones");
        }
        match (&mut self.changes, c.changes.is_empty()) {
            (Some(w), false) => w.set_config(c.changes.clone()),
            _ => self.changes = change_watcher(&c, &self.opts.state_dir),
        }
        self.hardware = hardware(&c);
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
