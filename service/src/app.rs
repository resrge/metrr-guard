//! Everything that runs while MetrrGuard is on: resolver, listeners, control API,
//! list updates, rule reloads, system DNS management and log pruning.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use metrrguard_engine::{Engine, ListStats};
use parking_lot::{Mutex, RwLock};
use tokio::sync::mpsc;

use crate::config::Config;
use crate::lists;
use crate::netcfg::NetManager;
use crate::procmap::{self, ProcMap};
use crate::querylog::{now_ms, QueryLog};
use crate::resolver::Resolver;

pub struct RunOptions {
    /// Running as the Windows service (manages system DNS, app detection).
    pub service_mode: bool,
    /// Print each lookup to the console.
    pub echo: bool,
    /// Manage system DNS even outside service mode (console testing on Windows).
    pub force_manage_dns: bool,
}

#[derive(Debug, Clone)]
pub struct ListLoad {
    pub name: String,
    pub stats: ListStats,
}

#[derive(Debug, Clone, Default)]
pub struct BuildInfo {
    pub built_at: i64,
    pub domains: usize,
    pub regex: usize,
    pub lists: Vec<ListLoad>,
    pub missing: Vec<String>,
}

pub struct App {
    pub cfg: RwLock<Config>,
    pub resolver: Arc<Resolver>,
    pub log: Arc<QueryLog>,
    pub net: Arc<NetManager>,
    /// System DNS management is possible in this mode (service on Windows).
    pub can_manage_dns: bool,
    pub build: Mutex<BuildInfo>,
    pub list_errors: Mutex<HashMap<String, String>>,
    pub list_checked: Mutex<HashMap<String, i64>>,
    pub updating: AtomicBool,
    pub started: i64,
    pub service_mode: bool,
    pub token: String,
    rebuild_tx: mpsc::UnboundedSender<()>,
    update_tx: mpsc::UnboundedSender<bool>,
    net_tx: mpsc::UnboundedSender<()>,
}

impl App {
    /// Ask for the engine to be rebuilt from disk (debounced).
    pub fn request_rebuild(&self) {
        let _ = self.rebuild_tx.send(());
    }

    /// Ask for lists to be downloaded now (`force` = even if fresh).
    pub fn request_update(&self, force: bool) {
        let _ = self.update_tx.send(force);
    }

    /// Re-check system DNS management right away (after a setting change).
    pub fn request_net_check(&self) {
        let _ = self.net_tx.send(());
    }

    pub fn user_rules_path(&self) -> PathBuf {
        let cfg = self.cfg.read();
        cfg.resolve(&cfg.user_rules)
    }

    /// Change the config, save it, and return the new copy.
    pub fn update_config(&self, f: impl FnOnce(&mut Config)) -> Result<Config> {
        let mut cfg = self.cfg.write();
        let mut next = cfg.clone();
        f(&mut next);
        next.validate()?;
        next.save()?;
        *cfg = next.clone();
        Ok(next)
    }
}

fn new_token() -> String {
    let mut b = [0u8; 24];
    if getrandom::fill(&mut b).is_err() {
        // Extremely unlikely; fall back to time-based bytes.
        let t = now_ms().to_le_bytes();
        b[..8].copy_from_slice(&t);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn write_token(data_dir: &std::path::Path, token: &str) -> Result<()> {
    std::fs::create_dir_all(data_dir)?;
    std::fs::write(data_dir.join("api.token"), token)?;
    Ok(())
}

fn build_info(report: lists::BuildReport, engine: &Engine) -> BuildInfo {
    let s = engine.stats();
    BuildInfo {
        built_at: now_ms(),
        domains: s.domains,
        regex: s.regex,
        lists: report
            .lists
            .into_iter()
            .map(|(name, stats)| ListLoad { name, stats })
            .collect(),
        missing: report.missing,
    }
}

async fn build(cfg: Config) -> (Engine, BuildInfo) {
    let (engine, report) = tokio::task::spawn_blocking(move || lists::build_engine(&cfg))
        .await
        .expect("engine build panicked");
    for (name, st) in &report.lists {
        tracing::info!("{name}: {} rules ({} browser-only skipped)", st.rules, st.unsupported);
    }
    let info = build_info(report, &engine);
    tracing::info!("filter ready: {} domains, {} regex rules", info.domains, info.regex);
    (engine, info)
}

/// Run until `shutdown` resolves. If it resolves to `true`, system DNS is
/// restored on the way out (service stopped); `false` leaves it pointed at
/// MetrrGuard (Windows shutting down: the service starts again at boot, and
/// dns-state.json still allows a restore).
pub async fn run(cfg: Config, opts: RunOptions, shutdown: impl Future<Output = bool>) -> Result<()> {
    tracing::info!("MetrrGuard DNS {} starting", env!("CARGO_PKG_VERSION"));
    let data_dir = cfg.base_dir.clone();
    let user_rules = lists::ensure_user_rules(&cfg);

    let log = QueryLog::open(&data_dir.join("querylog.db"), cfg.log_queries)?;
    let procmap = ProcMap::new();
    if opts.service_mode || opts.force_manage_dns {
        procmap::start(procmap.clone());
    }

    let (engine, info) = build(cfg.clone()).await;
    let resolver = Resolver::new(&cfg, engine, log.clone(), procmap, opts.echo)?;
    let bound = crate::server::start(&cfg.listen, resolver.clone()).await?;

    let token = new_token();
    write_token(&data_dir, &token)?;

    let (rebuild_tx, rebuild_rx) = mpsc::unbounded_channel();
    let (update_tx, update_rx) = mpsc::unbounded_channel();
    let (net_tx, net_rx) = mpsc::unbounded_channel();
    let can_manage_dns = cfg!(windows) && (opts.service_mode || opts.force_manage_dns);
    let net = Arc::new(NetManager::new(
        data_dir.join("dns-state.json"),
        cfg.dns_exclude_adapters.clone(),
        &bound,
    ));

    let app = Arc::new(App {
        cfg: RwLock::new(cfg.clone()),
        resolver: resolver.clone(),
        log,
        net,
        can_manage_dns,
        build: Mutex::new(info),
        list_errors: Mutex::new(HashMap::new()),
        list_checked: Mutex::new(HashMap::new()),
        updating: AtomicBool::new(false),
        started: now_ms(),
        service_mode: opts.service_mode,
        token,
        rebuild_tx,
        update_tx,
        net_tx,
    });

    crate::api::start(app.clone(), cfg.api_listen).await?;

    tokio::spawn(rebuild_worker(app.clone(), rebuild_rx));
    tokio::spawn(list_updater(app.clone(), update_rx));
    tokio::spawn(user_rules_watcher(app.clone(), user_rules));
    tokio::spawn(net_worker(app.clone(), net_rx));
    tokio::spawn(housekeeping(app.clone()));

    let restore = shutdown.await;
    tracing::info!("stopping");
    if app.can_manage_dns && restore {
        let net = app.net.clone();
        match tokio::task::spawn_blocking(move || net.restore()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!("restoring system DNS failed: {e:#}"),
            Err(e) => tracing::error!("restoring system DNS panicked: {e}"),
        }
    }
    let _ = std::fs::remove_file(data_dir.join("api.token"));
    Ok(())
}

async fn rebuild_worker(app: Arc<App>, mut rx: mpsc::UnboundedReceiver<()>) {
    while rx.recv().await.is_some() {
        // Debounce: a burst of changes becomes one rebuild.
        tokio::time::sleep(Duration::from_millis(300)).await;
        while rx.try_recv().is_ok() {}
        let cfg = app.cfg.read().clone();
        let (engine, info) = build(cfg).await;
        app.resolver.set_engine(engine);
        *app.build.lock() = info;
    }
}

async fn list_updater(app: Arc<App>, mut rx: mpsc::UnboundedReceiver<bool>) {
    let client = match lists::http_client() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("list updates disabled: {e:#}");
            return;
        }
    };
    // First run: lists download right after the resolver is answering.
    let mut force = false;
    loop {
        app.updating.store(true, Ordering::Relaxed);
        let cfg = app.cfg.read().clone();
        let res = lists::update_lists(&cfg, &client, force).await;
        {
            let mut errs = app.list_errors.lock();
            let mut checked = app.list_checked.lock();
            for name in &res.ok {
                errs.remove(name);
                checked.insert(name.clone(), now_ms());
            }
            for (name, e) in &res.errors {
                errs.insert(name.clone(), e.clone());
            }
        }
        if res.changed || force {
            app.request_rebuild();
        }
        app.updating.store(false, Ordering::Relaxed);

        // Wait for an hour, or for someone to ask for an update.
        force = match tokio::time::timeout(Duration::from_secs(3600), rx.recv()).await {
            Ok(Some(f)) => f,
            Ok(None) => return,
            Err(_) => false,
        };
        while let Ok(f) = rx.try_recv() {
            force |= f;
        }
    }
}

async fn user_rules_watcher(app: Arc<App>, path: PathBuf) {
    let modified = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let mut last: Option<SystemTime> = modified(&path);
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let now = modified(&path);
        if now != last {
            last = now;
            tracing::info!("user rules changed, reloading");
            app.request_rebuild();
        }
    }
}

/// Keeps adapters pointed at MetrrGuard while management is on.
async fn net_worker(app: Arc<App>, mut rx: mpsc::UnboundedReceiver<()>) {
    let mut managing = false;
    loop {
        let want = app.can_manage_dns && app.cfg.read().manage_system_dns;
        let net = app.net.clone();
        if want {
            let r = tokio::task::spawn_blocking(move || net.apply()).await;
            match r {
                Ok(Ok(())) => {
                    managing = true;
                    app.net.set_error(None);
                }
                Ok(Err(e)) => {
                    tracing::warn!("system DNS: {e:#}");
                    app.net.set_error(Some(format!("{e:#}")));
                }
                Err(e) => tracing::error!("system DNS task: {e}"),
            }
        } else {
            if managing {
                let n = net.clone();
                match tokio::task::spawn_blocking(move || n.restore()).await {
                    Ok(Ok(())) => managing = false,
                    Ok(Err(e)) => app.net.set_error(Some(format!("{e:#}"))),
                    Err(e) => tracing::error!("system DNS task: {e}"),
                }
            }
            let _ = tokio::task::spawn_blocking(move || net.observe()).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await;
    }
}

async fn housekeeping(app: Arc<App>) {
    loop {
        let days = app.cfg.read().log_retention_days;
        match app.log.prune(days) {
            Ok(n) if n > 0 => tracing::info!("query log: removed {n} old entries"),
            Ok(_) => {}
            Err(e) => tracing::warn!("query log prune: {e:#}"),
        }
        // Forget DNS-over-HTTPS sightings older than a day.
        let cutoff = now_ms() - 86_400_000;
        app.resolver.doh_seen.lock().retain(|_, v| v.last_seen >= cutoff);
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}
