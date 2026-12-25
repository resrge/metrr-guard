#![cfg_attr(not(windows), allow(dead_code))]
//! MetrrGuard DNS: local filtering resolver and Windows service.
//!
//!     metrrguard-dns run                 run in this console (Ctrl+C to stop)
//!     metrrguard-dns install [--start]   register the Windows service (admin)
//!     metrrguard-dns uninstall           stop + remove the service, restore DNS (admin)
//!     metrrguard-dns start | stop        start or stop the service (admin)
//!     metrrguard-dns restore-dns         put network adapters back the way they were (admin)
//!     metrrguard-dns check <domain>      show what the rules decide for a domain
//!     metrrguard-dns update              download all enabled lists now
//!     metrrguard-dns service             (used by Windows to start the service)

mod api;
mod app;
mod config;
mod lists;
mod netcfg;
mod procmap;
mod querylog;
mod resolver;
mod server;
mod upstream;
mod winservice;
mod winutil;

use std::path::PathBuf;

use anyhow::Result;
use metrrguard_engine::Verdict;
use clap::{Parser, Subcommand};

use crate::config::Config;

#[derive(Parser)]
#[command(name = "metrrguard-dns", version, about = "MetrrGuard DNS filter")]
struct Cli {
    /// Config file (default: metrrguard.toml in the data folder)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run in this console (Ctrl+C to stop)
    Run {
        /// Don't print every lookup
        #[arg(long)]
        quiet: bool,
        /// Also point Windows network adapters at MetrrGuard while running (admin)
        #[arg(long)]
        manage_dns: bool,
    },
    /// Register the Windows service (run as administrator)
    Install {
        /// Start it right away
        #[arg(long)]
        start: bool,
    },
    /// Stop and remove the Windows service, restoring DNS settings
    Uninstall,
    /// Start the Windows service
    Start,
    /// Stop the Windows service (restores DNS settings)
    Stop,
    /// Print the service state
    Status,
    /// Put network adapters' DNS back the way it was before MetrrGuard
    RestoreDns,
    /// Show what the current lists and rules decide for a domain
    Check {
        domain: String,
        /// Pretend the lookup came from this program, e.g. steam.exe
        #[arg(long)]
        app: Option<String>,
    },
    /// Download every enabled list now
    Update,
    /// Used by Windows to run the service
    #[command(hide = true)]
    Service,
    /// Print the data folder path
    DataDir,
}

/// `%ProgramData%\MetrrGuard` on Windows; next to the program elsewhere.
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("MetrrGuard")
    }
    #[cfg(not(windows))]
    {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

pub fn load_config(path: Option<PathBuf>) -> Result<Config> {
    let p = path.unwrap_or_else(|| data_dir().join("metrrguard.toml"));
    Config::load_or_create(&p)
}

fn init_logging(to_file: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("METRRGUARD_LOG").unwrap_or_else(|_| "info".into());
    if to_file {
        let dir = data_dir().join("logs");
        std::fs::create_dir_all(&dir).ok();
        let appender = tracing_appender::rolling::Builder::new()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix("service")
            .filename_suffix("log")
            .max_log_files(7)
            .build(&dir);
        if let Ok(w) = appender {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_target(false)
                .with_writer(w)
                .init();
            return;
        }
    }
    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).init();
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let cmd = cli.command.unwrap_or(Cmd::Run {
        quiet: false,
        manage_dns: false,
    });
    init_logging(matches!(cmd, Cmd::Service));
    // ring builds with plain MSVC on Windows (aws-lc-rs needs extra tooling).
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider().install_default().ok();

    match cmd {
        Cmd::Service => service(),
        Cmd::Install { start } => service_cmd(|| winservice_install(start)),
        Cmd::Uninstall => service_cmd(winservice_uninstall),
        Cmd::Start => service_cmd(winservice_start),
        Cmd::Stop => service_cmd(winservice_stop),
        Cmd::Status => {
            println!("{}", service_state());
            Ok(())
        }
        Cmd::RestoreDns => {
            let path = data_dir().join("dns-state.json");
            netcfg::restore_from(&path)?;
            println!("Network DNS settings restored.");
            Ok(())
        }
        Cmd::DataDir => {
            println!("{}", data_dir().display());
            Ok(())
        }
        Cmd::Run { quiet, manage_dns } => {
            let cfg = load_config(cli.config)?;
            runtime()?.block_on(async move {
                let opts = app::RunOptions {
                    service_mode: false,
                    echo: !quiet,
                    force_manage_dns: manage_dns,
                };
                app::run(cfg, opts, async {
                    let _ = tokio::signal::ctrl_c().await;
                    true
                })
                .await
            })
        }
        Cmd::Check { domain, app } => {
            let cfg = load_config(cli.config)?;
            runtime()?.block_on(check(cfg, domain, app))
        }
        Cmd::Update => {
            let cfg = load_config(cli.config)?;
            runtime()?.block_on(async move {
                let client = lists::http_client()?;
                let r = lists::update_lists(&cfg, &client, true).await;
                for (name, e) in &r.errors {
                    eprintln!("{name}: {e}");
                }
                Ok(())
            })
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

fn service_cmd(f: impl FnOnce() -> Result<()>) -> Result<()> {
    if !cfg!(windows) {
        anyhow::bail!("the Windows service commands only work on Windows");
    }
    f()
}

#[cfg(windows)]
fn service() -> Result<()> {
    winservice::run_dispatcher()
}
#[cfg(windows)]
fn winservice_install(start: bool) -> Result<()> {
    // Make sure the data folder and default config exist before the service starts.
    let cfg = load_config(None)?;
    lists::ensure_user_rules(&cfg);
    winservice::install(start)
}
#[cfg(windows)]
fn winservice_uninstall() -> Result<()> {
    winservice::uninstall()?;
    // Belt and braces: if the service couldn't restore DNS, do it here.
    netcfg::restore_from(&data_dir().join("dns-state.json"))
}
#[cfg(windows)]
fn winservice_start() -> Result<()> {
    winservice::start()
}
#[cfg(windows)]
fn winservice_stop() -> Result<()> {
    winservice::stop()
}
#[cfg(windows)]
fn service_state() -> String {
    winservice::state()
}

#[cfg(not(windows))]
fn service() -> Result<()> {
    anyhow::bail!("the Windows service only runs on Windows")
}
#[cfg(not(windows))]
fn winservice_install(_start: bool) -> Result<()> {
    unreachable!()
}
#[cfg(not(windows))]
fn winservice_uninstall() -> Result<()> {
    unreachable!()
}
#[cfg(not(windows))]
fn winservice_start() -> Result<()> {
    unreachable!()
}
#[cfg(not(windows))]
fn winservice_stop() -> Result<()> {
    unreachable!()
}
#[cfg(not(windows))]
fn service_state() -> String {
    "not-available".into()
}

async fn check(cfg: Config, domain: String, app: Option<String>) -> Result<()> {
    let client = lists::http_client()?;
    lists::update_lists(&cfg, &client, false).await;
    lists::ensure_user_rules(&cfg);
    let c = cfg.clone();
    let (engine, _) = tokio::task::spawn_blocking(move || lists::build_engine(&c)).await?;
    let d = engine.check(&domain, app.as_deref());
    let verdict = match &d.verdict {
        Verdict::Pass => "ALLOWED (no rule matched)".to_string(),
        Verdict::Allow => "ALLOWED (exception rule)".to_string(),
        Verdict::Block => "BLOCKED".to_string(),
        Verdict::Rewrite(ips) => format!(
            "REWRITTEN to {}",
            ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
        ),
    };
    println!("{domain}: {verdict}");
    if let (Some(src), Some(m)) = (d.source, &d.matched) {
        let allow = d.verdict == Verdict::Allow;
        let scope = if d.app_rule { " (app rule)" } else { "" };
        println!("  rule:   {}{scope}", m.display_rule(allow));
        println!("  source: {src}");
    }
    Ok(())
}
