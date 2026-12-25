//! Filter-list files: downloading, caching on disk, and building the engine.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use metrrguard_engine::{Engine, EngineBuilder, ListStats};

use crate::config::{Config, ListConfig};

pub const USER_SOURCE: &str = "User rules";

const DEFAULT_USER_RULES: &str = "\
! MetrrGuard user rules. These win over every list.
! Saved changes apply within a few seconds.
!
! Block a domain and its subdomains:   ||example.com^
! Allow (unblock) a domain:             @@||example.com^
! Block only for one app:               ||example.com^$app=steam.exe
! Point a name at a LAN address:        ||nas.home^$dnsrewrite=192.168.1.20
";

/// File name in `lists_dir` for a list, derived from its name.
pub fn cache_file(cfg: &Config, list: &ListConfig) -> PathBuf {
    if let Some(p) = &list.path {
        return cfg.resolve(p);
    }
    let slug: String = list
        .name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    cfg.resolve(&cfg.lists_dir).join(format!("{slug}.txt"))
}

pub fn age(path: &Path) -> Option<Duration> {
    let m = std::fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now().duration_since(m).ok()
}

/// Ensure the user rules file exists so people can find and edit it.
pub fn ensure_user_rules(cfg: &Config) -> PathBuf {
    let p = cfg.resolve(&cfg.user_rules);
    if !p.exists() {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).ok();
        }
        std::fs::write(&p, DEFAULT_USER_RULES).ok();
    }
    p
}

pub struct BuildReport {
    pub lists: Vec<(String, ListStats)>,
    pub missing: Vec<String>,
}

/// Build an engine from whatever list files are on disk right now plus user rules.
pub fn build_engine(cfg: &Config) -> (Engine, BuildReport) {
    let mut b = EngineBuilder::new();
    let mut report = BuildReport {
        lists: Vec::new(),
        missing: Vec::new(),
    };
    for list in cfg.lists.iter().filter(|l| l.enabled) {
        let path = cache_file(cfg, list);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let id = b.add_source(list.name.clone(), false);
                let st = b.add_text(id, &text);
                report.lists.push((list.name.clone(), st));
            }
            Err(_) => report.missing.push(list.name.clone()),
        }
    }
    let user_path = cfg.resolve(&cfg.user_rules);
    if let Ok(text) = std::fs::read_to_string(&user_path) {
        let id = b.add_source(USER_SOURCE, true);
        let st = b.add_text(id, &text);
        report.lists.push((USER_SOURCE.to_string(), st));
    }
    (b.build(), report)
}

/// HTTP client for list downloads. Uses the system resolver, which is fine:
/// MetrrGuard is already answering by the time updates run.
pub fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .tls_backend_rustls()
        .gzip(true)
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("MetrrGuard/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// Result of an update run.
#[derive(Default)]
pub struct UpdateResult {
    pub changed: bool,
    /// List name -> error message, for lists that failed.
    pub errors: Vec<(String, String)>,
    /// Lists that were fetched or confirmed unchanged.
    pub ok: Vec<String>,
}

/// Download lists that are missing, or older than the update interval (or all if `force`).
pub async fn update_lists(cfg: &Config, client: &reqwest::Client, force: bool) -> UpdateResult {
    let max_age = Duration::from_secs(cfg.update_interval_hours.max(1) * 3600);
    let mut res = UpdateResult::default();
    for list in cfg.lists.iter().filter(|l| l.enabled) {
        let Some(url) = &list.url else { continue };
        let path = cache_file(cfg, list);
        let stale = force || age(&path).is_none_or(|a| a >= max_age);
        if !stale {
            continue;
        }
        match download(client, url, &path).await {
            Ok(DownloadResult::Updated(bytes)) => {
                tracing::info!("list {}: downloaded {} KB", list.name, bytes / 1024);
                res.changed = true;
                res.ok.push(list.name.clone());
            }
            Ok(DownloadResult::NotModified) => {
                tracing::info!("list {}: unchanged", list.name);
                res.ok.push(list.name.clone());
            }
            Err(e) => {
                tracing::warn!("list {}: download failed: {e:#}", list.name);
                res.errors.push((list.name.clone(), format!("{e:#}")));
            }
        }
    }
    res
}

enum DownloadResult {
    Updated(usize),
    NotModified,
}

async fn download(client: &reqwest::Client, url: &str, path: &Path) -> Result<DownloadResult> {
    let etag_path = path.with_extension("etag");
    let mut req = client.get(url);
    if path.exists() {
        if let Ok(etag) = std::fs::read_to_string(&etag_path) {
            req = req.header("if-none-match", etag.trim());
        }
    }
    let resp = req.send().await?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        touch(path);
        return Ok(DownloadResult::NotModified);
    }
    if !resp.status().is_success() {
        bail!("HTTP {}", resp.status());
    }
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = resp.bytes().await?;
    let text = String::from_utf8_lossy(&body);
    if !text.lines().take(200).any(|l| !l.trim().is_empty()) {
        bail!("empty list");
    }
    if let Some(d) = path.parent() {
        tokio::fs::create_dir_all(d).await.ok();
    }
    // Write to a temp file then rename, so a half-written list is never loaded.
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, text.as_bytes())
        .await
        .with_context(|| format!("writing {}", tmp.display()))?;
    tokio::fs::rename(&tmp, path).await?;
    match etag {
        Some(e) => {
            tokio::fs::write(&etag_path, e).await.ok();
        }
        None => {
            tokio::fs::remove_file(&etag_path).await.ok();
        }
    }
    Ok(DownloadResult::Updated(body.len()))
}

fn touch(path: &Path) {
    if let Ok(f) = std::fs::File::options().append(true).open(path) {
        f.set_modified(SystemTime::now()).ok();
    }
}
