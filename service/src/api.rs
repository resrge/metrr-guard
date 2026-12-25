//! Control API for the MetrrGuard app. HTTP on 127.0.0.1 only, with a token the
//! service writes to `api.token` in its data folder each time it starts.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::stream::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt as _;

use crate::app::App;
use crate::config::{BlockResponse, ListConfig, UpstreamConfig};
use crate::lists;
use crate::querylog::{now_ms, LogFilter};
use crate::resolver::Settings;
use crate::upstream::UpstreamPool;

type AppState = Arc<App>;

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

type ApiResult<T> = Result<T, ApiError>;

pub async fn start(app: Arc<App>, addr: SocketAddr) -> anyhow::Result<()> {
    if !addr.ip().is_loopback() {
        anyhow::bail!("api_listen must be a loopback address");
    }
    let router = Router::new()
        .route("/api/status", get(status))
        .route("/api/stats", get(stats))
        .route("/api/log", get(log))
        .route("/api/log/clear", post(log_clear))
        .route("/api/live", get(live))
        .route("/api/protection", post(protection))
        .route("/api/lists", get(lists_get).post(lists_add))
        .route("/api/lists/update", post(lists_update))
        .route("/api/lists/{index}", put(lists_edit).delete(lists_delete))
        .route("/api/rules", get(rules_get).put(rules_put))
        .route("/api/rules/quick", post(rules_quick))
        .route("/api/check", get(check))
        .route("/api/settings", get(settings_get).put(settings_put))
        .route("/api/cache/clear", post(cache_clear))
        .layer(middleware::from_fn_with_state(app.clone(), auth))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("control API on http://{addr}");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router).await {
            tracing::error!("control API stopped: {e}");
        }
    });
    Ok(())
}

/// Requests must carry the token as `Authorization: Bearer <token>` or `?token=`.
/// Browsers' cross-site requests are refused by checking Origin as well.
async fn auth(State(app): State<AppState>, req: Request, next: Next) -> Response {
    let header_ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| t == app.token);
    let query_ok = req
        .uri()
        .query()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("token=")))
        .is_some_and(|t| t == app.token);
    let origin_ok = match req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(o) => o == "null" || o.starts_with("file://") || o.starts_with("app://"),
    };
    if (header_ok || query_ok) && origin_ok {
        next.run(req).await
    } else {
        ApiError(StatusCode::UNAUTHORIZED, "missing or wrong token".into()).into_response()
    }
}

// ---------- status & stats ----------

async fn status(State(app): State<AppState>) -> Json<serde_json::Value> {
    let r = &app.resolver;
    let cfg = app.cfg.read().clone();
    let b = app.build.lock().clone();
    let net = app.net.status.lock().clone();
    let paused_until = r.protection.paused_until.load(Ordering::Relaxed);
    let doh: Vec<_> = r.doh_seen.lock().values().cloned().collect();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "service_mode": app.service_mode,
        "started": app.started,
        "now": now_ms(),
        "protection": {
            "enabled": r.protection.enabled.load(Ordering::Relaxed),
            "paused_until": if paused_until > now_ms() { paused_until } else { 0 },
            "filtering": r.protection.filtering(),
        },
        "counters": {
            "queries": r.counters.queries.load(Ordering::Relaxed),
            "blocked": r.counters.blocked.load(Ordering::Relaxed),
            "cached": r.counters.cached.load(Ordering::Relaxed),
            "failed": r.counters.failed.load(Ordering::Relaxed),
        },
        "filter": {
            "domains": b.domains,
            "regex": b.regex,
            "built_at": b.built_at,
            "lists_loaded": b.lists.iter().filter(|l| l.name != lists::USER_SOURCE).count(),
            "lists_missing": b.missing,
            "updating": app.updating.load(Ordering::Relaxed),
        },
        "system_dns": {
            "available": app.can_manage_dns,
            "enabled": cfg.manage_system_dns,
            "managing": net.managing,
            "managed": net.managed,
            "skipped": net.skipped,
            "vpn": net.vpn,
            "error": net.error,
        },
        "app_detection": r.procmap.active.load(Ordering::Relaxed),
        "doh_bypass": doh,
        "listen": cfg.listen,
        "upstreams": cfg.upstreams.iter().map(|u| &u.name).collect::<Vec<_>>(),
        "logging": cfg.log_queries,
    }))
}

#[derive(Deserialize)]
struct StatsQuery {
    hours: Option<i64>,
    top: Option<usize>,
}

async fn stats(State(app): State<AppState>, Query(q): Query<StatsQuery>) -> ApiResult<impl IntoResponse> {
    let hours = q.hours.unwrap_or(24).clamp(1, 24 * 90);
    let since = now_ms() - hours * 3_600_000;
    let log = app.log.clone();
    let top = q.top.unwrap_or(10);
    let s = tokio::task::spawn_blocking(move || log.stats(since, top))
        .await
        .map_err(|e| bad(e.to_string()))??;
    Ok(Json(s))
}

async fn log(State(app): State<AppState>, Query(f): Query<LogFilter>) -> ApiResult<impl IntoResponse> {
    let log = app.log.clone();
    let rows = tokio::task::spawn_blocking(move || log.recent(&f))
        .await
        .map_err(|e| bad(e.to_string()))??;
    Ok(Json(rows))
}

async fn log_clear(State(app): State<AppState>) -> ApiResult<impl IntoResponse> {
    let n = app.log.clear()?;
    Ok(Json(json!({ "removed": n })))
}

async fn live(State(app): State<AppState>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = app.log.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|ev| {
        let ev = ev.ok()?;
        Event::default().json_data(&ev).ok().map(Ok)
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

// ---------- protection ----------

#[derive(Deserialize)]
struct ProtectionReq {
    enabled: Option<bool>,
    /// Pause filtering for this many minutes; 0 resumes.
    pause_minutes: Option<i64>,
}

async fn protection(State(app): State<AppState>, Json(req): Json<ProtectionReq>) -> ApiResult<impl IntoResponse> {
    let p = &app.resolver.protection;
    if let Some(m) = req.pause_minutes {
        let until = if m > 0 { now_ms() + m.min(24 * 60) * 60_000 } else { 0 };
        p.paused_until.store(until, Ordering::Relaxed);
    }
    if let Some(en) = req.enabled {
        p.enabled.store(en, Ordering::Relaxed);
        if en {
            p.paused_until.store(0, Ordering::Relaxed);
        }
        app.update_config(|c| c.protection_enabled = en)?;
    }
    app.resolver.clear_cache();
    Ok(Json(json!({
        "enabled": p.enabled.load(Ordering::Relaxed),
        "paused_until": p.paused_until.load(Ordering::Relaxed),
        "filtering": p.filtering(),
    })))
}

// ---------- lists ----------

#[derive(Serialize)]
struct ListInfo {
    index: usize,
    name: String,
    url: Option<String>,
    path: Option<String>,
    enabled: bool,
    rules: Option<usize>,
    unsupported: Option<usize>,
    size: Option<u64>,
    /// When the file on disk last changed (unix ms).
    updated: Option<i64>,
    /// When MetrrGuard last checked it for updates (unix ms).
    checked: Option<i64>,
    error: Option<String>,
}

async fn lists_get(State(app): State<AppState>) -> Json<serde_json::Value> {
    let cfg = app.cfg.read().clone();
    let b = app.build.lock().clone();
    let errs = app.list_errors.lock().clone();
    let checked = app.list_checked.lock().clone();
    let items: Vec<ListInfo> = cfg
        .lists
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let path = lists::cache_file(&cfg, l);
            let meta = std::fs::metadata(&path).ok();
            let loaded = b.lists.iter().find(|x| x.name == l.name);
            ListInfo {
                index: i,
                name: l.name.clone(),
                url: l.url.clone(),
                path: l.path.as_ref().map(|p| p.display().to_string()),
                enabled: l.enabled,
                rules: loaded.map(|x| x.stats.rules),
                unsupported: loaded.map(|x| x.stats.unsupported),
                size: meta.as_ref().map(|m| m.len()),
                updated: meta
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64),
                checked: checked.get(&l.name).copied(),
                error: errs.get(&l.name).cloned(),
            }
        })
        .collect();
    Json(json!({
        "lists": items,
        "updating": app.updating.load(Ordering::Relaxed),
        "update_interval_hours": cfg.update_interval_hours,
    }))
}

#[derive(Deserialize)]
struct NewList {
    name: String,
    url: String,
}

async fn lists_add(State(app): State<AppState>, Json(n): Json<NewList>) -> ApiResult<impl IntoResponse> {
    let name = n.name.trim().to_string();
    let url = n.url.trim().to_string();
    if name.is_empty() || url.is_empty() {
        return Err(bad("name and url are required"));
    }
    app.update_config(|c| {
        if let Some(l) = c.lists.iter_mut().find(|l| l.url.as_deref() == Some(url.as_str())) {
            l.enabled = true;
        } else {
            c.lists.push(ListConfig {
                name: unique_name(&c.lists, &name),
                url: Some(url.clone()),
                path: None,
                enabled: true,
            });
        }
    })?;
    app.request_update(false);
    Ok(Json(json!({ "ok": true })))
}

fn unique_name(lists: &[ListConfig], name: &str) -> String {
    let mut n = name.to_string();
    let mut i = 2;
    while lists.iter().any(|l| l.name == n) {
        n = format!("{name} ({i})");
        i += 1;
    }
    n
}

#[derive(Deserialize)]
struct EditList {
    enabled: Option<bool>,
    name: Option<String>,
}

async fn lists_edit(
    State(app): State<AppState>,
    Path(index): Path<usize>,
    Json(e): Json<EditList>,
) -> ApiResult<impl IntoResponse> {
    let mut found = false;
    app.update_config(|c| {
        if let Some(l) = c.lists.get_mut(index) {
            found = true;
            if let Some(en) = e.enabled {
                l.enabled = en;
            }
            if let Some(n) = e.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
                l.name = n.to_string();
            }
        }
    })?;
    if !found {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such list".into()));
    }
    // A newly enabled list may need downloading; otherwise just rebuild.
    app.request_update(false);
    app.request_rebuild();
    Ok(Json(json!({ "ok": true })))
}

async fn lists_delete(State(app): State<AppState>, Path(index): Path<usize>) -> ApiResult<impl IntoResponse> {
    let mut removed: Option<ListConfig> = None;
    let cfg = app.update_config(|c| {
        if index < c.lists.len() {
            removed = Some(c.lists.remove(index));
        }
    })?;
    let Some(l) = removed else {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such list".into()));
    };
    if l.url.is_some() {
        let p = lists::cache_file(&cfg, &l);
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("etag"));
    }
    app.request_rebuild();
    Ok(Json(json!({ "ok": true })))
}

async fn lists_update(State(app): State<AppState>) -> Json<serde_json::Value> {
    app.request_update(true);
    Json(json!({ "ok": true }))
}

// ---------- rules ----------

async fn rules_get(State(app): State<AppState>) -> Json<serde_json::Value> {
    let path = app.user_rules_path();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    Json(json!({ "text": text, "path": path.display().to_string() }))
}

#[derive(Deserialize)]
struct RulesText {
    text: String,
}

async fn rules_put(State(app): State<AppState>, Json(r): Json<RulesText>) -> ApiResult<impl IntoResponse> {
    let path = app.user_rules_path();
    let mut text = r.text.replace("\r\n", "\n");
    if !text.ends_with('\n') {
        text.push('\n');
    }
    // Count what the engine will accept so the editor can show problems.
    let mut problems = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if let metrrguard_engine::Parsed::Skip(metrrguard_engine::Skip::Unsupported) = metrrguard_engine::parse_line(line) {
            problems.push(json!({ "line": i + 1, "text": line }));
        }
    }
    std::fs::write(&path, text).map_err(|e| bad(e.to_string()))?;
    app.request_rebuild();
    Ok(Json(json!({ "ok": true, "unsupported": problems })))
}

#[derive(Deserialize)]
struct QuickRule {
    domain: String,
    /// "block", "allow" or "remove"
    action: String,
}

/// One-click allow/block from the query log. Replaces any earlier quick rule
/// for the same domain so clicking twice doesn't pile up lines.
async fn rules_quick(State(app): State<AppState>, Json(q): Json<QuickRule>) -> ApiResult<impl IntoResponse> {
    let domain = metrrguard_engine::normalize(q.domain.trim()).to_string();
    if !metrrguard_engine::rule::is_domain(&domain) {
        return Err(bad("not a valid domain"));
    }
    let block = format!("||{domain}^");
    let allow = format!("@@||{domain}^");
    let new_line = match q.action.as_str() {
        "block" => Some(block.clone()),
        "allow" => Some(allow.clone()),
        "remove" => None,
        _ => return Err(bad("action must be block, allow or remove")),
    };
    let path = app.user_rules_path();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            t != block && t != allow
        })
        .map(str::to_string)
        .collect();
    if let Some(l) = new_line {
        lines.push(l);
    }
    let mut out = lines.join("\n");
    out.push('\n');
    std::fs::write(&path, out).map_err(|e| bad(e.to_string()))?;
    app.request_rebuild();
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct CheckQuery {
    domain: String,
    app: Option<String>,
}

async fn check(State(app): State<AppState>, Query(q): Query<CheckQuery>) -> Json<serde_json::Value> {
    let engine = app.resolver.engine.load();
    let d = engine.check(&q.domain, q.app.as_deref());
    let allow = d.verdict == metrrguard_engine::Verdict::Allow;
    let verdict = match &d.verdict {
        metrrguard_engine::Verdict::Pass => "pass".to_string(),
        metrrguard_engine::Verdict::Allow => "allow".to_string(),
        metrrguard_engine::Verdict::Block => "block".to_string(),
        metrrguard_engine::Verdict::Rewrite(_) => "rewrite".to_string(),
    };
    Json(json!({
        "domain": metrrguard_engine::normalize(&q.domain),
        "verdict": verdict,
        "rule": d.matched.as_ref().map(|m| m.display_rule(allow)),
        "source": d.source,
        "app_rule": d.app_rule,
    }))
}

// ---------- settings ----------

#[derive(Serialize, Deserialize)]
struct SettingsBody {
    block_response: Option<BlockResponse>,
    blocked_ttl: Option<u32>,
    log_queries: Option<bool>,
    log_retention_days: Option<u32>,
    firefox_canary: Option<bool>,
    manage_system_dns: Option<bool>,
    update_interval_hours: Option<u64>,
    upstreams: Option<Vec<UpstreamConfig>>,
}

async fn settings_get(State(app): State<AppState>) -> Json<SettingsBody> {
    let c = app.cfg.read();
    Json(SettingsBody {
        block_response: Some(c.block_response),
        blocked_ttl: Some(c.blocked_ttl),
        log_queries: Some(c.log_queries),
        log_retention_days: Some(c.log_retention_days),
        firefox_canary: Some(c.firefox_canary),
        manage_system_dns: Some(c.manage_system_dns),
        update_interval_hours: Some(c.update_interval_hours),
        upstreams: Some(c.upstreams.clone()),
    })
}

async fn settings_put(State(app): State<AppState>, Json(s): Json<SettingsBody>) -> ApiResult<impl IntoResponse> {
    if let Some(ups) = &s.upstreams {
        if ups.is_empty() {
            return Err(bad("at least one upstream is required"));
        }
    }
    // Build the new upstream pool first so a bad URL is refused before saving.
    let new_pool = match &s.upstreams {
        Some(ups) => {
            let timeout = Duration::from_millis(app.cfg.read().upstream_timeout_ms);
            Some(UpstreamPool::new(ups, timeout)?)
        }
        None => None,
    };
    let old_manage = app.cfg.read().manage_system_dns;
    let cfg = app.update_config(|c| {
        if let Some(v) = s.block_response {
            c.block_response = v;
        }
        if let Some(v) = s.blocked_ttl {
            c.blocked_ttl = v.clamp(0, 3600);
        }
        if let Some(v) = s.log_queries {
            c.log_queries = v;
        }
        if let Some(v) = s.log_retention_days {
            c.log_retention_days = v.clamp(1, 90);
        }
        if let Some(v) = s.firefox_canary {
            c.firefox_canary = v;
        }
        if let Some(v) = s.manage_system_dns {
            c.manage_system_dns = v;
        }
        if let Some(v) = s.update_interval_hours {
            c.update_interval_hours = v.clamp(1, 24 * 14);
        }
        if let Some(v) = s.upstreams.clone() {
            c.upstreams = v;
        }
    })?;
    let r = &app.resolver;
    r.settings.store(Arc::new(Settings::from_config(&cfg)));
    app.log.enabled.store(cfg.log_queries, Ordering::Relaxed);
    if let Some(pool) = new_pool {
        r.upstreams.store(Arc::new(pool));
        r.clear_cache();
    }
    if cfg.manage_system_dns != old_manage {
        app.request_net_check();
    }
    Ok(Json(json!({ "ok": true })))
}

async fn cache_clear(State(app): State<AppState>) -> Json<serde_json::Value> {
    app.resolver.clear_cache();
    Json(json!({ "ok": true }))
}
