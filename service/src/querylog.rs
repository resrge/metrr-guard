//! Query log: every lookup goes to a live broadcast (for the dashboard's live
//! view) and, when logging is on, into SQLite (`querylog.db`) for history and stats.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use parking_lot::Mutex;
use rusqlite::{params, params_from_iter, Connection};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ResultKind {
    /// Forwarded upstream and answered.
    Allowed,
    /// Answered from cache.
    Cached,
    Blocked,
    Rewritten,
    /// Upstream failed (SERVFAIL).
    Failed,
    /// An exception rule (@@) matched; forwarded.
    Excepted,
    /// Answered locally for another reason (Firefox canary, bad query).
    Local,
}

impl ResultKind {
    fn code(self) -> i64 {
        match self {
            ResultKind::Allowed => 0,
            ResultKind::Cached => 1,
            ResultKind::Blocked => 2,
            ResultKind::Rewritten => 3,
            ResultKind::Failed => 4,
            ResultKind::Excepted => 5,
            ResultKind::Local => 6,
        }
    }
    fn from_code(c: i64) -> ResultKind {
        match c {
            1 => ResultKind::Cached,
            2 => ResultKind::Blocked,
            3 => ResultKind::Rewritten,
            4 => ResultKind::Failed,
            5 => ResultKind::Excepted,
            6 => ResultKind::Local,
            _ => ResultKind::Allowed,
        }
    }
    pub fn parse(s: &str) -> Option<ResultKind> {
        serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryEvent {
    #[serde(default)]
    pub id: i64,
    /// Unix time in milliseconds.
    pub ts: i64,
    pub domain: String,
    pub qtype: String,
    pub client: String,
    pub app: Option<String>,
    pub result: ResultKind,
    pub rule: Option<String>,
    pub source: Option<String>,
    pub upstream: Option<String>,
    pub cname: Option<String>,
    pub ms: f32,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub struct QueryLog {
    tx: Option<SyncSender<QueryEvent>>,
    live: broadcast::Sender<QueryEvent>,
    reader: Option<Mutex<Connection>>,
    pub enabled: AtomicBool,
}

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS queries (
    id       INTEGER PRIMARY KEY,
    ts       INTEGER NOT NULL,
    domain   TEXT NOT NULL,
    qtype    TEXT NOT NULL,
    client   TEXT,
    app      TEXT,
    result   INTEGER NOT NULL,
    rule     TEXT,
    source   TEXT,
    upstream TEXT,
    cname    TEXT,
    ms       REAL
);
CREATE INDEX IF NOT EXISTS idx_queries_ts ON queries(ts);
";

#[derive(Debug, Default, Serialize)]
pub struct Bucket {
    pub ts: i64,
    pub total: i64,
    pub blocked: i64,
}

#[derive(Debug, Serialize)]
pub struct NameCount {
    pub name: String,
    pub count: i64,
}

#[derive(Debug, Serialize)]
pub struct AppCount {
    pub name: String,
    pub total: i64,
    pub blocked: i64,
}

#[derive(Debug, Default, Serialize)]
pub struct Stats {
    pub since: i64,
    pub total: i64,
    pub blocked: i64,
    pub cached: i64,
    pub failed: i64,
    pub avg_ms: f64,
    pub hourly: Vec<Bucket>,
    pub top_blocked: Vec<NameCount>,
    pub top_domains: Vec<NameCount>,
    pub top_apps: Vec<AppCount>,
}

#[derive(Debug, Default, Deserialize)]
pub struct LogFilter {
    pub limit: Option<u32>,
    /// Only rows with id lower than this (for paging back).
    pub before: Option<i64>,
    /// Comma-separated result kinds, e.g. "blocked" or "allowed,cached".
    pub result: Option<String>,
    pub search: Option<String>,
    pub app: Option<String>,
}

impl QueryLog {
    pub fn open(path: &Path, enabled: bool) -> Result<Arc<QueryLog>> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).ok();
        }
        let writer = Connection::open(path)?;
        writer.execute_batch(SCHEMA)?;
        let reader = Connection::open(path)?;
        reader.busy_timeout(Duration::from_secs(2))?;

        let (tx, rx) = sync_channel::<QueryEvent>(20_000);
        std::thread::Builder::new()
            .name("querylog-writer".into())
            .spawn(move || writer_loop(writer, rx))?;
        let (live, _) = broadcast::channel(2048);
        Ok(Arc::new(QueryLog {
            tx: Some(tx),
            live,
            reader: Some(Mutex::new(reader)),
            enabled: AtomicBool::new(enabled),
        }))
    }

    pub fn record(&self, ev: QueryEvent) {
        let _ = self.live.send(ev.clone());
        if self.enabled.load(Ordering::Relaxed) {
            if let Some(tx) = &self.tx {
                // If the disk can't keep up, drop rather than slow DNS down.
                let _ = tx.try_send(ev);
            }
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<QueryEvent> {
        self.live.subscribe()
    }

    fn with_reader<T: Default>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        match &self.reader {
            Some(r) => Ok(f(&r.lock())?),
            None => Ok(T::default()),
        }
    }

    pub fn recent(&self, filter: &LogFilter) -> Result<Vec<QueryEvent>> {
        let limit = filter.limit.unwrap_or(200).clamp(1, 2000) as i64;
        let mut sql = String::from(
            "SELECT id, ts, domain, qtype, client, app, result, rule, source, upstream, cname, ms \
             FROM queries WHERE 1=1",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(b) = filter.before {
            sql.push_str(" AND id < ?");
            args.push(b.into());
        }
        if let Some(r) = filter.result.as_deref().filter(|s| !s.is_empty()) {
            let codes: Vec<i64> = r
                .split(',')
                .filter_map(|s| ResultKind::parse(s.trim()))
                .map(ResultKind::code)
                .collect();
            if !codes.is_empty() {
                sql.push_str(&format!(" AND result IN ({})", vec!["?"; codes.len()].join(",")));
                args.extend(codes.into_iter().map(Into::into));
            }
        }
        if let Some(s) = filter.search.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND domain LIKE ? ESCAPE '\\'");
            let esc = s.to_ascii_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
            args.push(format!("%{esc}%").into());
        }
        if let Some(a) = filter.app.as_deref().filter(|s| !s.is_empty()) {
            sql.push_str(" AND app = ?");
            args.push(a.to_string().into());
        }
        sql.push_str(" ORDER BY id DESC LIMIT ?");
        args.push(limit.into());
        self.with_reader(|c| {
            let mut st = c.prepare(&sql)?;
            let rows = st.query_map(params_from_iter(args.iter()), |r| {
                Ok(QueryEvent {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    domain: r.get(2)?,
                    qtype: r.get(3)?,
                    client: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    app: r.get(5)?,
                    result: ResultKind::from_code(r.get(6)?),
                    rule: r.get(7)?,
                    source: r.get(8)?,
                    upstream: r.get(9)?,
                    cname: r.get(10)?,
                    ms: r.get::<_, Option<f64>>(11)?.unwrap_or(0.0) as f32,
                })
            })?;
            rows.collect()
        })
    }

    /// Totals, a 24-hour histogram and top lists since `since` (unix ms).
    pub fn stats(&self, since: i64, top: usize) -> Result<Stats> {
        let top = top.clamp(1, 100) as i64;
        let hour = 3_600_000i64;
        self.with_reader(|c| {
            let mut s = Stats {
                since,
                ..Default::default()
            };
            c.query_row(
                "SELECT COUNT(*), COALESCE(SUM(result=2),0), COALESCE(SUM(result=1),0), \
                 COALESCE(SUM(result=4),0), COALESCE(AVG(CASE WHEN result IN (0,5) THEN ms END),0) \
                 FROM queries WHERE ts >= ?",
                params![since],
                |r| {
                    s.total = r.get(0)?;
                    s.blocked = r.get(1)?;
                    s.cached = r.get(2)?;
                    s.failed = r.get(3)?;
                    s.avg_ms = r.get(4)?;
                    Ok(())
                },
            )?;

            // Hourly buckets for the last 24 hours, oldest first, zeros filled in.
            let now = now_ms();
            let first = (now / hour - 23) * hour;
            let mut buckets: Vec<Bucket> = (0..24)
                .map(|i| Bucket {
                    ts: first + i * hour,
                    ..Default::default()
                })
                .collect();
            let mut st = c.prepare(
                "SELECT ts / ?1, COUNT(*), SUM(result=2) FROM queries WHERE ts >= ?2 GROUP BY ts / ?1",
            )?;
            let rows = st.query_map(params![hour, first], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
            })?;
            for row in rows {
                let (h, total, blocked) = row?;
                let idx = h - first / hour;
                if (0..24).contains(&idx) {
                    buckets[idx as usize].total = total;
                    buckets[idx as usize].blocked = blocked;
                }
            }
            s.hourly = buckets;

            let names = |sql: &str| -> rusqlite::Result<Vec<NameCount>> {
                let mut st = c.prepare(sql)?;
                let rows = st.query_map(params![since, top], |r| {
                    Ok(NameCount {
                        name: r.get(0)?,
                        count: r.get(1)?,
                    })
                })?;
                rows.collect()
            };
            s.top_blocked = names(
                "SELECT domain, COUNT(*) n FROM queries WHERE ts >= ? AND result = 2 \
                 GROUP BY domain ORDER BY n DESC LIMIT ?",
            )?;
            s.top_domains = names(
                "SELECT domain, COUNT(*) n FROM queries WHERE ts >= ? AND result <> 2 \
                 GROUP BY domain ORDER BY n DESC LIMIT ?",
            )?;
            let mut st = c.prepare(
                "SELECT app, COUNT(*) n, SUM(result=2) FROM queries WHERE ts >= ? AND app IS NOT NULL \
                 GROUP BY app ORDER BY n DESC LIMIT ?",
            )?;
            let rows = st.query_map(params![since, top], |r| {
                Ok(AppCount {
                    name: r.get(0)?,
                    total: r.get(1)?,
                    blocked: r.get(2)?,
                })
            })?;
            s.top_apps = rows.collect::<rusqlite::Result<_>>()?;
            Ok(s)
        })
    }

    /// Delete rows older than `days`.
    pub fn prune(&self, days: u32) -> Result<usize> {
        let cutoff = now_ms() - days.max(1) as i64 * 86_400_000;
        self.with_reader(|c| c.execute("DELETE FROM queries WHERE ts < ?", params![cutoff]))
    }

    pub fn clear(&self) -> Result<usize> {
        self.with_reader(|c| c.execute("DELETE FROM queries", []))
    }
}

fn writer_loop(mut conn: Connection, rx: std::sync::mpsc::Receiver<QueryEvent>) {
    let mut batch = Vec::with_capacity(512);
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(ev) => {
                batch.push(ev);
                while batch.len() < 2000 {
                    match rx.try_recv() {
                        Ok(ev) => batch.push(ev),
                        Err(_) => break,
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                flush(&mut conn, &mut batch);
                return;
            }
        }
        if !batch.is_empty() {
            flush(&mut conn, &mut batch);
        }
    }
}

fn flush(conn: &mut Connection, batch: &mut Vec<QueryEvent>) {
    let res = (|| -> rusqlite::Result<()> {
        let tx = conn.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO queries (ts, domain, qtype, client, app, result, rule, source, upstream, cname, ms) \
                 VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            )?;
            for e in batch.iter() {
                st.execute(params![
                    e.ts,
                    e.domain,
                    e.qtype,
                    e.client,
                    e.app,
                    e.result.code(),
                    e.rule,
                    e.source,
                    e.upstream,
                    e.cname,
                    e.ms as f64
                ])?;
            }
        }
        tx.commit()
    })();
    if let Err(e) = res {
        tracing::warn!("query log write failed: {e}");
    }
    batch.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(domain: &str, result: ResultKind, app: Option<&str>) -> QueryEvent {
        QueryEvent {
            id: 0,
            ts: now_ms(),
            domain: domain.into(),
            qtype: "A".into(),
            client: "127.0.0.1".into(),
            app: app.map(Into::into),
            result,
            rule: None,
            source: None,
            upstream: None,
            cname: None,
            ms: 1.5,
        }
    }

    #[test]
    fn write_query_and_stats() {
        let dir = std::env::temp_dir().join(format!("metrrguard-ql-{}", std::process::id()));
        let log = QueryLog::open(&dir.join("q.db"), true).unwrap();
        for _ in 0..3 {
            log.record(ev("ads.example.com", ResultKind::Blocked, Some("chrome.exe")));
        }
        log.record(ev("github.com", ResultKind::Allowed, Some("code.exe")));
        log.record(ev("github.com", ResultKind::Cached, None));
        std::thread::sleep(Duration::from_millis(900));

        let s = log.stats(0, 10).unwrap();
        assert_eq!(s.total, 5);
        assert_eq!(s.blocked, 3);
        assert_eq!(s.cached, 1);
        assert_eq!(s.top_blocked[0].name, "ads.example.com");
        assert_eq!(s.top_apps[0].name, "chrome.exe");
        assert_eq!(s.top_apps[0].blocked, 3);
        assert_eq!(s.hourly.len(), 24);
        assert_eq!(s.hourly[23].total, 5);

        let blocked = log
            .recent(&LogFilter {
                result: Some("blocked".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(blocked.len(), 3);
        let search = log
            .recent(&LogFilter {
                search: Some("GITHUB".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(search.len(), 2);
        let page = log
            .recent(&LogFilter {
                limit: Some(2),
                before: Some(search[0].id),
                ..Default::default()
            })
            .unwrap();
        assert!(page.iter().all(|e| e.id < search[0].id));
        assert_eq!(log.clear().unwrap(), 5);
        std::fs::remove_dir_all(dir).ok();
    }
}
