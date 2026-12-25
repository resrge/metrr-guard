//! Query handling: filter, cache, forward, CNAME check, and logging.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use metrrguard_engine::{Engine, Verdict};
use arc_swap::ArcSwap;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use lru::LruCache;
use parking_lot::Mutex;
use serde::Serialize;

use crate::config::{BlockResponse, Config};
use crate::procmap::ProcMap;
use crate::querylog::{now_ms, QueryEvent, QueryLog, ResultKind};
use crate::upstream::UpstreamPool;

const MAX_CACHE_TTL: u32 = 86_400;
const NEGATIVE_TTL_DEFAULT: u32 = 60;
const UPSTREAM_EDNS_PAYLOAD: u16 = 1232;
const FIREFOX_CANARY: &str = "use-application-dns.net";

/// Hostnames of public DNS-over-HTTPS servers. When an app looks one of these
/// up, it is probably about to send DNS around MetrrGuard.
const DOH_HOSTS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "chrome.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.adguard-dns.com",
    "doh.mullvad.net",
    "dns.mullvad.net",
    "freedns.controld.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct CacheKey {
    name: String,
    qtype: RecordType,
    qclass: DNSClass,
    dnssec_ok: bool,
    checking_disabled: bool,
}

struct CacheEntry {
    msg: Message,
    stored: Instant,
    ttl: u32,
}

#[derive(Default)]
pub struct Counters {
    pub queries: AtomicU64,
    pub blocked: AtomicU64,
    pub cached: AtomicU64,
    pub failed: AtomicU64,
}

/// Settings the dashboard can change while running.
#[derive(Debug, Clone)]
pub struct Settings {
    pub block_response: BlockResponse,
    pub blocked_ttl: u32,
    pub firefox_canary: bool,
}

impl Settings {
    pub fn from_config(cfg: &Config) -> Settings {
        Settings {
            block_response: cfg.block_response,
            blocked_ttl: cfg.blocked_ttl,
            firefox_canary: cfg.firefox_canary,
        }
    }
}

/// On/off switch plus a timed pause.
#[derive(Default)]
pub struct Protection {
    pub enabled: AtomicBool,
    /// Unix ms; filtering is off until then. 0 = not paused.
    pub paused_until: AtomicI64,
}

impl Protection {
    pub fn filtering(&self) -> bool {
        self.enabled.load(Ordering::Relaxed) && now_ms() >= self.paused_until.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DohSeen {
    pub host: String,
    pub app: Option<String>,
    pub last_seen: i64,
    pub count: u64,
}

pub struct Resolver {
    pub engine: ArcSwap<Engine>,
    pub upstreams: ArcSwap<UpstreamPool>,
    pub settings: ArcSwap<Settings>,
    pub protection: Protection,
    pub log: Arc<QueryLog>,
    pub procmap: Arc<ProcMap>,
    pub counters: Counters,
    pub doh_seen: Mutex<BTreeMap<String, DohSeen>>,
    cache: Mutex<LruCache<CacheKey, CacheEntry>>,
    /// Print each lookup to the console (console mode).
    echo: bool,
}

/// What happened to a query.
struct Outcome {
    result: ResultKind,
    rule: Option<String>,
    source: Option<String>,
    upstream: Option<String>,
    cname: Option<String>,
    note: Option<String>,
}

impl Outcome {
    fn new(result: ResultKind) -> Outcome {
        Outcome {
            result,
            rule: None,
            source: None,
            upstream: None,
            cname: None,
            note: None,
        }
    }
}

struct Answer {
    msg: Message,
    outcome: Outcome,
    qname: String,
    qtype: RecordType,
    app: Option<String>,
}

impl Resolver {
    pub fn new(
        cfg: &Config,
        engine: Engine,
        log: Arc<QueryLog>,
        procmap: Arc<ProcMap>,
        echo: bool,
    ) -> anyhow::Result<Arc<Resolver>> {
        let upstreams = UpstreamPool::new(&cfg.upstreams, Duration::from_millis(cfg.upstream_timeout_ms))?;
        let protection = Protection::default();
        protection.enabled.store(cfg.protection_enabled, Ordering::Relaxed);
        Ok(Arc::new(Resolver {
            engine: ArcSwap::from_pointee(engine),
            upstreams: ArcSwap::from_pointee(upstreams),
            settings: ArcSwap::from_pointee(Settings::from_config(cfg)),
            protection,
            log,
            procmap,
            counters: Counters::default(),
            doh_seen: Mutex::new(BTreeMap::new()),
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(cfg.cache_size.max(1)).unwrap())),
            echo,
        }))
    }

    /// Swap in a newly built engine. Cached answers are dropped so new rules apply at once.
    pub fn set_engine(&self, engine: Engine) {
        self.engine.store(Arc::new(engine));
        self.clear_cache();
    }

    pub fn clear_cache(&self) {
        self.cache.lock().clear();
    }

    /// Handle one wire-format query. Returns the wire-format response, already
    /// truncated for UDP if needed. `None` means drop the packet.
    pub async fn handle(&self, packet: &[u8], client: SocketAddr, proto: Proto) -> Option<Vec<u8>> {
        let start = Instant::now();
        let req = match Message::from_vec(packet) {
            Ok(m) => m,
            Err(_) => {
                if packet.len() < 12 {
                    return None;
                }
                let id = u16::from_be_bytes([packet[0], packet[1]]);
                return Message::error_msg(id, OpCode::Query, ResponseCode::FormErr).to_vec().ok();
            }
        };
        if req.metadata.message_type != MessageType::Query {
            return None;
        }
        self.counters.queries.fetch_add(1, Ordering::Relaxed);

        let ans = self.answer(&req, packet).await;
        let mut bytes = match ans.msg.to_vec() {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("encoding response failed: {e}");
                self.counters.failed.fetch_add(1, Ordering::Relaxed);
                Message::error_msg(req.metadata.id, req.metadata.op_code, ResponseCode::ServFail)
                    .to_vec()
                    .ok()?
            }
        };
        if proto == Proto::Udp {
            let limit = req.edns.as_ref().map_or(512, |e| e.max_payload().max(512)) as usize;
            if bytes.len() > limit {
                bytes = ans.msg.truncate().to_vec().ok()?;
            }
        }
        let ms = start.elapsed().as_secs_f32() * 1000.0;
        if self.echo {
            echo_line(client, proto, &ans, ms);
        }
        if !ans.qname.is_empty() {
            self.log.record(QueryEvent {
                id: 0,
                ts: now_ms(),
                domain: ans.qname,
                qtype: ans.qtype.to_string(),
                client: client.ip().to_string(),
                app: ans.app,
                result: ans.outcome.result,
                rule: ans.outcome.rule,
                source: ans.outcome.source,
                upstream: ans.outcome.upstream,
                cname: ans.outcome.cname,
                ms,
            });
        }
        Some(bytes)
    }

    async fn answer(&self, req: &Message, packet: &[u8]) -> Answer {
        let bad = |code, why: &str| Answer {
            msg: reply(req, code),
            outcome: Outcome {
                note: Some(why.to_string()),
                ..Outcome::new(ResultKind::Local)
            },
            qname: String::new(),
            qtype: RecordType::NULL,
            app: None,
        };
        if req.metadata.op_code != OpCode::Query {
            return bad(ResponseCode::NotImp, "not a standard query");
        }
        let Some(q) = req.queries.first().filter(|_| req.queries.len() == 1) else {
            return bad(ResponseCode::FormErr, "needs exactly one question");
        };
        let qname = q.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();
        let qtype = q.query_type();
        let app = self.procmap.lookup(&qname);
        let settings = self.settings.load();
        let done = |msg, outcome| Answer {
            msg,
            outcome,
            qname: qname.clone(),
            qtype,
            app: app.clone(),
        };

        if DOH_HOSTS.contains(&qname.as_str()) {
            let mut seen = self.doh_seen.lock();
            let e = seen.entry(qname.clone()).or_insert_with(|| DohSeen {
                host: qname.clone(),
                app: None,
                last_seen: 0,
                count: 0,
            });
            e.last_seen = now_ms();
            e.count += 1;
            if app.is_some() {
                e.app = app.clone();
            }
        }

        if settings.firefox_canary && qname == FIREFOX_CANARY {
            return done(
                reply(req, ResponseCode::NXDomain),
                Outcome {
                    note: Some("Firefox DoH canary".into()),
                    ..Outcome::new(ResultKind::Local)
                },
            );
        }

        // 1. Filter the name itself.
        let filtering = self.protection.filtering();
        let engine = self.engine.load();
        let decision = engine.check(&qname, app.as_deref());
        let mut explicitly_allowed = false;
        if filtering {
            match decision.verdict {
                Verdict::Block => {
                    self.counters.blocked.fetch_add(1, Ordering::Relaxed);
                    return done(
                        block_reply(req, q, &settings),
                        Outcome {
                            rule: decision.matched.as_ref().map(|m| m.display_rule(false)),
                            source: decision.source.map(str::to_string),
                            ..Outcome::new(ResultKind::Blocked)
                        },
                    );
                }
                Verdict::Rewrite(ips) => {
                    return done(
                        rewrite_reply(req, q, ips, &settings),
                        Outcome {
                            rule: decision.matched.as_ref().map(|m| m.display_rule(false)),
                            source: decision.source.map(str::to_string),
                            ..Outcome::new(ResultKind::Rewritten)
                        },
                    );
                }
                Verdict::Allow => explicitly_allowed = true,
                Verdict::Pass => {}
            }
        }
        let allow_rule = explicitly_allowed.then(|| {
            (
                decision.matched.as_ref().map(|m| m.display_rule(true)),
                decision.source.map(str::to_string),
            )
        });
        drop(engine);

        // 2. Cache.
        let key = CacheKey {
            name: qname.clone(),
            qtype,
            qclass: q.query_class(),
            dnssec_ok: req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
            checking_disabled: req.metadata.checking_disabled,
        };
        if let Some(msg) = self.cached(&key, req) {
            self.counters.cached.fetch_add(1, Ordering::Relaxed);
            return done(msg, Outcome::new(ResultKind::Cached));
        }

        // 3. Forward.
        let upstream_query = upstream_query(req).unwrap_or_else(|| packet.to_vec());
        let pool = self.upstreams.load_full();
        let (raw, upstream) = match pool.exchange(&upstream_query).await {
            Ok((raw, name)) => (raw, name.to_string()),
            Err(e) => {
                self.counters.failed.fetch_add(1, Ordering::Relaxed);
                return done(
                    reply(req, ResponseCode::ServFail),
                    Outcome {
                        note: Some(format!("{e:#}")),
                        ..Outcome::new(ResultKind::Failed)
                    },
                );
            }
        };
        let mut resp = match Message::from_vec(&raw) {
            Ok(m) => m,
            Err(e) => {
                self.counters.failed.fetch_add(1, Ordering::Relaxed);
                return done(
                    reply(req, ResponseCode::ServFail),
                    Outcome {
                        note: Some(format!("bad upstream answer: {e}")),
                        upstream: Some(upstream),
                        ..Outcome::new(ResultKind::Failed)
                    },
                );
            }
        };

        // 4. CNAME cloaking: block if any alias in the chain is blocked,
        //    unless an exception rule allowed the queried name.
        if filtering && !explicitly_allowed {
            let engine = self.engine.load();
            for rec in &resp.answers {
                if let RData::CNAME(c) = &rec.data {
                    let target = c.0.to_ascii();
                    let d = engine.check(&target, app.as_deref());
                    if d.is_blocked() {
                        self.counters.blocked.fetch_add(1, Ordering::Relaxed);
                        return done(
                            block_reply(req, q, &settings),
                            Outcome {
                                rule: d.matched.as_ref().map(|m| m.display_rule(false)),
                                source: d.source.map(str::to_string),
                                cname: Some(target.trim_end_matches('.').to_string()),
                                upstream: Some(upstream),
                                ..Outcome::new(ResultKind::Blocked)
                            },
                        );
                    }
                }
            }
        }

        // 5. Store and answer.
        resp.metadata.id = req.metadata.id;
        resp.queries = req.queries.clone();
        if req.edns.is_none() {
            resp.edns = None;
        }
        resp = resp.maybe_strip_dnssec_records(key.dnssec_ok);
        self.store(key, &resp);
        let mut outcome = Outcome {
            upstream: Some(upstream),
            ..Outcome::new(ResultKind::Allowed)
        };
        if let Some((rule, source)) = allow_rule {
            outcome.result = ResultKind::Excepted;
            outcome.rule = rule;
            outcome.source = source;
        }
        done(resp, outcome)
    }

    fn cached(&self, key: &CacheKey, req: &Message) -> Option<Message> {
        let mut cache = self.cache.lock();
        let entry = cache.get(key)?;
        let elapsed = entry.stored.elapsed().as_secs() as u32;
        if elapsed >= entry.ttl {
            cache.pop(key);
            return None;
        }
        let mut msg = entry.msg.clone();
        drop(cache);
        msg.metadata.id = req.metadata.id;
        msg.metadata.recursion_desired = req.metadata.recursion_desired;
        msg.queries = req.queries.clone();
        for r in msg
            .answers
            .iter_mut()
            .chain(msg.authorities.iter_mut())
            .chain(msg.additionals.iter_mut())
        {
            r.ttl = r.ttl.saturating_sub(elapsed);
        }
        if req.edns.is_none() {
            msg.edns = None;
        }
        Some(msg)
    }

    fn store(&self, key: CacheKey, resp: &Message) {
        let ttl = match resp.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => cache_ttl(resp),
            _ => return,
        };
        if ttl == 0 || resp.metadata.truncation {
            return;
        }
        self.cache.lock().put(
            key,
            CacheEntry {
                msg: resp.clone(),
                stored: Instant::now(),
                ttl,
            },
        );
    }
}

fn block_reply(req: &Message, q: &Query, s: &Settings) -> Message {
    match s.block_response {
        BlockResponse::Nxdomain => reply(req, ResponseCode::NXDomain),
        BlockResponse::Zero => {
            let mut m = reply(req, ResponseCode::NoError);
            let name = q.name().clone();
            match q.query_type() {
                RecordType::A => {
                    m.add_answer(Record::from_rdata(name, s.blocked_ttl, RData::A(A(Ipv4Addr::UNSPECIFIED))));
                }
                RecordType::AAAA => {
                    m.add_answer(Record::from_rdata(name, s.blocked_ttl, RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED))));
                }
                _ => {}
            }
            m
        }
    }
}

fn rewrite_reply(req: &Message, q: &Query, ips: &[IpAddr], s: &Settings) -> Message {
    let mut m = reply(req, ResponseCode::NoError);
    let name = q.name().clone();
    for ip in ips {
        let data = match (q.query_type(), ip) {
            (RecordType::A, IpAddr::V4(v4)) => RData::A(A(*v4)),
            (RecordType::AAAA, IpAddr::V6(v6)) => RData::AAAA(AAAA(*v6)),
            _ => continue,
        };
        m.add_answer(Record::from_rdata(name.clone(), s.blocked_ttl.max(60), data));
    }
    m
}

/// A response to `req` with the given code and the question copied over.
fn reply(req: &Message, code: ResponseCode) -> Message {
    let mut m = Message::response(req.metadata.id, req.metadata.op_code);
    m.metadata.recursion_desired = req.metadata.recursion_desired;
    m.metadata.recursion_available = true;
    m.metadata.checking_disabled = req.metadata.checking_disabled;
    m.metadata.response_code = code;
    m.add_queries(req.queries.iter().cloned());
    if req.edns.is_some() {
        let mut e = Edns::new();
        e.set_max_payload(UPSTREAM_EDNS_PAYLOAD);
        m.set_edns(e);
    }
    m
}

/// The query we send upstream: the client's question, with EDNS added so
/// large answers come back whole. We truncate for the client ourselves.
fn upstream_query(req: &Message) -> Option<Vec<u8>> {
    let mut q = req.clone();
    match q.edns.as_mut() {
        Some(e) => {
            if e.max_payload() < UPSTREAM_EDNS_PAYLOAD {
                e.set_max_payload(UPSTREAM_EDNS_PAYLOAD);
            }
        }
        None => {
            let mut e = Edns::new();
            e.set_max_payload(UPSTREAM_EDNS_PAYLOAD);
            q.set_edns(e);
        }
    }
    q.metadata.recursion_desired = true;
    q.to_vec().ok()
}

/// How long an answer may be cached: lowest TTL among the answers, or the SOA
/// minimum for "no such name / no data" answers.
fn cache_ttl(resp: &Message) -> u32 {
    let ttl = if !resp.answers.is_empty() {
        resp.answers.iter().map(|r| r.ttl).min().unwrap_or(0)
    } else {
        resp.authorities
            .iter()
            .find_map(|r| match &r.data {
                RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
                _ => None,
            })
            .unwrap_or(NEGATIVE_TTL_DEFAULT)
    };
    ttl.min(MAX_CACHE_TTL)
}

fn echo_line(client: SocketAddr, proto: Proto, a: &Answer, ms: f32) {
    let p = match proto {
        Proto::Udp => "udp",
        Proto::Tcp => "tcp",
    };
    let o = &a.outcome;
    let src = o.source.as_deref().map(|s| format!(" [{s}]")).unwrap_or_default();
    let rule = o.rule.as_deref().unwrap_or("");
    let what = match o.result {
        ResultKind::Blocked => match &o.cname {
            Some(c) => format!("BLOCKED  via CNAME {c} {rule}{src}"),
            None => format!("BLOCKED  {rule}{src}"),
        },
        ResultKind::Rewritten => format!("REWRITE  {rule}{src}"),
        ResultKind::Cached => "cached".into(),
        ResultKind::Allowed => format!("ok       via {}", o.upstream.as_deref().unwrap_or("?")),
        ResultKind::Excepted => format!("ALLOWED  {rule}{src}"),
        ResultKind::Failed => format!("SERVFAIL {}", o.note.as_deref().unwrap_or("")),
        ResultKind::Local => o.note.clone().unwrap_or_default(),
    };
    let app = a.app.as_deref().map(|x| format!(" {x}")).unwrap_or_default();
    tracing::info!(
        "{:<6} {} -> {what} ({ms:.1} ms, {p} {}{app})",
        a.qtype.to_string(),
        a.qname,
        client.ip()
    );
}
