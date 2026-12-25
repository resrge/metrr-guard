//! Upstream DNS servers: DNS-over-HTTPS (RFC 8484) and plain UDP.
//! Upstreams are tried in order; one that fails is skipped for a short while.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::UdpSocket;

use crate::config::UpstreamConfig;

const BACKOFF: Duration = Duration::from_secs(30);

enum Transport {
    Doh { url: String, client: reqwest::Client },
    Udp { addr: SocketAddr },
}

pub struct Upstream {
    pub name: String,
    transport: Transport,
    /// Unix millis until which this upstream is skipped (0 = healthy).
    down_until: AtomicU64,
}

pub struct UpstreamPool {
    upstreams: Vec<Upstream>,
    timeout: Duration,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Upstream {
    fn new(cfg: &UpstreamConfig, timeout: Duration) -> Result<Upstream> {
        let transport = if let Some(rest) = cfg.url.strip_prefix("udp://") {
            let addr: SocketAddr = match rest.parse() {
                Ok(a) => a,
                Err(_) => SocketAddr::new(rest.parse::<IpAddr>().context("udp upstream address")?, 53),
            };
            Transport::Udp { addr }
        } else {
            let url = reqwest::Url::parse(&cfg.url).context("upstream url")?;
            let host = url.host_str().ok_or_else(|| anyhow!("upstream url has no host"))?.to_string();
            let port = url.port_or_known_default().unwrap_or(443);
            let mut builder = reqwest::Client::builder()
                .use_rustls_tls()
                .no_proxy()
                .http2_adaptive_window(true)
                .pool_idle_timeout(Duration::from_secs(90))
                .timeout(timeout)
                .user_agent(concat!("MetrrGuard/", env!("CARGO_PKG_VERSION")));
            if !cfg.bootstrap.is_empty() {
                let addrs: Vec<SocketAddr> =
                    cfg.bootstrap.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
                builder = builder.resolve_to_addrs(&host, &addrs);
            } else if host.parse::<IpAddr>().is_err() {
                tracing::warn!(
                    "upstream {} has no bootstrap IPs; if Windows DNS points at MetrrGuard this can loop",
                    cfg.name
                );
            }
            Transport::Doh {
                url: cfg.url.clone(),
                client: builder.build().context("building HTTPS client")?,
            }
        };
        Ok(Upstream {
            name: cfg.name.clone(),
            transport,
            down_until: AtomicU64::new(0),
        })
    }

    /// Send a wire-format query and return the wire-format answer.
    async fn exchange(&self, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        match &self.transport {
            Transport::Doh { url, client } => {
                // RFC 8484: use ID 0 so responses are cacheable; caller restores the ID.
                let mut q = query.to_vec();
                q[0] = 0;
                q[1] = 0;
                let resp = client
                    .post(url)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(q)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    bail!("HTTP {}", resp.status());
                }
                let body = resp.bytes().await?;
                if body.len() < 12 {
                    bail!("short DoH response");
                }
                Ok(body.to_vec())
            }
            Transport::Udp { addr } => {
                let bind: SocketAddr = if addr.is_ipv4() {
                    "0.0.0.0:0".parse()?
                } else {
                    "[::]:0".parse()?
                };
                let sock = UdpSocket::bind(bind).await?;
                sock.connect(addr).await?;
                sock.send(query).await?;
                let mut buf = vec![0u8; 65535];
                let deadline = Instant::now() + timeout;
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    let n = tokio::time::timeout(left, sock.recv(&mut buf))
                        .await
                        .map_err(|_| anyhow!("timeout"))??;
                    // Ignore stray packets with the wrong ID.
                    if n >= 12 && buf[0..2] == query[0..2] {
                        buf.truncate(n);
                        return Ok(buf);
                    }
                }
            }
        }
    }
}

impl UpstreamPool {
    pub fn new(cfgs: &[UpstreamConfig], timeout: Duration) -> Result<UpstreamPool> {
        let upstreams = cfgs
            .iter()
            .map(|c| Upstream::new(c, timeout).with_context(|| format!("upstream {}", c.name)))
            .collect::<Result<Vec<_>>>()?;
        Ok(UpstreamPool { upstreams, timeout })
    }

    /// Try each upstream in order (healthy ones first). Returns the answer and
    /// the name of the upstream that gave it.
    pub async fn exchange(&self, query: &[u8]) -> Result<(Vec<u8>, &str)> {
        let now = now_ms();
        let healthy = self.upstreams.iter().filter(|u| u.down_until.load(Ordering::Relaxed) <= now);
        let resting = self.upstreams.iter().filter(|u| u.down_until.load(Ordering::Relaxed) > now);
        let mut last_err = anyhow!("no upstreams configured");
        for u in healthy.chain(resting) {
            match u.exchange(query, self.timeout).await {
                Ok(mut resp) => {
                    u.down_until.store(0, Ordering::Relaxed);
                    resp[0] = query[0];
                    resp[1] = query[1];
                    return Ok((resp, u.name.as_str()));
                }
                Err(e) => {
                    tracing::warn!("upstream {} failed: {e:#}", u.name);
                    u.down_until
                        .store(now_ms() + BACKOFF.as_millis() as u64, Ordering::Relaxed);
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }
}
