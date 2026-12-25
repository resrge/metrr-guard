//! `metrrguard.toml` loading and saving.
//!
//! The service keeps its config in the data folder (`%ProgramData%\MetrrGuard` on
//! Windows). The dashboard changes settings through the control API, which
//! saves the file again.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG: &str = include_str!("../metrrguard.default.toml");

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BlockResponse {
    /// 0.0.0.0 for A, :: for AAAA, empty answer for other types.
    Zero,
    /// NXDOMAIN for every type.
    Nxdomain,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: Vec<SocketAddr>,
    #[serde(default = "default_true")]
    pub protection_enabled: bool,
    #[serde(default = "default_block_response")]
    pub block_response: BlockResponse,
    #[serde(default = "default_blocked_ttl")]
    pub blocked_ttl: u32,
    #[serde(default = "default_cache_size")]
    pub cache_size: usize,
    #[serde(default = "default_true")]
    pub log_queries: bool,
    #[serde(default = "default_retention")]
    pub log_retention_days: u32,
    /// Answer `use-application-dns.net` with NXDOMAIN so Firefox keeps using system DNS.
    #[serde(default = "default_true")]
    pub firefox_canary: bool,
    /// When running as the Windows service, point network adapters at MetrrGuard.
    #[serde(default = "default_true")]
    pub manage_system_dns: bool,
    /// Adapters whose name or description contains any of these are left alone.
    #[serde(default = "default_exclude")]
    pub dns_exclude_adapters: Vec<String>,
    #[serde(default = "default_api_listen")]
    pub api_listen: SocketAddr,
    #[serde(default = "default_lists_dir")]
    pub lists_dir: PathBuf,
    #[serde(default = "default_user_rules")]
    pub user_rules: PathBuf,
    #[serde(default = "default_update_hours")]
    pub update_interval_hours: u64,
    #[serde(default = "default_upstream_timeout")]
    pub upstream_timeout_ms: u64,
    #[serde(rename = "upstream")]
    pub upstreams: Vec<UpstreamConfig>,
    #[serde(rename = "list", default)]
    pub lists: Vec<ListConfig>,

    /// Folder the config file lives in; relative paths resolve against it.
    #[serde(skip)]
    pub base_dir: PathBuf,
    #[serde(skip)]
    pub file: PathBuf,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub name: String,
    /// `https://host/dns-query` (DoH) or `udp://1.2.3.4:53` (plain, for testing or LAN).
    pub url: String,
    /// IPs for the DoH host, so the resolver never has to look itself up.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<IpAddr>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_block_response() -> BlockResponse {
    BlockResponse::Zero
}
fn default_blocked_ttl() -> u32 {
    10
}
fn default_cache_size() -> usize {
    20_000
}
fn default_true() -> bool {
    true
}
fn default_retention() -> u32 {
    7
}
fn default_exclude() -> Vec<String> {
    [
        "proton", "wireguard", "wintun", "tap-windows", "openvpn", "vpn", "hyper-v", "vethernet",
        "virtualbox", "vmware", "loopback", "bluetooth", "zerotier", "tailscale",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}
fn default_api_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 47853))
}
fn default_lists_dir() -> PathBuf {
    "lists".into()
}
fn default_user_rules() -> PathBuf {
    "user-rules.txt".into()
}
fn default_update_hours() -> u64 {
    24
}
fn default_upstream_timeout() -> u64 {
    3000
}

impl Config {
    /// Load `path`, writing the default config there first if it doesn't exist.
    pub fn load_or_create(path: &Path) -> Result<Config> {
        if !path.exists() {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).ok();
            }
            std::fs::write(path, DEFAULT_CONFIG)
                .with_context(|| format!("writing default config to {}", path.display()))?;
            tracing::info!("wrote default config to {}", path.display());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let mut cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.base_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        cfg.file = path.to_path_buf();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Write the config back to its file (atomically).
    pub fn save(&self) -> Result<()> {
        self.validate()?;
        let body = toml::to_string_pretty(self)?;
        let text = format!(
            "# MetrrGuard settings. Changed by the MetrrGuard app; you can also edit this file\n\
             # and restart the MetrrGuard service.\n\n{body}"
        );
        let tmp = self.file.with_extension("toml.tmp");
        std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &self.file)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.listen.is_empty() {
            bail!("`listen` needs at least one address");
        }
        if self.upstreams.is_empty() {
            bail!("at least one upstream is required");
        }
        for u in &self.upstreams {
            if !(u.url.starts_with("https://") || u.url.starts_with("udp://")) {
                bail!("upstream {}: url must start with https:// or udp://", u.name);
            }
        }
        for l in &self.lists {
            if l.url.is_none() == l.path.is_none() {
                bail!("list {}: set exactly one of `url` or `path`", l.name);
            }
            if let Some(u) = &l.url {
                if !(u.starts_with("https://") || u.starts_with("http://")) {
                    bail!("list {}: url must start with https://", l.name);
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn default_exclude_for_tests() -> Vec<String> {
        default_exclude()
    }

    pub fn resolve(&self, p: &Path) -> PathBuf {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_parses_and_round_trips() {
        let mut cfg: Config = toml::from_str(DEFAULT_CONFIG).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.upstreams.len() >= 2);
        assert!(cfg.lists.iter().any(|l| l.enabled));
        let dir = std::env::temp_dir().join(format!("metrrguard-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        cfg.file = dir.join("metrrguard.toml");
        cfg.save().unwrap();
        let back = Config::load_or_create(&cfg.file).unwrap();
        assert_eq!(back.lists, cfg.lists);
        assert_eq!(back.upstreams, cfg.upstreams);
        std::fs::remove_dir_all(dir).ok();
    }
}
