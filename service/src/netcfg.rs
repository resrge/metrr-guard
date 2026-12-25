//! Pointing Windows network adapters at MetrrGuard, and putting them back.
//!
//! Safety rules:
//! - The original DNS settings of each adapter are written to `dns-state.json`
//!   BEFORE the adapter is changed, so a crash or power cut can always be undone
//!   (`metrrguard-dns restore-dns`, the service on its next start, or the uninstaller).
//! - Adapters whose name/description matches an exclude pattern (VPNs, VMs) are
//!   never touched.
//! - Only adapters that are up are changed; restore works on any adapter.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Adapter {
    pub index: u32,
    pub name: String,
    pub description: String,
    pub guid: String,
    pub status: String,
    /// Statically configured DNS servers (empty = from DHCP).
    #[serde(default)]
    pub static_v4: String,
    #[serde(default)]
    pub static_v6: String,
    #[serde(default)]
    pub current: Vec<String>,
}

impl Adapter {
    fn is_up(&self) -> bool {
        self.status.eq_ignore_ascii_case("up")
    }
}

/// What an adapter had before MetrrGuard changed it.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Original {
    pub name: String,
    pub v4: Vec<String>,
    pub v6: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct State {
    /// Keyed by adapter GUID.
    pub adapters: BTreeMap<String, Original>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetStatus {
    /// Whether MetrrGuard is managing system DNS right now.
    pub managing: bool,
    pub managed: Vec<AdapterInfo>,
    /// Up adapters left alone (VPNs, virtual adapters).
    pub skipped: Vec<AdapterInfo>,
    /// A connected VPN that handles its own DNS, e.g. "Proton VPN".
    pub vpn: Option<String>,
    pub error: Option<String>,
}

pub struct NetManager {
    state_path: PathBuf,
    exclude: Vec<String>,
    ours_v4: Option<String>,
    ours_v6: Option<String>,
    pub status: Mutex<NetStatus>,
    lock: Mutex<()>,
}

fn split_servers(s: &str) -> Vec<String> {
    s.split([',', ' ', ';'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

fn vpn_name(a: &Adapter) -> Option<&'static str> {
    let text = format!("{} {}", a.name, a.description).to_ascii_lowercase();
    if text.contains("proton") {
        Some("Proton VPN")
    } else if text.contains("wireguard") || text.contains("wintun") {
        Some("WireGuard VPN")
    } else if text.contains("openvpn") || text.contains("tap-windows") {
        Some("OpenVPN")
    } else if text.contains("tailscale") {
        Some("Tailscale")
    } else {
        None
    }
}

pub fn load_state(path: &Path) -> State {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_state(path: &Path, st: &State) -> Result<()> {
    if st.adapters.is_empty() {
        let _ = std::fs::remove_file(path);
        return Ok(());
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(st)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl NetManager {
    /// `listen` decides which addresses adapters get; it must include port 53.
    pub fn new(state_path: PathBuf, exclude: Vec<String>, listen: &[std::net::SocketAddr]) -> NetManager {
        let pick = |v6: bool| {
            listen
                .iter()
                .find(|a| a.port() == 53 && a.is_ipv6() == v6)
                .map(|a| a.ip().to_string())
        };
        NetManager {
            state_path,
            exclude: exclude.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
            ours_v4: pick(false),
            ours_v6: pick(true),
            status: Mutex::new(NetStatus::default()),
            lock: Mutex::new(()),
        }
    }

    fn excluded(&self, a: &Adapter) -> bool {
        let text = format!("{} {}", a.name, a.description).to_ascii_lowercase();
        self.exclude.iter().any(|p| !p.is_empty() && text.contains(p.as_str()))
    }

    fn is_ours(&self, server: &str) -> bool {
        let s = server.trim();
        Some(s) == self.ours_v4.as_deref()
            || Some(s) == self.ours_v6.as_deref()
            || s.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Point every eligible adapter at MetrrGuard. Safe to call repeatedly.
    pub fn apply(&self) -> Result<()> {
        let _g = self.lock.lock();
        let Some(v4) = self.ours_v4.clone() else {
            anyhow::bail!("MetrrGuard isn't listening on port 53, so system DNS can't point at it");
        };
        let adapters = platform::list_adapters()?;
        let mut state = load_state(&self.state_path);
        let mut status = NetStatus {
            managing: true,
            ..Default::default()
        };
        let mut changed = false;

        for a in &adapters {
            if !a.is_up() {
                continue;
            }
            let info = AdapterInfo {
                name: a.name.clone(),
                description: a.description.clone(),
            };
            if let Some(v) = vpn_name(a) {
                status.vpn.get_or_insert_with(|| v.to_string());
            }
            if self.excluded(a) {
                status.skipped.push(info);
                continue;
            }
            // Compare IPv4 only: with IPv6 off, Windows lists placeholder fec0:: servers.
            let current_v4: Vec<&String> = a
                .current
                .iter()
                .filter(|s| s.parse::<std::net::Ipv4Addr>().is_ok())
                .collect();
            let already = current_v4.len() == 1 && current_v4[0] == &v4;
            if !state.adapters.contains_key(&a.guid) {
                // Remember what it had (minus our own addresses, in case a
                // previous run crashed after changing it and lost its state).
                let orig = Original {
                    name: a.name.clone(),
                    v4: split_servers(&a.static_v4).into_iter().filter(|s| !self.is_ours(s)).collect(),
                    v6: split_servers(&a.static_v6).into_iter().filter(|s| !self.is_ours(s)).collect(),
                };
                state.adapters.insert(a.guid.clone(), orig);
                save_state(&self.state_path, &state).context("saving dns-state.json")?;
            }
            if !already {
                tracing::info!("pointing adapter \"{}\" at MetrrGuard", a.name);
                platform::set_dns(a.index, std::slice::from_ref(&v4), self.ours_v6.as_slice())?;
                changed = true;
            }
            status.managed.push(info);
        }
        if changed {
            platform::flush_dns_cache();
        }
        *self.status.lock() = status;
        Ok(())
    }

    /// Put every adapter MetrrGuard changed back the way it was.
    pub fn restore(&self) -> Result<()> {
        let _g = self.lock.lock();
        restore_from(&self.state_path)?;
        *self.status.lock() = NetStatus::default();
        Ok(())
    }

    pub fn set_error(&self, e: Option<String>) {
        self.status.lock().error = e;
    }

    /// Refresh `vpn` / `skipped` without changing anything (used when not managing).
    pub fn observe(&self) {
        if let Ok(adapters) = platform::list_adapters() {
            let mut st = self.status.lock();
            st.vpn = adapters.iter().filter(|a| a.is_up()).find_map(vpn_name).map(str::to_string);
        }
    }
}

/// Restore adapters listed in a state file. Used by the service, the
/// `restore-dns` command and the uninstaller.
pub fn restore_from(state_path: &Path) -> Result<()> {
    let mut state = load_state(state_path);
    if state.adapters.is_empty() {
        return Ok(());
    }
    let adapters = platform::list_adapters()?;
    let mut errors = Vec::new();
    let guids: Vec<String> = state.adapters.keys().cloned().collect();
    for guid in guids {
        let orig = state.adapters[&guid].clone();
        match adapters.iter().find(|a| a.guid.eq_ignore_ascii_case(&guid)) {
            Some(a) => match platform::restore_dns(a.index, &orig.v4, &orig.v6) {
                Ok(()) => {
                    tracing::info!("restored DNS on adapter \"{}\"", a.name);
                    state.adapters.remove(&guid);
                }
                Err(e) => errors.push(format!("{}: {e:#}", orig.name)),
            },
            None => {
                // Adapter no longer exists; nothing to restore.
                state.adapters.remove(&guid);
            }
        }
    }
    save_state(state_path, &state)?;
    platform::flush_dns_cache();
    if !errors.is_empty() {
        anyhow::bail!("could not restore: {}", errors.join("; "));
    }
    Ok(())
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::winutil::{powershell, run};

    const LIST: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = foreach ($a in Get-NetAdapter) {
  $g = [string]$a.InterfaceGuid
  $v4 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" -Name NameServer).NameServer
  $v6 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g" -Name NameServer).NameServer
  $cur = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex | ForEach-Object { $_.ServerAddresses } | ForEach-Object { [string]$_ })
  [pscustomobject]@{
    index = [int]$a.ifIndex; name = [string]$a.Name; description = [string]$a.InterfaceDescription
    guid = $g; status = [string]$a.Status; static_v4 = [string]$v4; static_v6 = [string]$v6; current = $cur
  }
}
ConvertTo-Json -InputObject @($out) -Compress -Depth 3
"#;

    pub fn list_adapters() -> Result<Vec<Adapter>> {
        let out = powershell(LIST)?;
        let text = out.trim();
        if text.is_empty() || text == "null" {
            return Ok(Vec::new());
        }
        serde_json::from_str(text).with_context(|| format!("reading adapter list: {text}"))
    }

    fn set_family(family: &str, index: u32, servers: &[String]) -> Result<()> {
        let name = format!("name={index}");
        match servers.split_first() {
            None => run("netsh", &["interface", family, "set", "dnsservers", &name, "source=dhcp"]),
            Some((first, rest)) => {
                let addr = format!("address={first}");
                run(
                    "netsh",
                    &["interface", family, "set", "dnsservers", &name, "source=static", &addr, "register=primary", "validate=no"],
                )?;
                for (i, s) in rest.iter().enumerate() {
                    let addr = format!("address={s}");
                    let idx = format!("index={}", i + 2);
                    run("netsh", &["interface", family, "add", "dnsservers", &name, &addr, &idx, "validate=no"])?;
                }
                Ok(())
            }
        }
    }

    pub fn set_dns(index: u32, v4: &[String], v6: &[String]) -> Result<()> {
        set_family("ipv4", index, v4)?;
        if !v6.is_empty() {
            // IPv6 may be turned off on the adapter; that's fine.
            if let Err(e) = set_family("ipv6", index, v6) {
                tracing::debug!("ipv6 dns on adapter {index}: {e:#}");
            }
        }
        Ok(())
    }

    pub fn restore_dns(index: u32, v4: &[String], v6: &[String]) -> Result<()> {
        set_family("ipv4", index, v4)?;
        if let Err(e) = set_family("ipv6", index, v6) {
            tracing::debug!("ipv6 restore on adapter {index}: {e:#}");
        }
        Ok(())
    }

    pub fn flush_dns_cache() {
        let _ = run("ipconfig", &["/flushdns"]);
    }
}

#[cfg(not(windows))]
mod platform {
    //! Non-Windows builds (development/tests) never touch the network config.
    use super::*;

    pub fn list_adapters() -> Result<Vec<Adapter>> {
        Ok(Vec::new())
    }
    pub fn set_dns(_index: u32, _v4: &[String], _v6: &[String]) -> Result<()> {
        Ok(())
    }
    pub fn restore_dns(_index: u32, _v4: &[String], _v6: &[String]) -> Result<()> {
        Ok(())
    }
    pub fn flush_dns_cache() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, desc: &str) -> Adapter {
        Adapter {
            index: 1,
            name: name.into(),
            description: desc.into(),
            guid: "{x}".into(),
            status: "Up".into(),
            static_v4: String::new(),
            static_v6: String::new(),
            current: vec![],
        }
    }

    #[test]
    fn exclusions_and_vpn_names() {
        let listen = ["127.0.0.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()];
        let m = NetManager::new("x.json".into(), crate::config::Config::default_exclude_for_tests(), &listen);
        assert!(m.excluded(&adapter("ProtonVPN", "WireGuard Tunnel")));
        assert!(m.excluded(&adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter")));
        assert!(!m.excluded(&adapter("Ethernet", "Realtek PCIe 2.5GbE Family Controller")));
        assert!(!m.excluded(&adapter("Wi-Fi", "Intel(R) Wi-Fi 7 BE200")));
        assert_eq!(vpn_name(&adapter("ProtonVPN", "WireGuard Tunnel")), Some("Proton VPN"));
        assert!(m.is_ours("127.0.0.1") && m.is_ours("::1") && !m.is_ours("9.9.9.9"));
        assert_eq!(split_servers("1.1.1.1,8.8.8.8 9.9.9.9"), vec!["1.1.1.1", "8.8.8.8", "9.9.9.9"]);
        let no53 = NetManager::new("x.json".into(), vec![], &["127.0.0.1:5353".parse().unwrap()]);
        assert!(no53.apply().is_err());
    }

    #[test]
    fn state_file_round_trip_and_cleanup() {
        let dir = std::env::temp_dir().join(format!("metrrguard-net-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("dns-state.json");
        let mut st = State::default();
        st.adapters.insert(
            "{g}".into(),
            Original {
                name: "Ethernet".into(),
                v4: vec!["1.1.1.1".into()],
                v6: vec![],
            },
        );
        save_state(&p, &st).unwrap();
        assert_eq!(load_state(&p).adapters["{g}"].v4, vec!["1.1.1.1"]);
        // No adapters exist on this platform, so restore drops the entry and removes the file.
        restore_from(&p).unwrap();
        assert!(!p.exists());
        std::fs::remove_dir_all(dir).ok();
    }
}
