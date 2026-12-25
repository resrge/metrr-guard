# MetrrGuard

A free, system-wide ad, tracker and malware blocker for Windows. It filters DNS for every app on the PC (browsers, games, launchers, Windows itself), shows what each app is talking to, and lets you allow or block anything in one click.

## What you get

- **Installer.** It installs the app and the background service, points Windows at MetrrGuard, downloads the filter lists, and opens the app with protection already on.
- **MetrrGuard DNS service.** A Rust Windows service that does the filtering. It keeps running when the window is closed and starts with Windows.
- **MetrrGuard app.** Electron window plus a tray icon:
  - **Overview:** protection switch and pause options, 24-hour chart, most-blocked domains, per-app activity, and notices (for example, a VPN is connected or a browser is skipping MetrrGuard with its own secure DNS)
  - **Query log:** live, searchable, filterable by result and app; Allow / Block / Undo on every row
  - **Filter lists:** turn lists on/off, update now, add from a catalog (HaGeZi, OISD, StevenBlack) or by URL
  - **My rules:** editor with a cheat sheet, warnings for lines DNS can't apply, and a "test a domain" box
  - **Settings:** system DNS management, DNS server (Quad9, Cloudflare, Mullvad, AdGuard, Google), block mode, log history, update interval, start with Windows, theme, updates, restore DNS
  - **Tray:** green / amber / grey / red shield; pause 5 / 30 / 60 min, resume, turn off

## How it fits together

```
 apps ──> Windows DNS Client ──> 127.0.0.1:53 ──> MetrrGuard DNS service ──DoH──> Quad9 / Cloudflare …
                                                   │  filter engine, cache, CNAME check
                                                   │  SQLite query log, ETW app detection
                                                   │  adapter DNS switch + restore
                                                   └─ control API 127.0.0.1:47853 (token) <── MetrrGuard app (Electron, tray)
```

| Folder | What it is |
| --- | --- |
| `engine/` | Rust library: rule parser and matcher |
| `service/` | Rust program `metrrguard-dns.exe`: Windows service, resolver, query log, control API, adapter DNS management, app detection |
| `app/` | Electron app (plain JS/HTML/CSS) |
| `installer/` | Inno Setup script |
| `tests/` | End-to-end DNS and API tests (Python + a fake upstream) |
| `build.ps1` | Builds everything into `dist\MetrrGuard-Setup-<version>.exe` |

## Build the installer (Windows)

You need:
- **Rust** from https://rustup.rs (let it install the Visual Studio C++ Build Tools)
- **Node.js 20+**
- **Inno Setup 6 or 7** from https://jrsoftware.org/isdl.php

Then run:
```
build.cmd
```
Output: `dist\MetrrGuard-Setup-0.2.2.exe`. The script builds the service (`cargo build --release`), packages the app (`electron-builder --win --dir`), and compiles the installer. `-SkipService` / `-SkipApp` reuse an earlier build.

The build is unsigned, so Windows SmartScreen shows "unknown publisher" the first time.

## What the installer does

1. Stops any running MetrrGuard (for upgrades), copies files to `C:\Program Files\MetrrGuard`.
2. Runs `metrrguard-dns.exe install --start`, which:
   - registers the **MetrrGuard DNS Filter** service (automatic start, LocalSystem)
   - sets it to restart itself 5 s after a failure (up to 3 times a day)
   - starts it
3. The service starts answering DNS, points each connected network adapter at `127.0.0.1` / `::1`, and downloads the lists.
4. The app opens as you (not as admin), and is set to start in the tray when you sign in.

**Uninstalling** stops the service, which puts every adapter back to the DNS servers it had before. It then removes the service and asks whether to delete your settings, rules and log too.

## Upgrading from the "AppName" build

Install MetrrGuard over it. The installer stops the old service, copies your settings, rules, lists and query log to `C:\ProgramData\MetrrGuard`, and uninstalls AppName. If the copy fails, it stops without removing anything.

## Safety net for your network settings

MetrrGuard changes adapter DNS settings, so it is careful about putting them back:
- Before changing an adapter, it saves that adapter's original DNS servers to `C:\ProgramData\MetrrGuard\dns-state.json`.
- Stopping the service restores them. Shutting Windows down does not, because the service starts again at boot.
- VPN and virtual adapters are never touched: Proton, WireGuard, OpenVPN, Tailscale, ZeroTier, Hyper-V/WSL, VirtualBox and VMware. You can edit the list in `metrrguard.toml`.
- If websites ever stop loading, any of these puts things back:
  - Start menu → **MetrrGuard → Restore network DNS**
  - In the app: **Settings → About → Restore…** (or the button on the "service isn't running" screen)
  - `metrrguard-dns.exe restore-dns` from an admin terminal

## Where things are

| Path | What |
| --- | --- |
| `C:\Program Files\MetrrGuard\` | App and `service\metrrguard-dns.exe` |
| `C:\ProgramData\MetrrGuard\metrrguard.toml` | Settings (the app edits these for you) |
| `C:\ProgramData\MetrrGuard\user-rules.txt` | Your rules |
| `C:\ProgramData\MetrrGuard\lists\` | Downloaded lists |
| `C:\ProgramData\MetrrGuard\querylog.db` | Query log (SQLite, 7 days by default) |
| `C:\ProgramData\MetrrGuard\logs\` | Service log, one file per day, 7 kept |
| `C:\ProgramData\MetrrGuard\api.token` | New random token each time the service starts; the app reads it |

## Command line

`metrrguard-dns.exe` (admin for the service commands):

```
run [--quiet] [--manage-dns]   run in a console instead of as the service
install [--start]              register (or update) the service
uninstall                      stop + remove the service, restore DNS
start | stop | status          control the service
restore-dns                    put adapters back the way they were
check <domain> [--app x.exe]   what the rules decide for a domain
update                         download all enabled lists now
data-dir                       print the data folder
```

## App detection

Every lookup reaches MetrrGuard from the Windows DNS Client service, so the packet itself doesn't say which app asked. The service reads the **Microsoft-Windows-DNS-Client** event trace instead. When an app asks Windows for a name, that event names the app's process, and MetrrGuard matches it to the lookup. This powers the app column in the log, the per-app chart, and `$app=` rules. It needs the service (admin), so it is off in console mode unless you pass `--manage-dns`.

## Updates

The app checks `https://api.github.com/repos/resrge/metrr-guard/releases/latest` once a day (set `UPDATE_REPO` in `app/src/main.js` if the repo name differs). If a newer release has an `.exe` asset, the app shows a banner. **Install update** downloads it and runs it silently; the installer stops the service, replaces the files and starts everything again.

## Publishing to GitHub

```
powershell -ExecutionPolicy Bypass -File .\publish.ps1
```
Builds the installer, creates `resrge/metrr-guard` if it doesn't exist, pushes the source, and attaches the installer to a draft release. The app only offers an update once you publish that release. Raise the version in `app/package.json`, `Cargo.toml` and `installer/metrrguard.iss` for each new one.

## Development

```
cargo test                                    # engine + service unit tests
cargo run -p metrrguard-dns -- --config tests/test-config.toml run
cd app && npm install && npm start            # app against a running service
```
When the service runs from a config outside ProgramData, point the app at its folder with `METRRGUARD_DATA_DIR=<folder>`. End-to-end tests (need `pip install dnslib` and HaGeZi Pro saved as `tests/lists/hagezi-pro.txt`):
```
python tests/mock_upstream.py 5399
metrrguard-dns --config tests/test-config.toml run
python tests/run_e2e.py && python tests/run_api.py
```

## Troubleshooting

- **Service won't start / red shield:** read the newest file in `C:\ProgramData\MetrrGuard\logs\`. A common cause is another program already using port 53 (Internet Connection Sharing, Docker, another DNS tool). `netstat -ano | findstr :53` shows which one.
- **A browser isn't filtered:** turn off its own secure DNS. In Chrome / Edge / Brave: Settings → Privacy and security → Security → Use secure DNS. Firefox is handled automatically. The Overview page warns you when it spots this.
- **Proton VPN connected:** Proton handles DNS while it's on (NetShield blocks ads then). MetrrGuard shows a notice and picks up again when you disconnect.
- **A site is broken:** pause from the tray, or find the blocked lookup in the Query log and click **Allow**.

## License

Not chosen yet. Filter lists are downloaded from their authors and keep their own licenses.
