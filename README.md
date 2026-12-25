# MetrrGuard

A free ad, tracker and malware blocker for Windows that covers every app on your PC, not just the browser. It shows what each app is connecting to and lets you allow or block anything in one click. No account, no telemetry, no paid tier.

**[Download the latest version](https://github.com/resrge/metrr-guard/releases/latest)** · Windows 10 (1809 or later) and 11, 64-bit

Run the installer and the app opens with protection already on. It isn't code-signed yet, so Windows SmartScreen may warn you the first time: choose **More info → Run anyway**.

## Features

- **Works everywhere:** browsers, games, launchers and Windows itself
- **Live query log:** see every lookup and which app made it, with Allow and Block on each row
- **Filter lists:** HaGeZi Pro and a malware list are on by default; add OISD, StevenBlack or any list by URL
- **Your own rules:** block, allow, wildcards, per-app rules and custom addresses, with a cheat sheet in the app
- **Encrypted DNS:** Quad9, Cloudflare, Mullvad, AdGuard or Google
- **Tray icon:** pause for 5, 30 or 60 minutes when something breaks
- **Private:** your query log and settings stay on your PC

### What it can't do

MetrrGuard blocks by domain name, so it can't remove YouTube ads, ads a site serves from its own domain, or the empty boxes ads leave behind. A browser extension such as uBlock Origin handles those, and the two work well together.

## Your network settings

To cover every app, MetrrGuard points your network adapters' DNS at itself. It saves your original settings first and puts them back when you stop the service or uninstall. VPN and virtual adapters are left alone.

If websites ever stop loading, use **Start menu → MetrrGuard → Restore network DNS**.

## Troubleshooting

- **A site or app is broken:** pause from the tray, or find the blocked lookup in the Query log and click **Allow**.
- **Red shield, or the service won't start:** another program may be using port 53, such as Docker, Internet Connection Sharing or another DNS tool. The newest file in `C:\ProgramData\MetrrGuard\logs\` has the details.
- **A browser isn't being filtered:** turn off its own secure DNS (also called DNS over HTTPS) in its privacy settings. The Overview page warns you when it spots this.
- **You use a VPN:** most VPNs handle DNS themselves, so MetrrGuard sees little or nothing while one is connected. It picks up again when you disconnect.

Your settings, rules and logs are in `C:\ProgramData\MetrrGuard\`. The uninstaller asks whether to delete them.

## Build it yourself

You need [Rust](https://rustup.rs) with the Visual Studio C++ Build Tools, [Node.js](https://nodejs.org) 20 or later, and [Inno Setup](https://jrsoftware.org/isdl.php) 6 or 7. Then run:

```
build.cmd
```

The installer ends up in `dist\`.

| Folder | What's in it |
| --- | --- |
| `engine/` | Rule parser and matcher (Rust) |
| `service/` | Windows service: DNS resolver, query log, app detection (Rust) |
| `app/` | The window and tray icon (Electron) |
| `installer/` | Inno Setup script |
| `tests/` | End-to-end tests |

### Releasing your own fork

This project isn't taking contributions, but you're welcome to fork it and release your own version under the same license. Before you do:

- Set `UPDATE_REPO` in `app/src/main.js` to your repo. Otherwise your users will be offered this project's updates instead of yours.
- Give it its own name, and a new `AppId` in `installer/metrrguard.iss`, so the two don't install over each other.

## License

Copyright (C) 2026 RESRGE. MetrrGuard is free software under the [GNU General Public License](LICENSE), version 3 or any later version. You can use, change and share it. If you share your own version, you have to share its source code under the same license. It comes with no warranty.

## Credits

Filter lists come from [HaGeZi](https://github.com/hagezi/dns-blocklists), [OISD](https://oisd.nl) and [StevenBlack](https://github.com/StevenBlack/hosts). They are downloaded from their authors and keep their own licenses.
