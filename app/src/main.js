// MetrrGuard - main process: window, tray, and the bridge to the MetrrGuard DNS service.
'use strict';

const { app, BrowserWindow, Tray, Menu, ipcMain, nativeImage, shell, dialog, Notification } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { execFile, spawn } = require('child_process');

const isDev = process.argv.includes('--dev');
const startHidden = process.argv.includes('--hidden');

const API = process.env.METRRGUARD_API || 'http://127.0.0.1:47853';
const DATA_DIR =
  process.env.METRRGUARD_DATA_DIR || path.join(process.env.ProgramData || 'C:\\ProgramData', 'MetrrGuard');
const UPDATE_REPO = 'resrge/metrr-guard'; // GitHub repo that publishes releases
const ASSETS = path.join(__dirname, '..', 'assets');

let win = null;
let tray = null;
let quitting = false;
let token = null;
let lastStatus = null;
let liveAbort = null;
let liveSubscribers = 0;
let pollTimer = null;

// ---------- local app settings (per user) ----------

const prefsFile = path.join(app.getPath('userData'), 'preferences.json');
const defaultPrefs = { closeToTray: true, theme: 'system', firstRunDone: false, lastUpdateCheck: 0, skipVersion: '' };
let prefs = { ...defaultPrefs };
try {
  prefs = { ...defaultPrefs, ...JSON.parse(fs.readFileSync(prefsFile, 'utf8')) };
} catch {
  // First start: carry window preferences over from the earlier "AppName" build.
  // firstRunDone stays false so "start with Windows" is registered under the new name.
  try {
    const old = JSON.parse(fs.readFileSync(path.join(app.getPath('appData'), 'AppName', 'preferences.json'), 'utf8'));
    for (const k of ['closeToTray', 'theme', 'trayHintShown']) if (k in old) prefs[k] = old[k];
  } catch {}
}
function savePrefs() {
  try {
    fs.mkdirSync(path.dirname(prefsFile), { recursive: true });
    fs.writeFileSync(prefsFile, JSON.stringify(prefs, null, 2));
  } catch {}
}

// ---------- service API ----------

function readToken() {
  try {
    token = fs.readFileSync(path.join(DATA_DIR, 'api.token'), 'utf8').trim();
  } catch {
    token = null;
  }
  return token;
}

async function apiCall(method, route, body) {
  const attempt = async () => {
    if (!token) readToken();
    if (!token) return { ok: false, status: 0, error: 'service-unreachable' };
    const res = await fetch(API + route, {
      method,
      headers: {
        Authorization: 'Bearer ' + token,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(8000),
    });
    let data = null;
    try {
      data = await res.json();
    } catch {}
    return { ok: res.ok, status: res.status, data, error: res.ok ? null : (data && data.error) || res.statusText };
  };
  try {
    let r = await attempt();
    if (r.status === 401) {
      // The service writes a new token each time it starts.
      token = null;
      r = await attempt();
    }
    return r;
  } catch (e) {
    token = null;
    return { ok: false, status: 0, error: 'service-unreachable' };
  }
}

// Server-sent events from /api/live, forwarded to the window as 'live' messages.
async function startLive() {
  if (liveAbort) return;
  const ctrl = new AbortController();
  liveAbort = ctrl;
  while (!ctrl.signal.aborted) {
    try {
      if (!token) readToken();
      if (!token) throw new Error('no token');
      const res = await fetch(API + '/api/live', {
        headers: { Authorization: 'Bearer ' + token, Accept: 'text/event-stream' },
        signal: ctrl.signal,
      });
      if (res.status === 401) {
        token = null;
        throw new Error('auth');
      }
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i;
        while ((i = buf.indexOf('\n\n')) >= 0) {
          const chunk = buf.slice(0, i);
          buf = buf.slice(i + 2);
          const data = chunk
            .split('\n')
            .filter((l) => l.startsWith('data:'))
            .map((l) => l.slice(5).trim())
            .join('\n');
          if (data && win && !win.isDestroyed()) {
            try {
              win.webContents.send('live', JSON.parse(data));
            } catch {}
          }
        }
      }
    } catch {}
    if (!ctrl.signal.aborted) await new Promise((r) => setTimeout(r, 2000));
  }
}

function stopLive() {
  if (liveAbort) liveAbort.abort();
  liveAbort = null;
}

// ---------- service control (needs administrator) ----------

function serviceExe() {
  const candidates = [
    path.join(path.dirname(process.execPath), 'service', 'metrrguard-dns.exe'),
    path.join(__dirname, '..', '..', 'target', 'release', 'metrrguard-dns.exe'),
  ];
  return candidates.find((p) => fs.existsSync(p)) || candidates[0];
}

// Run metrrguard-dns.exe with a UAC prompt and wait for it to finish.
function runElevated(args) {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve({ ok: false, error: 'Windows only' });
    const exe = serviceExe().replace(/'/g, "''");
    const argList = args.map((a) => `'${a.replace(/'/g, "''")}'`).join(',');
    const ps = `$p = Start-Process -FilePath '${exe}' -ArgumentList ${argList} -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode`;
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { windowsHide: true }, (err) => {
      if (err) resolve({ ok: false, error: err.code === 1 ? 'Cancelled or failed' : String(err.message || err) });
      else resolve({ ok: true });
    });
  });
}

// ---------- window ----------

function createWindow() {
  win = new BrowserWindow({
    width: 1180,
    height: 780,
    minWidth: 940,
    minHeight: 620,
    show: false,
    title: 'MetrrGuard',
    icon: path.join(ASSETS, 'icon.png'),
    backgroundColor: '#14161b',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  win.removeMenu();
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  win.once('ready-to-show', () => {
    if (!startHidden) win.show();
  });
  win.on('close', (e) => {
    if (!quitting && prefs.closeToTray) {
      e.preventDefault();
      win.hide();
      if (!prefs.trayHintShown && Notification.isSupported()) {
        new Notification({
          title: 'MetrrGuard is still protecting you',
          body: 'It keeps running in the system tray. Right-click the shield icon to pause or quit.',
          icon: path.join(ASSETS, 'icon.png'),
        }).show();
        prefs.trayHintShown = true;
        savePrefs();
      }
    }
  });
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  if (isDev) win.webContents.openDevTools({ mode: 'detach' });
}

function showWindow() {
  if (!win || win.isDestroyed()) createWindow();
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
}

// ---------- tray ----------

function trayState(s) {
  if (!s) return 'down';
  if (!s.protection.enabled) return 'off';
  if (!s.protection.filtering) return 'paused';
  return 'on';
}

function trayImage(state) {
  const img = nativeImage.createFromPath(path.join(ASSETS, `tray-${state}.png`));
  const img2 = nativeImage.createFromPath(path.join(ASSETS, `tray-${state}@2x.png`));
  if (!img2.isEmpty()) img.addRepresentation({ scaleFactor: 2, buffer: img2.toPNG() });
  return img;
}

function fmtTime(ms) {
  return new Date(ms).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}

function updateTray() {
  if (!tray) return;
  const s = lastStatus;
  const state = trayState(s);
  tray.setImage(trayImage(state));
  const tip = {
    on: 'MetrrGuard: protected',
    paused: s && s.protection.paused_until ? `MetrrGuard: paused until ${fmtTime(s.protection.paused_until)}` : 'MetrrGuard: paused',
    off: 'MetrrGuard: protection off',
    down: 'MetrrGuard: service not running',
  }[state];
  tray.setToolTip(tip);

  const pause = (minutes) => () => setProtection({ pause_minutes: minutes });
  const template = [
    { label: tip.replace('MetrrGuard: ', ''), enabled: false },
    { type: 'separator' },
    { label: 'Open MetrrGuard', click: showWindow },
    { type: 'separator' },
  ];
  if (state === 'down') {
    template.push({ label: 'Start the MetrrGuard service…', click: () => startService() });
  } else if (state === 'on') {
    template.push(
      { label: 'Pause for 5 minutes', click: pause(5) },
      { label: 'Pause for 30 minutes', click: pause(30) },
      { label: 'Pause for 1 hour', click: pause(60) },
      { label: 'Turn protection off', click: () => setProtection({ enabled: false }) }
    );
  } else if (state === 'paused') {
    template.push({ label: 'Resume protection', click: () => setProtection({ pause_minutes: 0 }) });
  } else {
    template.push({ label: 'Turn protection on', click: () => setProtection({ enabled: true }) });
  }
  template.push(
    { type: 'separator' },
    {
      label: 'Quit MetrrGuard window',
      sublabel: 'Blocking keeps running in the background',
      click: () => {
        quitting = true;
        app.quit();
      },
    }
  );
  tray.setContextMenu(Menu.buildFromTemplate(template));
}

async function setProtection(body) {
  const r = await apiCall('POST', '/api/protection', body);
  await poll();
  return r;
}

async function startService() {
  const r = await runElevated(['start']);
  setTimeout(poll, 1500);
  return r;
}

async function poll() {
  const r = await apiCall('GET', '/api/status');
  const next = r.ok ? r.data : null;
  const changed = JSON.stringify(trayState(next)) !== JSON.stringify(trayState(lastStatus)) ||
    (next && lastStatus && next.protection.paused_until !== lastStatus.protection.paused_until);
  lastStatus = next;
  if (changed) updateTray();
  if (win && !win.isDestroyed()) win.webContents.send('status', next);
  return next;
}

// ---------- updates (GitHub releases) ----------

function newer(a, b) {
  const pa = String(a).replace(/^v/, '').split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = String(b).replace(/^v/, '').split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0);
  }
  return false;
}

async function checkForUpdate(manual) {
  try {
    const res = await fetch(`https://api.github.com/repos/${UPDATE_REPO}/releases/latest`, {
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'MetrrGuard' },
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) return { ok: false, error: `GitHub answered ${res.status}` };
    const rel = await res.json();
    prefs.lastUpdateCheck = Date.now();
    savePrefs();
    const version = String(rel.tag_name || '').replace(/^v/, '');
    const asset = (rel.assets || []).find((a) => /\.exe$/i.test(a.name));
    const available = newer(version, app.getVersion()) && (manual || prefs.skipVersion !== version);
    return {
      ok: true,
      available,
      version,
      notes: rel.body || '',
      url: rel.html_url,
      download: asset ? asset.browser_download_url : null,
      size: asset ? asset.size : 0,
    };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
}

async function installUpdate(url) {
  if (!/^https:\/\/github\.com\//.test(url) && !/^https:\/\/objects\.githubusercontent\.com\//.test(url)) {
    return { ok: false, error: 'Unexpected download address' };
  }
  try {
    const res = await fetch(url, { redirect: 'follow' });
    if (!res.ok) return { ok: false, error: `Download failed (${res.status})` };
    const buf = Buffer.from(await res.arrayBuffer());
    const file = path.join(os.tmpdir(), `MetrrGuard-Setup-${Date.now()}.exe`);
    fs.writeFileSync(file, buf);
    // The installer stops the service, replaces files and starts everything again.
    spawn(file, ['/SILENT', '/SP-', '/NOCANCEL'], { detached: true, stdio: 'ignore' }).unref();
    quitting = true;
    setTimeout(() => app.quit(), 500);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
}

// ---------- IPC ----------

ipcMain.handle('api', (_e, method, route, body) => apiCall(method, route, body));
ipcMain.handle('live:subscribe', () => {
  liveSubscribers++;
  startLive();
});
ipcMain.handle('live:unsubscribe', () => {
  liveSubscribers = Math.max(0, liveSubscribers - 1);
  if (liveSubscribers === 0) stopLive();
});
ipcMain.handle('status:now', () => poll());
ipcMain.handle('service:start', () => startService());
ipcMain.handle('service:restore-dns', () => runElevated(['restore-dns']));
ipcMain.handle('prefs:get', () => ({
  ...prefs,
  openAtLogin: app.getLoginItemSettings().openAtLogin,
  version: app.getVersion(),
  dataDir: DATA_DIR,
  platform: process.platform,
}));
ipcMain.handle('prefs:set', (_e, patch) => {
  if ('openAtLogin' in patch) {
    app.setLoginItemSettings({ openAtLogin: !!patch.openAtLogin, args: ['--hidden'] });
    delete patch.openAtLogin;
  }
  prefs = { ...prefs, ...patch };
  savePrefs();
  return true;
});
ipcMain.handle('update:check', (_e, manual) => checkForUpdate(!!manual));
ipcMain.handle('update:install', (_e, url) => installUpdate(url));
ipcMain.handle('update:skip', (_e, version) => {
  prefs.skipVersion = version;
  savePrefs();
});
ipcMain.handle('open:external', (_e, url) => {
  if (/^https:\/\//.test(url)) shell.openExternal(url);
});
ipcMain.handle('open:data-dir', () => shell.openPath(DATA_DIR));
ipcMain.handle('confirm', async (_e, opts) => {
  const r = await dialog.showMessageBox(win, {
    type: opts.type || 'question',
    buttons: [opts.ok || 'OK', 'Cancel'],
    defaultId: 0,
    cancelId: 1,
    title: 'MetrrGuard',
    message: opts.message,
    detail: opts.detail || '',
  });
  return r.response === 0;
});

// ---------- start ----------

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => showWindow());
  app.setAppUserModelId('com.resrge.metrrguard');

  app.whenReady().then(async () => {
    if (!prefs.firstRunDone) {
      // Start with Windows by default; changeable in Settings.
      if (process.platform === 'win32') app.setLoginItemSettings({ openAtLogin: true, args: ['--hidden'] });
      prefs.firstRunDone = true;
      savePrefs();
    }
    tray = new Tray(trayImage('down'));
    tray.on('click', showWindow);
    updateTray();
    createWindow();
    await poll();
    pollTimer = setInterval(poll, 3000);
  });

  app.on('before-quit', () => {
    quitting = true;
    stopLive();
    if (pollTimer) clearInterval(pollTimer);
  });
  app.on('window-all-closed', () => {
    // Stay in the tray.
  });
}
