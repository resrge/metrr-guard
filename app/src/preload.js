// Exposes a small, fixed API to the page. The page never sees the service token.
'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('metrrguard', {
  api: (method, route, body) => ipcRenderer.invoke('api', method, route, body),
  status: () => ipcRenderer.invoke('status:now'),
  onStatus: (fn) => ipcRenderer.on('status', (_e, s) => fn(s)),
  subscribeLive: (fn) => {
    const handler = (_e, ev) => fn(ev);
    ipcRenderer.on('live', handler);
    ipcRenderer.invoke('live:subscribe');
    return () => {
      ipcRenderer.removeListener('live', handler);
      ipcRenderer.invoke('live:unsubscribe');
    };
  },
  startService: () => ipcRenderer.invoke('service:start'),
  restoreDns: () => ipcRenderer.invoke('service:restore-dns'),
  getPrefs: () => ipcRenderer.invoke('prefs:get'),
  setPrefs: (patch) => ipcRenderer.invoke('prefs:set', patch),
  checkUpdate: (manual) => ipcRenderer.invoke('update:check', manual),
  installUpdate: (url) => ipcRenderer.invoke('update:install', url),
  skipUpdate: (version) => ipcRenderer.invoke('update:skip', version),
  openExternal: (url) => ipcRenderer.invoke('open:external', url),
  openDataDir: () => ipcRenderer.invoke('open:data-dir'),
  confirm: (opts) => ipcRenderer.invoke('confirm', opts),
});
