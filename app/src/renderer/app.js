// MetrrGuard window. Plain JS; talks to the service only through window.metrrguard (preload).
'use strict';

const A = window.metrrguard;
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const state = { page: 'overview', status: undefined, prefs: null, view: null };

// ---------- formatting ----------

const nf = new Intl.NumberFormat();
function num(n) {
  n = Number(n || 0);
  if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + 'M';
  if (n >= 1e4) return (n / 1e3).toFixed(n >= 1e5 ? 0 : 1) + 'k';
  return nf.format(n);
}
function pct(a, b) {
  return b ? ((100 * a) / b).toFixed(a / b >= 0.1 ? 0 : 1) + '%' : '0%';
}
function clock(ms) {
  return new Date(ms).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', second: '2-digit' });
}
function hm(ms) {
  return new Date(ms).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}
function ago(ms) {
  if (!ms) return 'never';
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s / 60) + ' min ago';
  if (s < 86400) return Math.floor(s / 3600) + ' h ago';
  return Math.floor(s / 86400) + ' d ago';
}
function bytes(n) {
  if (!n) return '';
  if (n > 1e6) return (n / 1e6).toFixed(1) + ' MB';
  return Math.round(n / 1e3) + ' KB';
}

function toast(msg, error) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'show' + (error ? ' error' : '');
  clearTimeout(toast.t);
  toast.t = setTimeout(() => (t.className = ''), 2600);
}

async function api(method, route, body) {
  const r = await A.api(method, route, body);
  if (!r.ok && r.error !== 'service-unreachable') toast(r.error || 'Something went wrong', true);
  return r;
}

const ICON = {
  info: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-6h2zm0-8h-2V7h2z"/></svg>',
  warn: '<svg class="ico" viewBox="0 0 24 24"><path d="M1 21h22L12 2zm12-3h-2v-2h2zm0-4h-2v-4h2z"/></svg>',
};

// ---------- theme ----------

function applyTheme() {
  const t = state.prefs?.theme || 'system';
  const dark = t === 'dark' || (t === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
}
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);

// ---------- status helpers ----------

function protState(s) {
  if (!s) return 'down';
  if (!s.protection.enabled) return 'off';
  if (!s.protection.filtering) return 'paused';
  return 'on';
}

function updateSide() {
  const s = state.status;
  const st = protState(s);
  const label = { on: 'Protected', paused: 'Paused', off: 'Protection off', down: 'Service stopped' }[st];
  const el = $('#side-status');
  el.className = 'pill ' + st;
  el.querySelector('span').textContent = label;
  $('#side-version').textContent = state.prefs ? `Version ${state.prefs.version}` : '';
}

async function setProtection(body) {
  const r = await api('POST', '/api/protection', body);
  state.status = await A.status();
  updateSide();
  state.view?.onStatus?.(state.status);
  return r;
}

async function startService() {
  toast('Starting the MetrrGuard service…');
  const r = await A.startService();
  if (!r.ok) toast(r.error || 'Could not start the service', true);
  setTimeout(async () => {
    state.status = await A.status();
    updateSide();
    render();
  }, 1500);
}

async function restoreDns() {
  const ok = await A.confirm({
    message: 'Restore your network DNS settings?',
    detail: 'This puts your network adapters back to the DNS servers they had before MetrrGuard. Use it if websites stop loading while the MetrrGuard service is stopped.',
    ok: 'Restore',
  });
  if (!ok) return;
  const r = await A.restoreDns();
  toast(r.ok ? 'Network DNS settings restored' : r.error || 'Could not restore', !r.ok);
}

function downScreen(el) {
  el.innerHTML = `
    <div class="down-screen">
      <img src="../../assets/tray-down@2x.png" alt="" />
      <h1>The MetrrGuard service isn't running</h1>
      <p>The service does the blocking in the background. Start it to turn protection back on. Windows will ask for permission.</p>
      <div class="row" style="justify-content:center">
        <button class="btn primary" id="start-svc">Start the service</button>
        <button class="btn" id="restore-dns">Restore network DNS</button>
      </div>
      <p class="small" style="margin-top:22px">If websites aren't loading and the service won't start, <b>Restore network DNS</b> puts your normal settings back.</p>
    </div>`;
  $('#start-svc', el).onclick = startService;
  $('#restore-dns', el).onclick = restoreDns;
}

// ---------- pages ----------

const pages = {};

pages.overview = (el) => {
  let stats = null;
  let menuOpen = false;

  el.innerHTML = `
    <div class="stack">
      <div class="card hero" id="hero"></div>
      <div class="stack" id="notices"></div>
      <div class="grid tiles" id="tiles"></div>
      <div class="card">
        <h2>Last 24 hours <span class="legend"><span><i style="background:var(--grey-soft);border:1px solid var(--faint)"></i>Lookups</span><span><i style="background:var(--accent)"></i>Blocked</span></span></h2>
        <div class="chart" id="chart"></div>
      </div>
      <div class="grid two">
        <div class="card"><h2>Most blocked <span class="muted">24 h</span></h2><div class="toplist" id="top-blocked"></div></div>
        <div class="card"><h2>Apps <span class="muted">lookups · blocked</span></h2><div class="toplist" id="top-apps"></div></div>
      </div>
    </div>`;

  function hero() {
    const s = state.status;
    const st = protState(s);
    const h = $('#hero', el);
    h.className = 'card hero ' + st;
    const firstRun = s && s.filter.domains === 0 && (s.filter.updating || s.filter.lists_missing.length);
    const title = {
      on: firstRun ? 'Getting ready…' : "You're protected",
      paused: 'Protection paused',
      off: 'Protection is off',
    }[st];
    const sub = {
      on: firstRun
        ? 'Downloading filter lists. Blocking starts in a few seconds.'
        : `Blocking ads, trackers and malware for every app · ${num(s.filter.domains)} domains on your lists`,
      paused: s.protection.paused_until ? `Everything is allowed until ${hm(s.protection.paused_until)}.` : 'Everything is allowed.',
      off: 'Lookups go straight to your DNS server without filtering.',
    }[st];
    const icon = { on: 'icon.png', paused: 'tray-paused@2x.png', off: 'tray-off@2x.png' }[st];
    h.innerHTML = `
      <img class="shield" src="../../assets/${icon}" alt="" />
      <div><h1>${title}</h1><p>${esc(sub)}</p></div>
      <div class="actions">
        ${st === 'paused' ? '<button class="btn primary" id="resume">Resume now</button>' : ''}
        ${st === 'on' ? '<button class="btn" id="pause">Pause ▾</button>' : ''}
        <label class="switch big" title="Protection on/off"><input type="checkbox" id="prot" ${s.protection.enabled ? 'checked' : ''}/><span></span></label>
        ${menuOpen ? `<div class="menu" id="pause-menu">
          <button data-m="5">Pause for 5 minutes</button>
          <button data-m="30">Pause for 30 minutes</button>
          <button data-m="60">Pause for 1 hour</button>
          <button data-m="240">Pause for 4 hours</button>
          <hr/><button data-off>Turn off until I turn it back on</button></div>` : ''}
      </div>`;
    $('#prot', h).onchange = (e) => setProtection({ enabled: e.target.checked });
    const resume = $('#resume', h);
    if (resume) resume.onclick = () => setProtection({ pause_minutes: 0 });
    const pause = $('#pause', h);
    if (pause)
      pause.onclick = (e) => {
        e.stopPropagation();
        menuOpen = !menuOpen;
        hero();
      };
    $$('#pause-menu button', h).forEach((b) => {
      b.onclick = () => {
        menuOpen = false;
        if (b.dataset.off !== undefined) setProtection({ enabled: false });
        else setProtection({ pause_minutes: Number(b.dataset.m) });
      };
    });
  }
  const closeMenu = () => {
    if (menuOpen) {
      menuOpen = false;
      hero();
    }
  };
  document.addEventListener('click', closeMenu);

  function notices() {
    const s = state.status;
    const out = [];
    const sd = s.system_dns;
    if (sd.vpn) {
      out.push(['info', `${esc(sd.vpn)} is connected`, `While it's on, ${esc(sd.vpn)} handles DNS for your connection, so MetrrGuard sees fewer lookups. ${sd.vpn === 'Proton VPN' ? 'NetShield keeps blocking ads during that time.' : ''}`]);
    }
    if (sd.error) out.push(['error', "Couldn't point Windows at MetrrGuard", esc(sd.error)]);
    else if (sd.available && !sd.enabled)
      out.push(['warn', "Windows isn't using MetrrGuard", 'System DNS management is off in Settings, so apps only get filtered if you set DNS to 127.0.0.1 yourself.', 'settings']);
    else if (sd.available && sd.enabled && sd.managing && sd.managed.length === 0 && !sd.vpn)
      out.push(['warn', 'No network adapter to protect', 'MetrrGuard found no connected adapter it can use. VPN and virtual adapters are left alone.']);
    for (const d of s.doh_bypass || []) {
      if (Date.now() - d.last_seen > 6 * 3600e3) continue;
      const who = d.app ? esc(d.app) : 'An app';
      const fix = /chrome|msedge|brave|opera|vivaldi/i.test(d.app || '')
        ? 'Turn off <b>Use secure DNS</b> in the browser\'s Privacy and security settings.'
        : /firefox/i.test(d.app || '')
          ? 'In Firefox settings, set <b>DNS over HTTPS</b> to Off.'
          : 'If it is a browser, turn off its secure DNS setting.';
      out.push(['warn', `${who} may be skipping MetrrGuard`, `It looked up <span class="mono">${esc(d.host)}</span>, a secure-DNS server, so it may send its lookups around MetrrGuard. ${fix}`]);
    }
    const failing = s.filter.lists_missing.length && !s.filter.updating && s.filter.domains > 0;
    if (failing) out.push(['warn', 'Some lists aren\'t downloaded yet', esc(s.filter.lists_missing.join(', ')), 'lists']);
    $('#notices', el).innerHTML = out
      .map(
        ([kind, title, body, link]) => `
      <div class="notice ${kind}">${ICON[kind === 'info' ? 'info' : 'warn']}
        <div><b>${title}</b><p>${body}</p></div>
        ${link ? `<button class="btn sm" data-go="${link}">Open ${link === 'lists' ? 'lists' : 'settings'}</button>` : ''}
      </div>`
      )
      .join('');
    $$('#notices [data-go]', el).forEach((b) => (b.onclick = () => go(b.dataset.go)));
  }

  function tiles() {
    const s = stats;
    const st = state.status;
    $('#tiles', el).innerHTML = [
      ['Lookups', num(s.total), 'in the last 24 hours'],
      ['Blocked', num(s.blocked), `${pct(s.blocked, s.total)} of lookups`, 'accent'],
      ['Answered from cache', pct(s.cached, s.total), `${num(s.cached)} lookups`],
      ['Average response', s.avg_ms ? s.avg_ms.toFixed(s.avg_ms < 10 ? 1 : 0) + ' ms' : '—', st.upstreams[0] ? 'via ' + esc(st.upstreams[0]) : ''],
    ]
      .map(([l, v, sub, cls]) => `<div class="card tile"><div class="label">${l}</div><div class="value ${cls || ''}">${v}</div><div class="sub">${sub}</div></div>`)
      .join('');
  }

  function chart() {
    const box = $('#chart', el);
    const hours = stats.hourly;
    const max = Math.max(1, ...hours.map((h) => h.total));
    const W = 1000, H = 150, n = hours.length, gap = 6;
    const bw = (W - gap * (n - 1)) / n;
    const y = (v) => H - (v / max) * (H - 8);
    let bars = '';
    hours.forEach((h, i) => {
      const x = i * (bw + gap);
      bars += `<rect class="hover-col" x="${x - gap / 2}" y="0" width="${bw + gap}" height="${H}" data-i="${i}" rx="4"/>`;
      if (h.total) bars += `<rect class="bar-total" x="${x}" y="${y(h.total)}" width="${bw}" height="${H - y(h.total)}" rx="3" pointer-events="none"/>`;
      if (h.blocked) bars += `<rect class="bar-blocked" x="${x}" y="${y(h.blocked)}" width="${bw}" height="${H - y(h.blocked)}" rx="3" pointer-events="none"/>`;
      if (i % 4 === 0 || i === n - 1)
        bars += `<text class="axis" x="${x + bw / 2}" y="${H + 16}" text-anchor="middle">${new Date(h.ts).toLocaleTimeString([], { hour: 'numeric' })}</text>`;
    });
    box.innerHTML = `<svg viewBox="0 -4 ${W} ${H + 22}" preserveAspectRatio="none">${bars}</svg>`;
    const tip = document.createElement('div');
    tip.className = 'tip';
    tip.style.display = 'none';
    box.appendChild(tip);
    $$('.hover-col', box).forEach((r) => {
      r.onmouseenter = () => {
        const h = hours[r.dataset.i];
        tip.innerHTML = `<b>${hm(h.ts)}–${hm(h.ts + 3600e3)}</b><br>${nf.format(h.total)} lookups · ${nf.format(h.blocked)} blocked`;
        tip.style.display = 'block';
        const rect = r.getBoundingClientRect();
        const b = box.getBoundingClientRect();
        tip.style.left = Math.min(b.width - 190, Math.max(0, rect.left - b.left - 60)) + 'px';
        tip.style.top = '-8px';
      };
      r.onmouseleave = () => (tip.style.display = 'none');
    });
  }

  function tops() {
    const tb = stats.top_blocked;
    const maxb = Math.max(1, ...tb.map((t) => t.count));
    $('#top-blocked', el).innerHTML = tb.length
      ? tb
          .map(
            (t) => `<div class="item"><span class="name selectable" title="${esc(t.name)}">${esc(t.name)}</span>
              <button class="btn sm" data-allow="${esc(t.name)}">Allow</button><span class="count">${num(t.count)}</span>
              <div class="barbg"><b style="width:${(100 * t.count) / maxb}%"></b></div></div>`
          )
          .join('')
      : '<div class="empty">Nothing blocked yet.</div>';
    $$('[data-allow]', el).forEach(
      (b) =>
        (b.onclick = async () => {
          const r = await api('POST', '/api/rules/quick', { domain: b.dataset.allow, action: 'allow' });
          if (r.ok) toast(`${b.dataset.allow} is now allowed`);
        })
    );
    const ta = stats.top_apps;
    const maxa = Math.max(1, ...ta.map((t) => t.total));
    $('#top-apps', el).innerHTML = ta.length
      ? ta
          .map(
            (t) => `<div class="item"><span class="name" title="${esc(t.name)}">${esc(t.name)}</span>
              <span class="count">${num(t.total)}</span><span class="count" style="min-width:52px;text-align:right">${num(t.blocked)} · ${pct(t.blocked, t.total)}</span>
              <div class="barbg"><b class="apps" style="width:${(100 * t.total) / maxa}%"></b></div></div>`
          )
          .join('')
      : `<div class="empty">${state.status.app_detection ? 'No app activity yet.' : 'App detection starts when MetrrGuard runs as the Windows service.'}</div>`;
  }

  async function loadStats() {
    const r = await A.api('GET', '/api/stats?hours=24&top=8');
    if (!r.ok) return;
    stats = r.data;
    tiles();
    chart();
    tops();
  }

  function onStatus(s) {
    if (!s) return render();
    hero();
    notices();
  }

  onStatus(state.status);
  loadStats();
  const t = setInterval(loadStats, 10000);
  return {
    onStatus,
    cleanup: () => {
      clearInterval(t);
      document.removeEventListener('click', closeMenu);
    },
  };
};

pages.log = (el) => {
  let rows = [];
  let filter = 'all';
  let search = '';
  let appFilter = '';
  let live = true;
  let unsub = null;
  let oldest = null;
  const ALLOWED = ['allowed', 'cached', 'excepted', 'rewritten', 'local'];

  el.innerHTML = `
    <div class="page-head"><div><h1>Query log</h1><p>Every lookup on this PC, newest first. Allow or block a domain with one click.</p></div></div>
    <div class="toolbar">
      <input type="text" id="search" placeholder="Search domains…" />
      <div class="seg" id="filter"><button data-f="all" class="on">All</button><button data-f="blocked">Blocked</button><button data-f="allowed">Allowed</button></div>
      <select id="app"><option value="">All apps</option></select>
      <div class="grow"></div>
      <button class="btn ghost" id="live"><span class="live-dot"></span>&nbsp;Live</button>
      <button class="btn ghost" id="clear">Clear log</button>
    </div>
    <div class="table-wrap">
      <table>
        <colgroup><col style="width:104px"><col><col style="width:62px"><col style="width:150px"><col style="width:100px"><col style="width:26%"><col style="width:90px"></colgroup>
        <thead><tr><th>Time</th><th>Domain</th><th>Type</th><th>App</th><th>Result</th><th>Rule</th><th></th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
      <div class="more" id="more"></div>
    </div>`;

  const label = { allowed: 'Allowed', cached: 'Cached', blocked: 'Blocked', rewritten: 'Rewritten', failed: 'Failed', excepted: 'Allowed', local: 'Local' };

  function matches(r) {
    if (filter === 'blocked' && r.result !== 'blocked') return false;
    if (filter === 'allowed' && !ALLOWED.includes(r.result)) return false;
    if (search && !r.domain.includes(search.toLowerCase())) return false;
    if (appFilter && r.app !== appFilter) return false;
    return true;
  }

  function rowHtml(r, fresh) {
    let rule = '';
    if (r.rule) rule = `<span class="mono" title="${esc(r.rule)}">${esc(r.rule)}</span> <span class="muted small">${esc(r.source || '')}</span>`;
    else if (r.result === 'failed') rule = '<span class="muted small">No upstream answered</span>';
    else if (r.upstream) rule = `<span class="muted small">via ${esc(r.upstream)}</span>`;
    let act = '';
    if (r.result === 'blocked') act = `<button class="btn sm" data-a="allow" data-d="${esc(r.domain)}">Allow</button>`;
    else if (r.result === 'excepted' && r.source === 'User rules') act = `<button class="btn sm" data-a="remove" data-d="${esc(r.domain)}">Undo allow</button>`;
    else if (r.result !== 'local') act = `<button class="btn sm" data-a="block" data-d="${esc(r.domain)}">Block</button>`;
    const cname = r.cname ? `<span class="via" title="Hidden behind ${esc(r.cname)}">via ${esc(r.cname)}</span>` : '';
    return `<tr class="${fresh ? 'fresh' : ''}">
      <td class="muted">${clock(r.ts)}</td>
      <td class="domain" title="${esc(r.domain)}">${esc(r.domain)}${cname}</td>
      <td class="muted">${esc(r.qtype)}</td>
      <td title="${esc(r.app || '')}">${r.app ? esc(r.app) : '<span class="muted">—</span>'}</td>
      <td><span class="badge ${r.result}">${label[r.result] || r.result}</span></td>
      <td>${rule}</td>
      <td class="act">${act}</td></tr>`;
  }

  function draw() {
    const shown = rows.filter(matches);
    $('#rows', el).innerHTML = shown.length
      ? shown.map((r) => rowHtml(r)).join('')
      : `<tr><td colspan="7" class="empty">${state.status ? 'No lookups match.' : 'The service isn\'t running.'}</td></tr>`;
    $('#more', el).innerHTML = oldest ? '<button class="btn sm" id="older">Load older</button>' : '';
    const older = $('#older', el);
    if (older) older.onclick = () => load(true);
  }

  async function load(more) {
    const q = new URLSearchParams({ limit: '300' });
    if (filter === 'blocked') q.set('result', 'blocked');
    if (filter === 'allowed') q.set('result', ALLOWED.join(','));
    if (search) q.set('search', search);
    if (appFilter) q.set('app', appFilter);
    if (more && oldest) q.set('before', oldest);
    const r = await A.api('GET', '/api/log?' + q);
    if (!r.ok) return draw();
    rows = more ? rows.concat(r.data) : r.data;
    oldest = r.data.length === 300 ? r.data[r.data.length - 1].id : null;
    draw();
  }

  async function loadApps() {
    const r = await A.api('GET', '/api/stats?hours=168&top=30');
    if (!r.ok) return;
    const sel = $('#app', el);
    sel.innerHTML = '<option value="">All apps</option>' + r.data.top_apps.map((a) => `<option>${esc(a.name)}</option>`).join('');
    sel.value = appFilter;
  }

  $('#rows', el).onclick = async (e) => {
    const b = e.target.closest('button[data-a]');
    if (!b) return;
    const r = await api('POST', '/api/rules/quick', { domain: b.dataset.d, action: b.dataset.a });
    if (r.ok) toast({ allow: `${b.dataset.d} allowed`, block: `${b.dataset.d} blocked`, remove: `Removed your rule for ${b.dataset.d}` }[b.dataset.a]);
  };
  let st;
  $('#search', el).oninput = (e) => {
    clearTimeout(st);
    st = setTimeout(() => {
      search = e.target.value.trim();
      load();
    }, 250);
  };
  $$('#filter button', el).forEach(
    (b) =>
      (b.onclick = () => {
        $$('#filter button', el).forEach((x) => x.classList.toggle('on', x === b));
        filter = b.dataset.f;
        load();
      })
  );
  $('#app', el).onchange = (e) => {
    appFilter = e.target.value;
    load();
  };
  $('#live', el).onclick = () => {
    live = !live;
    $('#live .live-dot', el).classList.toggle('off', !live);
    if (live) load();
  };
  $('#clear', el).onclick = async () => {
    if (!(await A.confirm({ message: 'Clear the query log?', detail: 'This deletes the lookup history. Your rules and lists are not affected.', ok: 'Clear' }))) return;
    const r = await api('POST', '/api/log/clear');
    if (r.ok) {
      rows = [];
      oldest = null;
      draw();
    }
  };

  unsub = A.subscribeLive((ev) => {
    if (!live || !matches(ev)) return;
    rows.unshift(ev);
    if (rows.length > 1500) rows.length = 1500;
    const tb = $('#rows', el);
    if (tb.querySelector('td.empty')) tb.innerHTML = '';
    tb.insertAdjacentHTML('afterbegin', rowHtml(ev, true));
    while (tb.children.length > 1500) tb.lastElementChild.remove();
  });

  load();
  loadApps();
  return { cleanup: () => unsub && unsub(), onStatus: (s) => !s && draw() };
};

const CATALOG = [
  { name: 'HaGeZi Light', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt', tag: '', desc: 'Small and safe. Blocks the most common ads and trackers.' },
  { name: 'HaGeZi Normal', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt', tag: '', desc: 'All-round protection with very few broken sites.' },
  { name: 'HaGeZi Pro', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt', tag: 'rec', desc: 'Recommended. Broad ad, tracker and badware blocking.' },
  { name: 'HaGeZi Pro++', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt', tag: 'strict', desc: 'More aggressive. Occasionally needs an allow rule.' },
  { name: 'HaGeZi Ultimate', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt', tag: 'strict', desc: 'Strictest. Expect to allow a few things by hand.' },
  { name: 'HaGeZi Threat Intelligence Feeds', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt', tag: 'rec', desc: 'Malware, phishing and scam domains (compact version).' },
  { name: 'HaGeZi Threat Intelligence Feeds (full)', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt', tag: '', desc: 'The full threat feed. Larger, catches more.' },
  { name: 'OISD Small', url: 'https://small.oisd.nl', tag: '', desc: 'Popular list focused on never breaking sites.' },
  { name: 'OISD Big', url: 'https://big.oisd.nl', tag: '', desc: 'OISD\'s full list. Wide coverage, low false positives.' },
  { name: 'StevenBlack Unified Hosts', url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts', tag: '', desc: 'Classic hosts file of ads and malware.' },
];

pages.lists = (el) => {
  let data = null;
  el.innerHTML = `
    <div class="page-head">
      <div><h1>Filter lists</h1><p id="lists-sub">Lists of domains to block. They refresh automatically.</p></div>
      <button class="btn" id="update">Update now</button>
    </div>
    <div class="stack">
      <div class="card" style="padding:0" id="mine"></div>
      <div class="card"><h2>Add lists</h2><div class="catalog" id="catalog"></div>
        <h2 style="margin-top:22px">Add by address</h2>
        <form class="row" id="custom"><input type="text" id="c-name" placeholder="Name" style="width:220px" /><input type="url" id="c-url" class="grow" placeholder="https://… (hosts file, domain list or Adblock-style DNS list)" /><button class="btn primary">Add list</button></form>
      </div>
    </div>`;

  function draw() {
    const lists = data.lists;
    $('#lists-sub', el).textContent = `Lists of domains to block. They refresh every ${data.update_interval_hours} hours.`;
    $('#update', el).disabled = data.updating;
    $('#update', el).textContent = data.updating ? 'Updating…' : 'Update now';
    $('#mine', el).innerHTML = lists.length
      ? lists
          .map(
            (l) => `<div class="list-row">
        <label class="switch"><input type="checkbox" data-i="${l.index}" ${l.enabled ? 'checked' : ''}/><span></span></label>
        <div style="min-width:0">
          <div class="title">${esc(l.name)}</div>
          <div class="meta">
            ${l.enabled ? (l.rules != null ? `<span>${nf.format(l.rules)} rules</span>` : data.updating ? '<span>Downloading…</span>' : '<span>Not downloaded yet</span>') : '<span>Off</span>'}
            ${l.size ? `<span>${bytes(l.size)}</span>` : ''}
            ${l.updated ? `<span>Changed ${ago(l.updated)}</span>` : ''}
            ${l.checked ? `<span>Checked ${ago(l.checked)}</span>` : ''}
            ${l.error ? `<span class="err">Last update failed: ${esc(l.error)}</span>` : ''}
          </div>
          <div class="url">${esc(l.url || l.path || '')}</div>
        </div>
        <span></span>
        <button class="btn ghost sm danger" data-del="${l.index}" title="Remove">Remove</button>
      </div>`
          )
          .join('')
      : '<div class="empty">No lists. Add one below — without lists, MetrrGuard only applies your own rules.</div>';
    const have = new Set(lists.map((l) => l.url));
    $('#catalog', el).innerHTML = CATALOG.map(
      (c) => `<div class="cat"><div class="title">${esc(c.name)} ${c.tag === 'rec' ? '<span class="tag rec">Recommended</span>' : c.tag === 'strict' ? '<span class="tag strict">Strict</span>' : ''}</div>
        <p>${esc(c.desc)}</p>
        <div>${have.has(c.url) ? '<button class="btn sm" disabled>Added ✓</button>' : `<button class="btn sm" data-add="${esc(c.url)}" data-name="${esc(c.name)}">Add</button>`}</div></div>`
    ).join('');
    $$('[data-i]', el).forEach((s) => (s.onchange = () => edit(s.dataset.i, { enabled: s.checked })));
    $$('[data-del]', el).forEach(
      (b) =>
        (b.onclick = async () => {
          const l = data.lists.find((x) => x.index == b.dataset.del);
          if (!(await A.confirm({ message: `Remove ${l.name}?`, ok: 'Remove' }))) return;
          await api('DELETE', `/api/lists/${b.dataset.del}`);
          load();
        })
    );
    $$('[data-add]', el).forEach((b) => (b.onclick = () => add(b.dataset.name, b.dataset.add)));
  }

  async function edit(i, body) {
    await api('PUT', `/api/lists/${i}`, body);
    setTimeout(load, 600);
  }
  async function add(name, url) {
    const r = await api('POST', '/api/lists', { name, url });
    if (r.ok) toast(`Added ${name}. Downloading…`);
    load();
  }
  async function load() {
    const r = await A.api('GET', '/api/lists');
    if (!r.ok) return;
    data = r.data;
    draw();
  }
  $('#update', el).onclick = async () => {
    await api('POST', '/api/lists/update');
    toast('Checking all lists for updates…');
    setTimeout(load, 400);
  };
  $('#custom', el).onsubmit = (e) => {
    e.preventDefault();
    const name = $('#c-name', el).value.trim();
    const url = $('#c-url', el).value.trim();
    if (!name || !/^https?:\/\//.test(url)) return toast('Enter a name and an https:// address', true);
    add(name, url);
    $('#c-name', el).value = '';
    $('#c-url', el).value = '';
  };
  load();
  const t = setInterval(load, 3000);
  return { cleanup: () => clearInterval(t) };
};

pages.rules = (el) => {
  let saved = '';
  el.innerHTML = `
    <div class="page-head">
      <div><h1>My rules</h1><p>Your own rules. They win over every list.</p></div>
      <div class="row"><span class="muted small" id="dirty"></span><button class="btn primary" id="save">Save</button></div>
    </div>
    <div class="editor-wrap">
      <div>
        <textarea class="rules" id="text" spellcheck="false" placeholder="||example.com^"></textarea>
        <div id="problems"></div>
      </div>
      <div class="stack">
        <div class="card help"><h2>Rule cheat sheet</h2><dl>
          <div><dt>||example.com^</dt><dd>Block a domain and all its subdomains</dd></div>
          <div><dt>@@||example.com^</dt><dd>Allow it, even if a list blocks it</dd></div>
          <div><dt>|exact.example.com^</dt><dd>Only that exact name</dd></div>
          <div><dt>||ads*.example.com^</dt><dd><b>*</b> matches anything</dd></div>
          <div><dt>/^ad[0-9]+\\./</dt><dd>Regular expression</dd></div>
          <div><dt>||game.com^$app=steam.exe</dt><dd>Only for one app</dd></div>
          <div><dt>||nas.home^$dnsrewrite=192.168.1.20</dt><dd>Answer with your own address</dd></div>
          <div><dt>! note</dt><dd>A comment</dd></div>
        </dl></div>
        <div class="card"><h2>Test a domain</h2>
          <form class="stack" id="test" style="gap:8px"><input type="text" id="t-domain" placeholder="ads.example.com" /><input type="text" id="t-app" placeholder="App (optional), e.g. steam.exe" /><button class="btn">Check</button></form>
          <div id="t-result"></div>
        </div>
      </div>
    </div>`;
  const ta = $('#text', el);
  const markDirty = () => ($('#dirty', el).textContent = ta.value !== saved ? 'Unsaved changes' : '');
  ta.oninput = markDirty;
  ta.onkeydown = (e) => {
    if (e.key === 'Tab') {
      e.preventDefault();
      document.execCommand('insertText', false, '\t');
    }
  };
  async function save() {
    const r = await api('PUT', '/api/rules', { text: ta.value });
    if (!r.ok) return;
    saved = ta.value;
    markDirty();
    const probs = r.data.unsupported || [];
    $('#problems', el).innerHTML = probs.length
      ? `<div class="notice warn" style="margin-top:12px">${ICON.warn}<div><b>${probs.length} line${probs.length > 1 ? 's' : ''} won't do anything</b><p>${probs
          .slice(0, 6)
          .map((p) => `Line ${p.line}: <span class="mono">${esc(p.text)}</span>`)
          .join('<br>')}<br>These are browser-only rules (cosmetic filters, page paths) that DNS can't apply.</p></div></div>`
      : '';
    toast('Rules saved and applied');
  }
  $('#save', el).onclick = save;
  const keys = (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      save();
    }
  };
  document.addEventListener('keydown', keys);
  $('#test', el).onsubmit = async (e) => {
    e.preventDefault();
    const d = $('#t-domain', el).value.trim();
    if (!d) return;
    const q = new URLSearchParams({ domain: d });
    const a = $('#t-app', el).value.trim();
    if (a) q.set('app', a);
    const r = await api('GET', '/api/check?' + q);
    if (!r.ok) return;
    const v = r.data;
    const what = { block: '<b style="color:var(--red)">Blocked</b>', allow: '<b style="color:var(--accent)">Allowed</b> by an exception', pass: '<b style="color:var(--accent)">Allowed</b> — no rule matches', rewrite: '<b style="color:var(--blue)">Rewritten</b>' }[v.verdict];
    $('#t-result', el).innerHTML = `<div class="result">${what}${v.rule ? `<br><span class="mono">${esc(v.rule)}</span><br><span class="muted small">from ${esc(v.source)}${v.app_rule ? ' (app rule)' : ''}</span>` : ''}</div>`;
  };
  (async () => {
    const r = await A.api('GET', '/api/rules');
    if (r.ok) {
      saved = r.data.text;
      ta.value = saved;
    }
  })();
  return { cleanup: () => document.removeEventListener('keydown', keys) };
};

const UPSTREAMS = [
  { id: 'quad9', name: 'Quad9', url: 'https://dns.quad9.net/dns-query', bootstrap: ['9.9.9.9', '149.112.112.112'], d: 'Swiss nonprofit. Also blocks known malware domains.' },
  { id: 'cloudflare', name: 'Cloudflare', url: 'https://cloudflare-dns.com/dns-query', bootstrap: ['1.1.1.1', '1.0.0.1'], d: 'Very fast almost everywhere.' },
  { id: 'mullvad', name: 'Mullvad', url: 'https://dns.mullvad.net/dns-query', bootstrap: ['194.242.2.2'], d: 'Privacy-focused, no logging.' },
  { id: 'adguard', name: 'AdGuard DNS (unfiltered)', url: 'https://unfiltered.adguard-dns.com/dns-query', bootstrap: ['94.140.14.140', '94.140.14.141'], d: 'No filtering of its own.' },
  { id: 'google', name: 'Google', url: 'https://dns.google/dns-query', bootstrap: ['8.8.8.8', '8.8.4.4'], d: 'Reliable and fast.' },
];

pages.settings = (el) => {
  let s = null;
  el.innerHTML = `<div class="page-head"><div><h1>Settings</h1></div></div><div class="stack" id="body"></div>`;

  function sw(id, on) {
    return `<label class="switch"><input type="checkbox" id="${id}" ${on ? 'checked' : ''}/><span></span></label>`;
  }
  function primaryId() {
    const u = s.upstreams[0];
    return (UPSTREAMS.find((p) => p.url === u?.url) || { id: 'custom' }).id;
  }

  function draw() {
    const st = state.status;
    const p = state.prefs;
    const sd = st?.system_dns || {};
    const managed = (sd.managed || []).map((a) => esc(a.name)).join(', ');
    const pid = primaryId();
    $('#body', el).innerHTML = `
      <div class="card"><h2>Protection</h2>
        <div class="set"><div><div class="t">Point Windows at MetrrGuard</div>
          <div class="d">${sd.available ? `Sets your network adapters' DNS to MetrrGuard so every app is filtered, and puts them back when the service stops. VPN and virtual adapters are left alone.${managed ? `<br>Now using MetrrGuard: <b>${managed}</b>` : ''}` : 'Available when MetrrGuard runs as the Windows service.'}</div></div>
          ${sw('manage', s.manage_system_dns)}</div>
        <div class="set"><div><div class="t">Blocked lookups get</div><div class="d"><b>0.0.0.0</b> makes apps give up straight away (recommended). <b>"Doesn't exist"</b> (NXDOMAIN) can suit some apps better.</div></div>
          <div class="seg" id="mode"><button data-v="zero" class="${s.block_response === 'zero' ? 'on' : ''}">0.0.0.0</button><button data-v="nxdomain" class="${s.block_response === 'nxdomain' ? 'on' : ''}">Doesn't exist</button></div></div>
        <div class="set"><div><div class="t">Keep Firefox on MetrrGuard</div><div class="d">Tells Firefox not to switch on its own DNS-over-HTTPS, which would skip MetrrGuard.</div></div>${sw('canary', s.firefox_canary)}</div>
      </div>

      <div class="card"><h2>DNS server <span class="muted">where allowed lookups go, encrypted</span></h2>
        <div class="radio-list" id="ups">${UPSTREAMS.map((u) => `<div class="radio ${pid === u.id ? 'on' : ''}" data-u="${u.id}"><div class="t">${u.name}</div><div class="d">${u.d}</div></div>`).join('')}
          ${pid === 'custom' ? `<div class="radio on"><div class="t">Custom</div><div class="d mono">${esc(s.upstreams[0].url)}</div></div>` : ''}</div>
        <p class="muted small" style="margin:12px 0 0">If it doesn't answer, MetrrGuard tries ${s.upstreams.length > 1 ? `<b>${esc(s.upstreams[1].name)}</b>` : 'nothing else'}${s.upstreams.length > 1 ? ' next' : ''}.</p>
      </div>

      <div class="card"><h2>Query log</h2>
        <div class="set"><div><div class="t">Keep a query log</div><div class="d">Stored only on this PC. Needed for the charts and the log page.</div></div>${sw('logging', s.log_queries)}</div>
        <div class="set"><div><div class="t">Keep history for</div></div>
          <select id="retention">${[1, 3, 7, 14, 30, 90].map((d) => `<option value="${d}" ${s.log_retention_days === d ? 'selected' : ''}>${d} day${d > 1 ? 's' : ''}</option>`).join('')}</select></div>
        <div class="set"><div><div class="t">Clear history</div></div><button class="btn danger" id="clear-log">Clear log</button></div>
      </div>

      <div class="card"><h2>Filter lists</h2>
        <div class="set"><div><div class="t">Check lists for updates every</div></div>
          <select id="interval">${[6, 12, 24, 48, 168].map((h) => `<option value="${h}" ${s.update_interval_hours === h ? 'selected' : ''}>${h === 168 ? 'week' : h + ' hours'}</option>`).join('')}</select></div>
      </div>

      <div class="card"><h2>App</h2>
        <div class="set"><div><div class="t">Open in the tray when Windows starts</div><div class="d">The blocking runs as a service either way; this is just the window and tray icon.</div></div>${sw('login', p.openAtLogin)}</div>
        <div class="set"><div><div class="t">Closing the window keeps MetrrGuard in the tray</div></div>${sw('tray', p.closeToTray)}</div>
        <div class="set"><div><div class="t">Theme</div></div>
          <div class="seg" id="theme">${['system', 'dark', 'light'].map((t) => `<button data-v="${t}" class="${p.theme === t ? 'on' : ''}">${t[0].toUpperCase() + t.slice(1)}</button>`).join('')}</div></div>
      </div>

      <div class="card"><h2>About</h2>
        <div class="set"><div><div class="t">MetrrGuard ${esc(p.version)}</div><div class="d">Service ${esc(st?.version || 'not running')} · Data folder <a class="link" id="data">${esc(p.dataDir)}</a></div></div>
          <button class="btn" id="upd">Check for updates</button></div>
        <div class="set"><div><div class="t">Restore network DNS</div><div class="d">Puts your adapters back to the DNS servers they had before MetrrGuard. Only needed if something went wrong.</div></div>
          <button class="btn" id="restore">Restore…</button></div>
        <div class="set"><div><div class="t">Filter lists are made by others</div><div class="d">HaGeZi, OISD and StevenBlack lists are downloaded from their authors and keep their own licenses.</div></div><span></span></div>
      </div>`;

    const put = async (body) => {
      const r = await api('PUT', '/api/settings', body);
      if (r.ok) {
        await load();
        toast('Saved');
      }
    };
    $('#manage', el).disabled = !sd.available;
    $('#manage', el).onchange = (e) => put({ manage_system_dns: e.target.checked });
    $('#canary', el).onchange = (e) => put({ firefox_canary: e.target.checked });
    $('#logging', el).onchange = (e) => put({ log_queries: e.target.checked });
    $('#retention', el).onchange = (e) => put({ log_retention_days: Number(e.target.value) });
    $('#interval', el).onchange = (e) => put({ update_interval_hours: Number(e.target.value) });
    $$('#mode button', el).forEach((b) => (b.onclick = () => put({ block_response: b.dataset.v })));
    $$('#ups [data-u]', el).forEach(
      (r) =>
        (r.onclick = () => {
          const primary = UPSTREAMS.find((u) => u.id === r.dataset.u);
          const fallback = UPSTREAMS.find((u) => u.id === (primary.id === 'cloudflare' ? 'quad9' : 'cloudflare'));
          put({ upstreams: [primary, fallback].map(({ name, url, bootstrap }) => ({ name, url, bootstrap })) });
        })
    );
    $('#clear-log', el).onclick = async () => {
      if (await A.confirm({ message: 'Clear the query log?', ok: 'Clear' })) {
        const r = await api('POST', '/api/log/clear');
        if (r.ok) toast('Query log cleared');
      }
    };
    $('#login', el).onchange = async (e) => {
      await A.setPrefs({ openAtLogin: e.target.checked });
      state.prefs = await A.getPrefs();
    };
    $('#tray', el).onchange = async (e) => {
      await A.setPrefs({ closeToTray: e.target.checked });
      state.prefs = await A.getPrefs();
    };
    $$('#theme button', el).forEach(
      (b) =>
        (b.onclick = async () => {
          await A.setPrefs({ theme: b.dataset.v });
          state.prefs = await A.getPrefs();
          applyTheme();
          draw();
        })
    );
    $('#data', el).onclick = () => A.openDataDir();
    $('#restore', el).onclick = restoreDns;
    $('#upd', el).onclick = async () => {
      $('#upd', el).disabled = true;
      const u = await A.checkUpdate(true);
      $('#upd', el).disabled = false;
      if (!u.ok) toast("Couldn't check for updates: " + u.error, true);
      else if (u.available) showUpdate(u);
      else toast("You're on the latest version");
    };
  }

  async function load() {
    const r = await A.api('GET', '/api/settings');
    if (!r.ok) return;
    s = r.data;
    draw();
  }
  load();
  return { onStatus: () => s && document.activeElement?.tagName !== 'SELECT' && draw() };
};

// ---------- update banner ----------

function showUpdate(u) {
  const b = $('#banner');
  b.innerHTML = `<div class="update"><b>MetrrGuard ${esc(u.version)} is available.</b>
    <span class="grow"></span>
    <a class="link" id="u-notes">What's new</a>
    ${u.download ? '<button class="btn sm primary" id="u-install">Install update</button>' : ''}
    <button class="btn sm ghost" id="u-skip">Skip this version</button></div>`;
  $('#u-notes').onclick = () => A.openExternal(u.url);
  const inst = $('#u-install');
  if (inst)
    inst.onclick = async () => {
      inst.disabled = true;
      inst.textContent = 'Downloading…';
      const r = await A.installUpdate(u.download);
      if (!r.ok) {
        toast(r.error, true);
        inst.disabled = false;
        inst.textContent = 'Install update';
      }
    };
  $('#u-skip').onclick = () => {
    A.skipUpdate(u.version);
    b.innerHTML = '';
  };
}

// ---------- router ----------

function render() {
  state.view?.cleanup?.();
  state.view = null;
  const el = $('#page');
  el.scrollTop = 0;
  if (state.status === null) return downScreen(el);
  if (state.status === undefined) {
    el.innerHTML = '<div class="empty">Connecting…</div>';
    return;
  }
  state.view = pages[state.page](el) || null;
}

function go(page) {
  state.page = page;
  $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.page === page));
  render();
}

$$('#nav a').forEach((a) => (a.onclick = () => go(a.dataset.page)));

A.onStatus((s) => {
  const wasUp = !!state.status;
  const prev = state.status;
  state.status = s;
  updateSide();
  if (prev === undefined || wasUp !== !!s) render();
  else state.view?.onStatus?.(s);
});

(async () => {
  state.prefs = await A.getPrefs();
  applyTheme();
  state.status = (await A.status()) || null;
  updateSide();
  render();
  if (Date.now() - (state.prefs.lastUpdateCheck || 0) > 20 * 3600e3) {
    const u = await A.checkUpdate(false);
    if (u.ok && u.available) showUpdate(u);
  }
})();
