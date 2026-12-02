/* =============================================================================
   NimbusDNS web panel
   Plain JS, no build step, no external requests. Every value that came from
   the network (domains, hostnames, vendors) is HTML-escaped before rendering:
   DNS query names are attacker-controlled input.
   ============================================================================= */
'use strict';

// ── Utilities ───────────────────────────────────────────────────────────────

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const nf = new Intl.NumberFormat();
const nfCompact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
function fmtNum(n) {
  if (n == null || Number.isNaN(n)) return '—';
  return Math.abs(n) >= 10000 ? nfCompact.format(n) : nf.format(n);
}
function fmtPct(n, digits = 1) {
  if (n == null || !Number.isFinite(n)) return '—';
  return n.toFixed(digits) + '%';
}
function fmtBytes(b) {
  if (b == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (i < 2 ? Math.round(b) : b.toFixed(1)) + ' ' + u[i];
}
function fmtDuration(sec) {
  if (sec == null) return '—';
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return h ? `${d}d ${h}h` : `${d}d`;
  if (h) return m ? `${h}h ${m}m` : `${h}h`;
  if (m) return `${m}m`;
  return `${sec}s`;
}
function fmtLease(sec) {
  if (!sec) return '—';
  if (sec % 86400 === 0) return `${sec / 86400} day${sec === 86400 ? '' : 's'}`;
  if (sec % 3600 === 0) return `${sec / 3600} h`;
  return fmtDuration(sec);
}
const dtf = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
const tf = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
function fmtTime(ts) { return ts ? dtf.format(new Date(ts * 1000)) : '—'; }
function fmtAgo(ts) {
  if (!ts) return '—';
  const s = Math.round(Date.now() / 1000 - ts);
  if (s < 0) return fmtIn(ts);
  if (s < 45) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
function fmtIn(ts) {
  const s = Math.round(ts - Date.now() / 1000);
  if (s <= 0) return 'expired';
  if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))}m`;
  if (s < 86400) return `in ${Math.round(s / 3600)}h`;
  return `in ${Math.round(s / 86400)}d`;
}
function trimDot(d) { return String(d ?? '').replace(/\.$/, ''); }
function ipNum(ip) { return String(ip).split('.').reduce((a, o) => a * 256 + (parseInt(o, 10) || 0), 0); }
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
function macStr(mac) {
  if (!mac) return '—';
  if (typeof mac === 'string') return mac.toLowerCase();
  return Array.from(mac).slice(0, 6).map(b => Number(b).toString(16).padStart(2, '0')).join(':');
}
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN = /^(?=.{1,253}$)(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.?$/i;

// ── Icons (24×24 stroke paths) ──────────────────────────────────────────────

const ICONS = {
  overview: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  log: '<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
  shield: '<path d="M12 22s8-3.6 8-10V5l-8-3-8 3v7c0 6.4 8 10 8 10Z"/>',
  shieldCheck: '<path d="M12 22s8-3.6 8-10V5l-8-3-8 3v7c0 6.4 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/>',
  shieldOff: '<path d="M19.7 14a7 7 0 0 0 .3-2V5l-8-3-3.2 1.2"/><path d="m2 2 20 20"/><path d="M4.7 4.7 4 5v7c0 6.4 8 10 8 10a20 20 0 0 0 5.6-4.4"/>',
  rules: '<path d="M10 6h11M10 12h11M10 18h11"/><path d="m3 6 1.5 1.5L7 5"/><path d="m3 12 1.5 1.5L7 11"/><path d="m3 17 4 4M7 17l-4 4"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18a14 14 0 0 1 0-18Z"/>',
  network: '<rect x="9" y="2.5" width="6" height="5" rx="1"/><rect x="2.5" y="16.5" width="6" height="5" rx="1"/><rect x="15.5" y="16.5" width="6" height="5" rx="1"/><path d="M12 7.5V12M5.5 16.5V12h13v4.5"/>',
  settings: '<path d="M12.2 2h-.4a2 2 0 0 0-2 2v.2a2 2 0 0 1-1 1.7l-.4.3a2 2 0 0 1-2 0l-.2-.1a2 2 0 0 0-2.7.7l-.2.4a2 2 0 0 0 .7 2.7l.2.1a2 2 0 0 1 1 1.7v.5a2 2 0 0 1-1 1.7l-.2.1a2 2 0 0 0-.7 2.7l.2.4a2 2 0 0 0 2.7.7l.2-.1a2 2 0 0 1 2 0l.4.3a2 2 0 0 1 1 1.7v.2a2 2 0 0 0 2 2h.4a2 2 0 0 0 2-2v-.2a2 2 0 0 1 1-1.7l.4-.3a2 2 0 0 1 2 0l.2.1a2 2 0 0 0 2.7-.7l.2-.4a2 2 0 0 0-.7-2.7l-.2-.1a2 2 0 0 1-1-1.7v-.5a2 2 0 0 1 1-1.7l.2-.1a2 2 0 0 0 .7-2.7l-.2-.4a2 2 0 0 0-2.7-.7l-.2.1a2 2 0 0 1-2 0l-.4-.3a2 2 0 0 1-1-1.7V4a2 2 0 0 0-2-2Z"/><circle cx="12" cy="12" r="3"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M20.5 14.4A8.5 8.5 0 1 1 9.6 3.5a6.6 6.6 0 0 0 10.9 10.9Z"/>',
  monitor: '<rect x="2.5" y="3.5" width="19" height="13" rx="2"/><path d="M8 20.5h8M12 16.5v4"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5M21 12H9"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  refresh: '<path d="M21 12a9 9 0 0 1-15.4 6.4L3 16"/><path d="M3 21v-5h5"/><path d="M3 12a9 9 0 0 1 15.4-6.4L21 8"/><path d="M21 3v5h-5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  trash: '<path d="M3 6h18M8 6V4.5A1.5 1.5 0 0 1 9.5 3h5A1.5 1.5 0 0 1 16 4.5V6"/><path d="M5.5 6l1 13.5A2 2 0 0 0 8.5 21.5h7a2 2 0 0 0 2-1.9L18.5 6"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
  alert: '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/>',
  alertCircle: '<circle cx="12" cy="12" r="9"/><path d="M12 8v4M12 16h.01"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 16v-4M12 8h.01"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  cpu: '<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/>',
  memory: '<path d="M3 7h18v10H3z"/><path d="M7 7v10M11 7v10M15 7v10M19 7v10" opacity=".5"/><path d="M6 17v3M10 17v3M14 17v3M18 17v3"/>',
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
  zap: '<path d="M13 2 3 14h9l-1 8 10-12h-9l1-8Z"/>',
  server: '<rect x="3" y="3" width="18" height="8" rx="2"/><rect x="3" y="13" width="18" height="8" rx="2"/><path d="M7 7h.01M7 17h.01"/>',
  layers: '<path d="m12 2 10 5-10 5L2 7l10-5Z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>',
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8"/>',
  chevL: '<path d="m15 18-6-6 6-6"/>',
  chevR: '<path d="m9 18 6-6-6-6"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14.5 8.5l2 2"/>',
  palette: '<circle cx="13.5" cy="6.5" r="1"/><circle cx="17.5" cy="10.5" r="1"/><circle cx="8.5" cy="7.5" r="1"/><circle cx="6.5" cy="12.5" r="1"/><path d="M12 2a10 10 0 0 0 0 20c.9 0 1.7-.8 1.7-1.7 0-.4-.2-.8-.4-1.1-.3-.3-.4-.7-.4-1.1 0-.9.8-1.7 1.7-1.7h2A5.6 5.6 0 0 0 22 11c0-5-4.5-9-10-9Z"/>',
  wifi: '<path d="M5 12.9a10 10 0 0 1 14 0M8.5 16.4a5 5 0 0 1 7 0M2 8.8a15 15 0 0 1 20 0M12 20h.01"/>',
  device: '<rect x="5" y="2" width="14" height="20" rx="2"/><path d="M12 18h.01"/>',
  external: '<path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  cloud: '<path d="M7.5 19h9.25a4.25 4.25 0 0 0 .6-8.46A6 6 0 0 0 5.8 12.1 3.5 3.5 0 0 0 7.5 19Z"/><path d="m9.5 14.9 1.9 1.9 3.6-3.8"/>',
  list: '<path d="M3 12h18M3 6h18M3 18h12"/>',
  chart: '<path d="M3 3v18h18"/><path d="M7 16v-5M11 16V8M15 16v-3M19 16V6"/>',
};
function icon(name, cls = '') {
  return `<svg class="i ${cls}" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name] || ''}</svg>`;
}

// ── API ─────────────────────────────────────────────────────────────────────

const store = {
  get sid() { try { return localStorage.getItem('nimbus.sid'); } catch { return null; } },
  set sid(v) { try { v ? localStorage.setItem('nimbus.sid', v) : localStorage.removeItem('nimbus.sid'); } catch {} },
};

class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}

async function api(path, { method = 'GET', body, auth = true } = {}) {
  const headers = { 'Accept': 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (auth && store.sid) headers['X-API-Key'] = store.sid;
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store' });
  } catch {
    throw new ApiError('Cannot reach the NimbusDNS server', 0);
  }
  let payload = null;
  try { payload = await res.json(); } catch {}
  if (res.status === 401 && auth && app.ready) {
    app.sessionExpired();
    throw new ApiError('Your session has expired', 401);
  }
  if (!res.ok) {
    let msg = (payload && (payload.error || payload.message)) || `Request failed (${res.status})`;
    if (/UNIQUE constraint/i.test(msg)) msg = 'That domain is already on the list';
    throw new ApiError(msg, res.status);
  }
  if (payload && payload.error && payload.data === undefined) throw new ApiError(payload.error, res.status);
  return payload && 'data' in payload ? payload.data : payload;
}

// ── Toasts & dialogs ────────────────────────────────────────────────────────

function toast(message, type = 'success') {
  let box = $('.toasts');
  if (!box) { box = document.createElement('div'); box.className = 'toasts'; document.body.appendChild(box); }
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.setAttribute('role', type === 'error' ? 'alert' : 'status');
  const ic = type === 'error' ? 'alertCircle' : type === 'info' ? 'info' : 'checkCircle';
  el.innerHTML = `${icon(ic)}<div class="t-msg">${esc(message)}</div>`;
  box.appendChild(el);
  setTimeout(() => { el.classList.add('leaving'); setTimeout(() => el.remove(), 180); }, type === 'error' ? 6000 : 3500);
}

function confirmDialog({ title, message, confirm = 'Confirm', danger = false }) {
  return new Promise(resolve => {
    const wrap = document.createElement('div');
    wrap.className = 'modal-backdrop';
    wrap.innerHTML = `
      <div class="modal" role="dialog" aria-modal="true" aria-labelledby="m-title">
        <div class="m-body"><h2 id="m-title">${esc(title)}</h2><p>${message}</p></div>
        <div class="m-foot">
          <button class="btn" data-r="0">Cancel</button>
          <button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-r="1">${esc(confirm)}</button>
        </div>
      </div>`;
    const done = v => { document.removeEventListener('keydown', onKey); wrap.remove(); resolve(v); };
    const onKey = e => { if (e.key === 'Escape') done(false); };
    wrap.addEventListener('click', e => {
      if (e.target === wrap) return done(false);
      const b = e.target.closest('[data-r]');
      if (b) done(b.dataset.r === '1');
    });
    document.addEventListener('keydown', onKey);
    document.body.appendChild(wrap);
    $('[data-r="1"]', wrap).focus();
  });
}

async function withBusy(btn, fn) {
  if (!btn) return fn();
  const html = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `${icon('refresh', 'spin')}<span>${esc(btn.dataset.busy || 'Working…')}</span>`;
  try { return await fn(); } finally { btn.disabled = false; btn.innerHTML = html; }
}

// ── Theme ───────────────────────────────────────────────────────────────────

const theme = {
  get() { try { return localStorage.getItem('nimbus.theme') || 'system'; } catch { return 'system'; } },
  set(t) {
    try { t === 'system' ? localStorage.removeItem('nimbus.theme') : localStorage.setItem('nimbus.theme', t); } catch {}
    if (t === 'system') document.documentElement.removeAttribute('data-theme');
    else document.documentElement.setAttribute('data-theme', t);
    app.onThemeChange();
  },
};

// ── Domain knowledge ────────────────────────────────────────────────────────

const QTYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 13: 'HINFO', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 43: 'DS', 46: 'RRSIG', 48: 'DNSKEY', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY', 257: 'CAA' };
const qtype = t => QTYPES[t] || (t != null ? `TYPE${t}` : '—');

const STATUS = {
  0: { label: 'Unknown', cls: '', icon: 'info' },
  1: { label: 'Blocked', cls: 'bad', icon: 'ban' },
  2: { label: 'Cached', cls: 'good', icon: 'zap' },
  3: { label: 'Forwarded', cls: 'info', icon: 'globe' },
  4: { label: 'NXDOMAIN', cls: 'warn', icon: 'alertCircle' },
  5: { label: 'SERVFAIL', cls: 'bad', icon: 'alert' },
  6: { label: 'Retried', cls: 'warn', icon: 'refresh' },
  7: { label: 'Rate limited', cls: 'warn', icon: 'clock' },
};
const STATUS_BY_NAME = { unknown: 0, blocked: 1, cached: 2, forwarded: 3, nxdomain: 4, servfail: 5, retried: 6, ratelimited: 7 };
function statusOf(s) {
  if (typeof s === 'string') s = STATUS_BY_NAME[s.toLowerCase().replace(/[^a-z]/g, '')] ?? 0;
  return STATUS[s] || STATUS[0];
}
function statusPill(s) {
  const st = statusOf(s);
  return `<span class="pill ${st.cls}">${icon(st.icon)}${esc(st.label)}</span>`;
}

const PROVIDERS = [
  { id: 'cloudflare', name: 'Cloudflare', org: 'Cloudflare, Inc.', ips: ['1.1.1.1', '1.0.0.1'], hostname: 'cloudflare-dns.com', note: 'Fast, privacy-first' },
  { id: 'google', name: 'Google Public DNS', org: 'Google LLC', ips: ['8.8.8.8', '8.8.4.4'], hostname: 'dns.google', note: 'Global anycast' },
  { id: 'quad9', name: 'Quad9', org: 'Quad9 Foundation', ips: ['9.9.9.9', '149.112.112.112'], hostname: 'dns.quad9.net', note: 'Malware blocking' },
  { id: 'mullvad', name: 'Mullvad', org: 'Mullvad VPN AB', ips: ['194.242.2.2'], hostname: 'dns.mullvad.net', note: 'No logging' },
  { id: 'opendns', name: 'OpenDNS', org: 'Cisco', ips: ['208.67.222.222', '208.67.220.220'], hostname: 'dns.opendns.com', note: 'Content filtering' },
  { id: 'adguard', name: 'AdGuard DNS', org: 'AdGuard', ips: ['94.140.14.14', '94.140.15.15'], hostname: 'dns.adguard-dns.com', note: 'Ad blocking upstream' },
];

const BLOCKING_MODES = [
  { v: 'NULL', label: 'Null address', desc: 'Answer 0.0.0.0 / :: (recommended)' },
  { v: 'NXDOMAIN', label: 'NXDOMAIN', desc: 'Pretend the domain does not exist' },
  { v: 'NODATA', label: 'No data', desc: 'Empty answer, domain exists' },
  { v: 'REFUSED', label: 'Refused', desc: 'Refuse the query' },
  { v: 'IP', label: 'Custom IP', desc: 'Answer with an address you choose' },
];

function upstreamParts(u) {
  if (!u) return null;
  if (u.Tls) return { proto: 'DoT', address: u.Tls.address, port: u.Tls.port, hostname: u.Tls.hostname };
  if (u.Plain) return { proto: 'UDP', address: u.Plain.address, port: u.Plain.port, hostname: null };
  return null;
}

// ── Chart: stacked columns over the last 24 h ───────────────────────────────

const SERIES = [
  { key: 'forwarded', label: 'Forwarded', color: 'var(--series-1)' },
  { key: 'cached', label: 'Cached', color: 'var(--series-3)' },
  { key: 'blocked', label: 'Blocked', color: 'var(--series-2)' },
];
const SLOT = 600; // seconds per bucket (server side over_time)

function bucketize(slots) {
  const now = Math.floor(Date.now() / 1000);
  const end = Math.floor(now / SLOT) * SLOT;
  const start = end - 143 * SLOT;
  const byTs = new Map((slots || []).map(s => [s.timestamp, s]));
  const out = [];
  for (let t = start; t <= end; t += SLOT) {
    const s = byTs.get(t) || {};
    const forwarded = s.forwarded || 0, cached = s.cached || 0, blocked = s.blocked || 0;
    // "total" may include statuses outside the three series (SERVFAIL, ...)
    out.push({ t, forwarded, cached, blocked, total: Math.max(s.total || 0, forwarded + cached + blocked) });
  }
  return out;
}

function niceScale(max, ticks = 4) {
  if (max <= 0) return { top: 4, step: 1 };
  const raw = max / ticks;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 2.5, 5, 10].map(m => m * mag).find(s => s >= raw);
  return { top: step * Math.ceil(max / step), step };
}

function renderChart(container, data) {
  const W = Math.max(320, container.clientWidth);
  const H = 260, padL = 44, padR = 4, padT = 10, padB = 26;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const max = Math.max(0, ...data.map(d => d.forwarded + d.cached + d.blocked));
  const { top, step } = niceScale(max);
  const y = v => padT + plotH - (v / top) * plotH;
  const slotW = plotW / data.length;
  const barW = Math.max(1, Math.min(24, slotW - 2));
  const r = Math.min(2, barW / 2);
  let g = '';
  for (let v = 0; v <= top + 1e-9; v += step) {
    const yy = Math.round(y(v)) + 0.5;
    g += `<line class="grid-line" x1="${padL}" x2="${W - padR}" y1="${yy}" y2="${yy}"/>`;
    g += `<text class="axis-text" x="${padL - 8}" y="${yy + 4}" text-anchor="end">${esc(fmtNum(v))}</text>`;
  }
  let bars = '';
  data.forEach((d, i) => {
    const x = padL + i * slotW + (slotW - barW) / 2;
    let base = 0;
    const segs = SERIES.map(s => ({ s, v: d[s.key] })).filter(p => p.v > 0);
    segs.forEach((p, k) => {
      const y0 = y(base), y1 = y(base + p.v);
      base += p.v;
      let h = y0 - y1;
      const isTop = k === segs.length - 1;
      // 2px surface gap between stacked segments (skipped when too thin)
      const gap = !isTop && h > 3 ? 2 : 0;
      h = Math.max(isTop ? 1 : 0.5, h - gap);
      const yt = y0 - h;
      if (isTop && h > r) {
        bars += `<path fill="${p.s.color}" d="M${x},${y0}V${yt + r}a${r},${r} 0 0 1 ${r},${-r}h${barW - 2 * r}a${r},${r} 0 0 1 ${r},${r}V${y0}Z"/>`;
      } else {
        bars += `<rect fill="${p.s.color}" x="${x}" y="${yt}" width="${barW}" height="${h}"/>`;
      }
    });
  });
  let xl = '';
  data.forEach((d, i) => {
    const date = new Date(d.t * 1000);
    const x = padL + i * slotW + slotW / 2;
    if (date.getMinutes() === 0 && date.getHours() % 3 === 0 && x > padL + 24 && x < W - padR - 28) {
      xl += `<text class="axis-text" x="${x}" y="${H - 6}" text-anchor="middle">${esc(tf.format(date))}</text>`;
    }
  });
  let hits = '';
  data.forEach((d, i) => {
    hits += `<rect class="hit" data-i="${i}" x="${padL + i * slotW}" y="${padT}" width="${slotW}" height="${plotH}"/>`;
  });
  container.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Queries per 10 minutes over the last 24 hours">
      ${g}
      <line class="grid-line" x1="${padL}" x2="${W - padR}" y1="${padT + plotH + 0.5}" y2="${padT + plotH + 0.5}" style="stroke:var(--border-strong)"/>
      <rect class="hover-band" x="0" y="${padT}" width="${slotW}" height="${plotH}" visibility="hidden"/>
      ${bars}${xl}${hits}
    </svg>
    <div class="tooltip" hidden></div>`;
  const svg = $('svg', container), band = $('.hover-band', container), tip = $('.tooltip', container);
  const show = i => {
    const d = data[i];
    band.setAttribute('x', padL + i * slotW);
    band.setAttribute('visibility', 'visible');
    const from = tf.format(new Date(d.t * 1000)), to = tf.format(new Date((d.t + SLOT) * 1000));
    tip.innerHTML = `<div class="t-title">${esc(from)} – ${esc(to)}</div>` +
      SERIES.slice().reverse().map(s => `<div class="t-row"><span><i style="background:${s.color}"></i>${s.label}</span><b>${nf.format(d[s.key])}</b></div>`).join('') +
      `<div class="t-row t-total"><span>Total</span><b>${nf.format(d.total)}</b></div>`;
    tip.hidden = false;
    const scale = svg.getBoundingClientRect().width / W;
    const cx = (padL + (i + 0.5) * slotW) * scale + 18; // container padding
    const tw = tip.offsetWidth;
    const left = cx + 14 + tw > container.clientWidth ? cx - tw - 14 : cx + 14;
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `18px`;
  };
  svg.addEventListener('mousemove', e => { const h = e.target.closest('.hit'); if (h) show(+h.dataset.i); });
  svg.addEventListener('mouseleave', () => { band.setAttribute('visibility', 'hidden'); tip.hidden = true; });
}

function chartTable(data) {
  // Hourly roll-up keeps the table readable (24 rows instead of 144).
  const hours = new Map();
  data.forEach(d => {
    const h = Math.floor(d.t / 3600) * 3600;
    const a = hours.get(h) || { t: h, forwarded: 0, cached: 0, blocked: 0, total: 0 };
    a.forwarded += d.forwarded; a.cached += d.cached; a.blocked += d.blocked; a.total += d.total;
    hours.set(h, a);
  });
  const rows = Array.from(hours.values()).reverse();
  return `<div class="table-wrap" style="max-height:260px;overflow:auto"><table class="table">
    <thead><tr><th>Hour</th><th class="right">Forwarded</th><th class="right">Cached</th><th class="right">Blocked</th><th class="right">Total</th></tr></thead>
    <tbody>${rows.map(r => `<tr><td>${esc(tf.format(new Date(r.t * 1000)))}</td><td class="right num">${nf.format(r.forwarded)}</td><td class="right num">${nf.format(r.cached)}</td><td class="right num">${nf.format(r.blocked)}</td><td class="right num">${nf.format(r.total)}</td></tr>`).join('')}</tbody>
  </table></div>`;
}

// ── Shared fragments ────────────────────────────────────────────────────────

function emptyState(ic, title, text = '', action = '') {
  return `<div class="empty">${icon(ic)}<h3>${esc(title)}</h3>${text ? `<p>${text}</p>` : ''}${action ? `<div style="margin-top:14px">${action}</div>` : ''}</div>`;
}
function skeletonRows(n = 5) {
  return Array.from({ length: n }, () => `<div style="padding:10px 18px"><div class="skeleton" style="height:14px;width:${40 + Math.random() * 50}%"></div></div>`).join('');
}
function errorState(e, retry) {
  return emptyState('alertCircle', 'Could not load data', esc(e.message || e), retry ? `<button class="btn btn-sm" data-act="${retry}">${icon('refresh')}Try again</button>` : '');
}
function pager(offset, limit, total, act) {
  const page = Math.floor(offset / limit) + 1, pages = Math.max(1, Math.ceil(total / limit));
  const from = total ? offset + 1 : 0, to = Math.min(total, offset + limit);
  return `<div class="pager"><span class="num">${nf.format(from)}–${nf.format(to)} of ${nf.format(total)}</span>
    <button class="btn btn-sm btn-icon" data-act="${act}" data-dir="-1" ${page <= 1 ? 'disabled' : ''} aria-label="Previous page">${icon('chevL')}</button>
    <button class="btn btn-sm btn-icon" data-act="${act}" data-dir="1" ${page >= pages ? 'disabled' : ''} aria-label="Next page">${icon('chevR')}</button></div>`;
}

// Update notice: the backend asks GitHub for the latest release; the panel
// shows a banner on the overview (dismissable per version) and a link in the
// sidebar until the update is installed.
function updateInfo() {
  const u = app.version?.update;
  return u && u.update_available ? u : null;
}
function updateBanner() {
  const u = updateInfo();
  let dismissed = null;
  try { dismissed = localStorage.getItem('nimbus.dismissedUpdate'); } catch {}
  if (!u || dismissed === u.latest) return '';
  return `<div class="banner info upd">${icon('download')}<div class="grow"><b>NimbusDNS ${esc(u.latest)} is available.</b> You are running ${esc(app.version.version)}. Pull the new image (or binary) and restart to update.</div>
    <a class="btn btn-sm" href="${esc(u.url)}" target="_blank" rel="noopener noreferrer">Release notes</a>
    <button class="btn btn-sm btn-ghost btn-icon" data-act="update-dismiss" aria-label="Dismiss">${icon('x')}</button></div>`;
}

// ── Pages ───────────────────────────────────────────────────────────────────

const pages = {};

// Overview ────────────────────────────────────────────────────────────────────
pages.overview = {
  title: 'Overview', sub: 'Live activity on your network',
  view: 'chart',
  render() {
    return `
      <div id="ov-update">${updateBanner()}</div>
      <div class="grid grid-4" id="ov-tiles">${[0, 1, 2, 3].map(() => `<div class="card stat"><div class="skeleton" style="height:14px;width:50%"></div><div class="skeleton" style="height:28px;width:60%;margin-top:12px"></div></div>`).join('')}</div>
      <div class="card" style="margin-top:16px">
        <div class="card-head">
          <div><h2>Query activity</h2><div class="desc">Last 24 hours · 10-minute intervals</div></div>
          <div class="toolbar">
            <div class="legend">${SERIES.slice().reverse().map(s => `<span><i style="background:${s.color}"></i>${s.label}</span>`).join('')}</div>
            <div class="seg" role="tablist" aria-label="Chart view">
              <button data-act="ov-view" data-v="chart" class="${this.view === 'chart' ? 'on' : ''}" aria-label="Chart view">${icon('chart')}</button>
              <button data-act="ov-view" data-v="table" class="${this.view === 'table' ? 'on' : ''}" aria-label="Table view">${icon('list')}</button>
            </div>
          </div>
        </div>
        <div class="chart-wrap"><div class="chart" id="ov-chart"><div class="skeleton" style="height:260px"></div></div></div>
      </div>
      <div class="grid grid-3" style="margin-top:16px">
        <div class="card"><div class="card-head"><div><h2>Top domains</h2><div class="desc">Most queried</div></div></div><div id="ov-domains">${skeletonRows()}</div></div>
        <div class="card"><div class="card-head"><div><h2>Top clients</h2><div class="desc">Most active devices</div></div></div><div id="ov-clients">${skeletonRows()}</div></div>
        <div class="card"><div class="card-head"><div><h2>Recently blocked</h2><div class="desc">Latest filtered requests</div></div><a href="#/queries?status=1" class="btn btn-sm btn-ghost">View all</a></div><div id="ov-blocked">${skeletonRows()}</div></div>
      </div>
      <div class="card" style="margin-top:16px"><div class="card-head"><div><h2>System</h2><div class="desc">Resource usage of the NimbusDNS process</div></div></div>
        <div class="grid grid-4" id="ov-system" style="gap:0">${skeletonRows(1)}</div></div>`;
  },
  async mount() {
    await this.load();
    this.timer = setInterval(() => { if (!document.hidden) this.load(true); }, 15000);
    this.ro = new ResizeObserver(debounce(() => this.drawChart(), 100));
    this.ro.observe($('#ov-chart'));
  },
  unmount() { clearInterval(this.timer); this.ro?.disconnect(); },
  drawChart() {
    const el = $('#ov-chart');
    if (!el || !this.history) return;
    if (this.view === 'table') { el.innerHTML = chartTable(this.history); return; }
    renderChart(el, this.history);
  },
  async load(quiet) {
    const [sum, hist, domains, clients, blocked, sys, bl, cfg] = await Promise.allSettled([
      api('/api/stats/summary'), api('/api/history'), api('/api/stats/top_domains'), api('/api/stats/top_clients'),
      api('/api/stats/recent_blocked'), api('/api/info/system'), api('/api/blocklist'), app.config(true),
    ]);
    if (!$('#ov-tiles')) return; // navigated away
    const v = p => (p.status === 'fulfilled' ? p.value : null);
    const s = v(sum), c = v(cfg);
    const logOn = !!c?.dns?.['query-log'];
    if (s) {
      const total = s.total_queries || 0;
      const hit = total ? (s.cached_queries / total) * 100 : 0;
      $('#ov-tiles').innerHTML = [
        { ic: 'activity', label: 'Total queries', value: fmtNum(total), meta: `Since start · ${fmtDuration(s.uptime_seconds)}` },
        { ic: 'shield', label: 'Blocked', value: fmtNum(s.blocked_queries), meta: `${fmtPct(s.percent_blocked)} of all queries` },
        { ic: 'zap', label: 'Cache hit rate', value: total ? fmtPct(hit) : '—', meta: `${fmtNum(s.cached_queries)} answered from cache` },
        { ic: 'globe', label: 'Queries / second', value: (s.query_per_second ?? 0).toFixed(1), meta: `${fmtNum(s.forwarded_queries)} forwarded upstream` },
      ].map(t => `<div class="card stat"><div class="stat-label">${icon(t.ic)}${t.label}</div><div class="stat-value">${t.value}</div><div class="stat-meta">${esc(t.meta)}</div></div>`).join('');
    } else if (!quiet) {
      $('#ov-tiles').innerHTML = `<div class="card" style="grid-column:1/-1">${errorState(sum.reason, 'reload')}</div>`;
    }
    if (hist.status === 'fulfilled') { this.history = bucketize(hist.value); this.drawChart(); }
    else if (!quiet) $('#ov-chart').innerHTML = errorState(hist.reason, 'reload');

    const logHint = `Turn on <a href="#/settings">query logging</a> to see per-domain and per-client statistics.`;
    const rank = (items, key, empty) => {
      if (!items) return errorState({ message: 'Unavailable' });
      if (!items.length) return emptyState(key === 'blocked' ? 'shieldCheck' : 'layers', empty, logOn ? '' : logHint);
      if (key === 'blocked') {
        return `<ul class="rank">${items.slice(0, 10).map(b => `<li><span class="r-name mono" title="${esc(trimDot(b.domain))}">${esc(trimDot(b.domain))}</span><span class="r-sub">${esc(b.client || '')} · ${esc(fmtAgo(b.timestamp))}</span></li>`).join('')}</ul>`;
      }
      const top = Math.max(...items.map(i => i.count), 1);
      return `<ul class="rank">${items.slice(0, 10).map(i => `<li><span class="r-name ${key === 'domains' ? 'mono' : 'mono'}" title="${esc(trimDot(i.name))}">${esc(trimDot(i.name) || '—')}</span><span class="r-val">${fmtNum(i.count)}</span><span class="r-bar" style="width:${(i.count / top) * 100}%"></span></li>`).join('')}</ul>`;
    };
    $('#ov-domains').innerHTML = rank(v(domains), 'domains', 'No queries recorded yet');
    $('#ov-clients').innerHTML = rank(v(clients), 'clients', 'No clients recorded yet');
    $('#ov-blocked').innerHTML = rank(v(blocked), 'blocked', 'Nothing blocked yet');

    const sy = v(sys) || {}, b = v(bl);
    const memLimit = sy.memory_limit_bytes && sy.memory_limit_bytes < 2 ** 50 ? sy.memory_limit_bytes : null;
    const ups = (c?.dns?.upstreams || []).map(upstreamParts).filter(Boolean);
    const cell = (ic, label, value, meta, meter) => `<div class="stat" style="border-right:1px solid var(--border)"><div class="stat-label">${icon(ic)}${label}</div><div class="stat-value" style="font-size:20px">${value}</div>${meter != null ? `<div class="meter" title="${fmtPct(meter * 100)}"><span style="width:${Math.min(100, meter * 100)}%"></span></div>` : ''}<div class="stat-meta">${meta}</div></div>`;
    $('#ov-system').innerHTML = [
      cell('clock', 'Uptime', fmtDuration(s?.uptime_seconds), 'Since the service started'),
      cell('memory', 'Memory', fmtBytes(sy.memory_bytes), memLimit ? `of ${fmtBytes(memLimit)} limit` : 'Resident (cgroup)', memLimit ? sy.memory_bytes / memLimit : null),
      cell('cpu', 'CPU', sy.cpu_percent != null ? fmtPct(sy.cpu_percent) : '—', 'Of one core, sampled now', sy.cpu_percent != null ? sy.cpu_percent / 100 : null),
      cell('server', 'Upstreams', ups.length ? esc(ups[0].hostname || ups[0].address) : '—', ups.length ? `${ups.length} server${ups.length > 1 ? 's' : ''} · ${ups.every(u => u.proto === 'DoT') ? 'encrypted (DoT)' : 'mixed'} · ${b ? fmtNum(b.domains) + ' blocklist domains' : ''}` : 'None configured'),
    ].join('');
  },
  actions: {
    'ov-view'(el) { pages.overview.view = el.dataset.v; $$('[data-act="ov-view"]').forEach(b => b.classList.toggle('on', b === el)); pages.overview.drawChart(); },
    reload() { pages.overview.load(); },
  },
};

// Query log ───────────────────────────────────────────────────────────────────
pages.queries = {
  title: 'Query log', sub: 'Every DNS request answered by NimbusDNS',
  limit: 50,
  render(params) {
    this.f = { domain: params.get('domain') || '', client: params.get('client') || '', status: params.get('status') || '', offset: 0 };
    return `
      <div id="ql-banner"></div>
      <div class="card">
        <div class="card-head">
          <div class="toolbar" style="flex:1">
            <div class="input-group grow">${icon('search')}<input class="input" id="ql-domain" placeholder="Search domain" value="${esc(this.f.domain)}" autocomplete="off" spellcheck="false"></div>
            <div class="input-group" style="width:190px">${icon('device')}<input class="input" id="ql-client" placeholder="Client IP" value="${esc(this.f.client)}" autocomplete="off" spellcheck="false"></div>
            <select class="select" id="ql-status" style="width:170px" aria-label="Status">
              <option value="">All statuses</option>
              ${[3, 2, 1, 4, 5, 7].map(k => `<option value="${k}" ${String(k) === this.f.status ? 'selected' : ''}>${STATUS[k].label}</option>`).join('')}
            </select>
          </div>
          <button class="btn btn-icon" data-act="ql-refresh" aria-label="Refresh" title="Refresh">${icon('refresh')}</button>
        </div>
        <div id="ql-body">${skeletonRows(8)}</div>
        <div class="card-foot" id="ql-foot" hidden></div>
      </div>`;
  },
  async mount() {
    const reload = debounce(() => { this.f.offset = 0; this.load(); }, 300);
    $('#ql-domain').addEventListener('input', e => { this.f.domain = e.target.value.trim(); reload(); });
    $('#ql-client').addEventListener('input', e => { this.f.client = e.target.value.trim(); reload(); });
    $('#ql-status').addEventListener('change', e => { this.f.status = e.target.value; this.f.offset = 0; this.load(); });
    const cfg = await app.config().catch(() => null);
    if (cfg && !cfg.dns?.['query-log']) {
      $('#ql-banner').innerHTML = `<div class="banner warn">${icon('alert')}<div class="grow"><b>Query logging is off.</b> New queries are not being recorded. Turn it on to see requests here as they happen.</div><button class="btn btn-sm" data-act="ql-enable">Turn on</button></div>`;
    }
    this.load();
  },
  async load() {
    const q = new URLSearchParams({ limit: this.limit, offset: this.f.offset });
    if (this.f.domain) q.set('domain', this.f.domain);
    if (this.f.client) q.set('client', this.f.client);
    if (this.f.status) q.set('status', this.f.status);
    const body = $('#ql-body'), foot = $('#ql-foot');
    try {
      const d = await api('/api/queries?' + q);
      if (!$('#ql-body')) return;
      const rows = d.entries || [];
      this.total = d.total || 0;
      if (!rows.length) {
        const filtered = this.f.domain || this.f.client || this.f.status;
        body.innerHTML = emptyState('search', filtered ? 'No matching queries' : 'No queries logged', filtered ? 'Try a different search or status filter.' : '');
        foot.hidden = true;
        return;
      }
      body.innerHTML = `<div class="table-wrap"><table class="table">
        <thead><tr><th class="hide-sm">Time</th><th>Domain</th><th class="hide-sm">Type</th><th class="hide-sm">Client</th><th>Status</th><th class="right hide-sm">Duration</th><th class="actions"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>${rows.map(r => {
          const dom = trimDot(r.domain);
          const st = statusOf(r.status);
          return `<tr>
            <td class="num hide-sm" title="${esc(fmtTime(r.timestamp))}" style="white-space:nowrap">${esc(tf.format(new Date(r.timestamp * 1000)))}<div class="cell-sub">${esc(fmtAgo(r.timestamp))}</div></td>
            <td><div class="cell-domain mono" title="${esc(dom)}">${esc(dom)}</div><div class="cell-sub show-sm">${esc(fmtAgo(r.timestamp))} · ${esc(qtype(r.query_type))} · ${esc(r.client || '')}</div></td>
            <td class="hide-sm"><span class="tag">${esc(qtype(r.query_type))}</span></td>
            <td class="mono hide-sm">${r.client ? `<a href="#/queries?client=${encodeURIComponent(r.client)}">${esc(r.client)}</a>` : '—'}</td>
            <td>${statusPill(r.status)}</td>
            <td class="right num hide-sm">${r.elapsed_ms == null ? '—' : r.elapsed_ms < 1 ? '&lt;1 ms' : `${nf.format(r.elapsed_ms)} ms`}</td>
            <td class="actions"><span class="row-actions">${st.label === 'Blocked'
              ? `<button class="btn btn-sm" data-act="ql-rule" data-list="allow" data-domain="${esc(dom)}">${icon('check')}Allow</button>`
              : `<button class="btn btn-sm btn-danger" data-act="ql-rule" data-list="deny" data-domain="${esc(dom)}">${icon('ban')}Block</button>`}</span></td>
          </tr>`;
        }).join('')}</tbody></table></div>`;
      foot.hidden = false;
      foot.innerHTML = `<span class="muted">Newest first</span>${pager(this.f.offset, this.limit, this.total, 'ql-page')}`;
    } catch (e) {
      if (body) body.innerHTML = errorState(e, 'ql-refresh');
      if (foot) foot.hidden = true;
    }
  },
  actions: {
    'ql-refresh'() { pages.queries.load(); },
    'ql-page'(el) { const p = pages.queries; p.f.offset = Math.max(0, p.f.offset + Number(el.dataset.dir) * p.limit); p.load(); },
    async 'ql-enable'(el) {
      await withBusy(el, () => api('/api/config', { method: 'PATCH', body: { dns: { 'query-log': true } } }));
      app.invalidateConfig();
      $('#ql-banner').innerHTML = '';
      toast('Query logging turned on');
    },
    async 'ql-rule'(el) {
      const allow = el.dataset.list === 'allow', domain = el.dataset.domain;
      const ok = await confirmDialog({
        title: allow ? 'Allow this domain?' : 'Block this domain?',
        message: `<span class="mono">${esc(domain)}</span> will be added to your ${allow ? 'allowlist and always resolved' : 'denylist and always blocked'}.`,
        confirm: allow ? 'Allow domain' : 'Block domain', danger: !allow,
      });
      if (!ok) return;
      try {
        await api(allow ? '/api/allowlist' : '/api/denylist', { method: 'POST', body: { domain } });
        toast(`${domain} ${allow ? 'allowed' : 'blocked'}`);
      } catch (e) { toast(e.message, 'error'); }
    },
  },
};

// Blocklists ──────────────────────────────────────────────────────────────────
pages.blocklists = {
  title: 'Blocklists', sub: 'Domains filtered for every device on the network',
  limit: 50,
  render() {
    this.offset = 0;
    return `
      <div class="grid grid-2">
        <div class="card">
          <div class="card-head"><div><h2>Blocklist source</h2><div class="desc">A hosts-format list downloaded and refreshed automatically</div></div></div>
          <div class="card-body stack">
            <div class="field"><label for="bl-url">List URL</label>
              <input class="input mono" id="bl-url" placeholder="https://…" spellcheck="false" autocomplete="off">
              <div class="hint">Hosts file format, e.g. StevenBlack/hosts.</div></div>
          </div>
          <div class="card-foot"><span class="hint" id="bl-interval"></span>
            <div class="toolbar"><button class="btn" data-act="bl-refresh" data-busy="Updating…">${icon('refresh')}Update now</button>
            <button class="btn btn-primary" data-act="bl-save" data-busy="Saving…">Save source</button></div></div>
        </div>
        <div class="card">
          <div class="card-head"><div><h2>Coverage</h2><div class="desc">What is currently being filtered</div></div></div>
          <div class="grid grid-2" style="gap:0" id="bl-stats">${skeletonRows(2)}</div>
        </div>
      </div>
      <div class="card" style="margin-top:16px">
        <div class="card-head">
          <div><h2>Blocked domains</h2><div class="desc">Imported from the source list, plus domains you add here</div></div>
          <form novalidate class="toolbar" id="bl-add" autocomplete="off">
            <input class="input mono" id="bl-domain" placeholder="ads.example.com" style="width:240px" spellcheck="false" aria-label="Domain to block">
            <button class="btn btn-primary" type="submit">${icon('plus')}Add</button>
          </form>
        </div>
        <div id="bl-body">${skeletonRows(8)}</div>
        <div class="card-foot" id="bl-foot" hidden></div>
      </div>`;
  },
  async mount() {
    $('#bl-add').addEventListener('submit', e => { e.preventDefault(); this.add(); });
    await Promise.all([this.loadInfo(), this.loadEntries()]);
  },
  unmount() { clearInterval(this.poll); },
  async loadInfo() {
    try {
      const [info, cfg] = await Promise.all([api('/api/blocklist'), app.config(true)]);
      if (!$('#bl-url')) return;
      this.count = info.domains;
      if (document.activeElement !== $('#bl-url')) $('#bl-url').value = cfg?.blocking?.['source-url'] || info.source || '';
      const every = cfg?.blocking?.['refresh-interval'];
      $('#bl-interval').textContent = every ? `Refreshes every ${fmtDuration(every)}` : '';
      const mode = cfg?.dns?.['blocking-mode'];
      const on = mode && mode !== 'DISABLED' && mode !== 'Disabled';
      $('#bl-stats').innerHTML = `
        <div class="stat" style="border-right:1px solid var(--border)"><div class="stat-label">${icon('database')}Domains on the list</div><div class="stat-value">${fmtNum(info.domains)}</div><div class="stat-meta">Exact-match entries</div></div>
        <div class="stat"><div class="stat-label">${icon(on ? 'shieldCheck' : 'shieldOff')}Protection</div><div class="stat-value" style="font-size:20px;margin-top:12px">${on ? '<span class="pill good">' + icon('check') + 'Active</span>' : '<span class="pill warn">' + icon('alert') + 'Paused</span>'}</div><div class="stat-meta">${on ? `Mode: ${esc((BLOCKING_MODES.find(m => m.v === String(mode).toUpperCase()) || {}).label || mode)}` : 'Blocked domains resolve normally'}</div></div>`;
    } catch (e) {
      $('#bl-stats') && ($('#bl-stats').innerHTML = `<div style="grid-column:1/-1">${errorState(e)}</div>`);
    }
  },
  async loadEntries() {
    const body = $('#bl-body'), foot = $('#bl-foot');
    try {
      const d = await api(`/api/blocklist/entries?limit=${this.limit}&offset=${this.offset}`);
      if (!$('#bl-body')) return;
      const rows = d.entries || [];
      if (!rows.length) {
        body.innerHTML = emptyState('shield', 'The blocklist is empty', 'Save a source list or add domains manually.');
        foot.hidden = true;
        return;
      }
      body.innerHTML = `<div class="table-wrap"><table class="table"><thead><tr><th>Domain</th><th class="actions"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>${rows.map(dm => `<tr><td><div class="cell-domain mono">${esc(dm)}</div></td><td class="actions"><span class="row-actions"><button class="btn btn-sm btn-ghost btn-icon" data-act="bl-del" data-domain="${esc(dm)}" aria-label="Remove ${esc(dm)}" title="Remove">${icon('trash')}</button></span></td></tr>`).join('')}</tbody></table></div>`;
      foot.hidden = false;
      foot.innerHTML = `<span class="muted">Alphabetical</span>${pager(this.offset, this.limit, d.total || 0, 'bl-page')}`;
    } catch (e) {
      if (body) body.innerHTML = errorState(e);
    }
  },
  async add() {
    const input = $('#bl-domain'), domain = input.value.trim().toLowerCase();
    if (!DOMAIN.test(domain)) { input.classList.add('invalid'); toast('Enter a valid domain name', 'error'); return; }
    input.classList.remove('invalid');
    try {
      await api('/api/blocklist', { method: 'POST', body: { domain } });
      input.value = '';
      toast(`${domain} added to the blocklist`);
      this.loadEntries(); this.loadInfo();
    } catch (e) { toast(e.message, 'error'); }
  },
  watchRefresh(before) {
    // The refresh runs in the background; poll the count until it changes.
    clearInterval(this.poll);
    let n = 0;
    this.poll = setInterval(async () => {
      n++;
      try {
        const info = await api('/api/blocklist');
        if (info.domains !== before || n >= 10) {
          clearInterval(this.poll);
          if (!$('#bl-url')) return;
          toast(info.domains !== before ? `Blocklist updated · ${nf.format(info.domains)} domains` : 'Blocklist is up to date', info.domains !== before ? 'success' : 'info');
          this.loadInfo(); this.loadEntries();
        }
      } catch { clearInterval(this.poll); }
    }, 3000);
  },
  actions: {
    async 'bl-save'(el) {
      const url = $('#bl-url').value.trim();
      try { new URL(url); } catch { $('#bl-url').classList.add('invalid'); toast('Enter a valid http(s) URL', 'error'); return; }
      $('#bl-url').classList.remove('invalid');
      const p = pages.blocklists;
      try {
        await withBusy(el, async () => {
          await api('/api/config', { method: 'PATCH', body: { blocking: { 'source-url': url } } });
          app.invalidateConfig();
          await api('/api/blocklist/refresh', { method: 'POST' });
        });
        toast('Source saved · downloading the new list…', 'info');
        p.watchRefresh(p.count);
      } catch (e) { toast(e.message, 'error'); }
    },
    async 'bl-refresh'(el) {
      const p = pages.blocklists;
      try {
        await withBusy(el, () => api('/api/blocklist/refresh', { method: 'POST' }));
        toast('Downloading the latest list…', 'info');
        p.watchRefresh(p.count);
      } catch (e) { toast(e.message, 'error'); }
    },
    'bl-page'(el) { const p = pages.blocklists; p.offset = Math.max(0, p.offset + Number(el.dataset.dir) * p.limit); p.loadEntries(); },
    async 'bl-del'(el) {
      const domain = el.dataset.domain;
      if (!await confirmDialog({ title: 'Remove from blocklist?', message: `<span class="mono">${esc(domain)}</span> will no longer be blocked. A scheduled update of the source list may add it back.`, confirm: 'Remove', danger: true })) return;
      try {
        await api('/api/blocklist/' + encodeURIComponent(domain), { method: 'DELETE' });
        toast(`${domain} removed`);
        pages.blocklists.loadEntries(); pages.blocklists.loadInfo();
      } catch (e) { toast(e.message, 'error'); }
    },
  },
};

// Allow & deny ────────────────────────────────────────────────────────────────
pages.rules = {
  title: 'Allow & deny', sub: 'Your own rules, applied before the blocklist',
  tab: 'allow',
  render() {
    return `
      <div class="card">
        <div class="tabs" role="tablist">
          <button data-act="rl-tab" data-t="allow" role="tab" class="${this.tab === 'allow' ? 'on' : ''}">${icon('checkCircle')}Allowlist <span class="count" id="rl-c-allow">·</span></button>
          <button data-act="rl-tab" data-t="deny" role="tab" class="${this.tab === 'deny' ? 'on' : ''}">${icon('ban')}Denylist <span class="count" id="rl-c-deny">·</span></button>
        </div>
        <div class="card-body" style="border-bottom:1px solid var(--border)">
          <p class="hint" id="rl-desc" style="margin-bottom:12px"></p>
          <form novalidate class="toolbar" id="rl-add" autocomplete="off">
            <div class="input-group grow">${icon('globe')}<input class="input mono" id="rl-domain" placeholder="example.com" spellcheck="false" aria-label="Domain"></div>
            <button class="btn btn-primary" type="submit">${icon('plus')}<span id="rl-add-label">Add</span></button>
          </form>
        </div>
        <div id="rl-body">${skeletonRows(6)}</div>
      </div>`;
  },
  async mount() {
    $('#rl-add').addEventListener('submit', e => { e.preventDefault(); this.add(); });
    this.load();
  },
  async load() {
    const allow = this.tab === 'allow';
    $('#rl-desc').textContent = allow
      ? 'Allowed domains always resolve, even when they appear on the blocklist. Use this to fix sites that break.'
      : 'Denied domains are always blocked, whether or not the blocklist includes them.';
    $('#rl-add-label').textContent = allow ? 'Allow domain' : 'Block domain';
    const [a, d] = await Promise.allSettled([api('/api/allowlist'), api('/api/denylist')]);
    if (!$('#rl-body')) return;
    if (a.status === 'fulfilled') $('#rl-c-allow').textContent = a.value.length;
    if (d.status === 'fulfilled') $('#rl-c-deny').textContent = d.value.length;
    const cur = allow ? a : d;
    if (cur.status !== 'fulfilled') { $('#rl-body').innerHTML = errorState(cur.reason); return; }
    const rows = (cur.value || []).slice().sort((x, y) => String(x.domain).localeCompare(String(y.domain)));
    if (!rows.length) {
      $('#rl-body').innerHTML = emptyState(allow ? 'checkCircle' : 'ban', allow ? 'No allowed domains' : 'No denied domains', allow ? 'Add a domain above to always let it through.' : 'Add a domain above to always block it.');
      return;
    }
    $('#rl-body').innerHTML = `<div class="table-wrap"><table class="table"><thead><tr><th>Domain</th><th>Status</th><th class="hide-sm">Added</th><th class="actions"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows.map(r => `<tr><td><div class="cell-domain mono">${esc(r.domain)}</div>${r.comment ? `<div class="cell-sub">${esc(r.comment)}</div>` : ''}</td>
        <td>${r.enabled === false ? `<span class="pill">Disabled</span>` : `<span class="pill ${allow ? 'good' : 'bad'}">${icon(allow ? 'check' : 'ban')}${allow ? 'Allowed' : 'Blocked'}</span>`}</td>
        <td class="hide-sm muted">${r.date_added ? esc(fmtAgo(r.date_added)) : '—'}</td>
        <td class="actions"><span class="row-actions"><button class="btn btn-sm btn-ghost btn-icon" data-act="rl-del" data-id="${esc(r.id)}" data-domain="${esc(r.domain)}" aria-label="Remove ${esc(r.domain)}" title="Remove">${icon('trash')}</button></span></td></tr>`).join('')}</tbody></table></div>`;
  },
  async add() {
    const input = $('#rl-domain'), domain = input.value.trim().toLowerCase();
    if (!DOMAIN.test(domain)) { input.classList.add('invalid'); toast('Enter a valid domain name', 'error'); return; }
    input.classList.remove('invalid');
    const allow = this.tab === 'allow';
    try {
      await api(allow ? '/api/allowlist' : '/api/denylist', { method: 'POST', body: { domain } });
      input.value = '';
      toast(`${domain} ${allow ? 'allowed' : 'blocked'}`);
      this.load();
    } catch (e) { toast(e.message, 'error'); }
  },
  actions: {
    'rl-tab'(el) { pages.rules.tab = el.dataset.t; $$('[data-act="rl-tab"]').forEach(b => b.classList.toggle('on', b === el)); $('#rl-body').innerHTML = skeletonRows(6); pages.rules.load(); },
    async 'rl-del'(el) {
      const allow = pages.rules.tab === 'allow';
      if (!await confirmDialog({ title: 'Remove rule?', message: `<span class="mono">${esc(el.dataset.domain)}</span> will be removed from your ${allow ? 'allowlist' : 'denylist'}.`, confirm: 'Remove', danger: true })) return;
      try {
        await api(`/api/${allow ? 'allowlist' : 'denylist'}/${encodeURIComponent(el.dataset.id)}`, { method: 'DELETE' });
        toast('Rule removed');
        pages.rules.load();
      } catch (e) { toast(e.message, 'error'); }
    },
  },
};

// Upstream DNS ────────────────────────────────────────────────────────────────
pages.upstreams = {
  title: 'Upstream DNS', sub: 'Where NimbusDNS sends queries it cannot answer itself',
  render() {
    this.mode = 'provider'; this.selected = null; this.latency = {};
    return `
      <div class="card">
        <div class="card-head"><div><h2>Active servers</h2><div class="desc">Tried in order; the next one takes over if a server fails</div></div></div>
        <div id="up-active">${skeletonRows(2)}</div>
      </div>
      <div class="card" style="margin-top:16px">
        <div class="card-head">
          <div><h2>Change upstream</h2><div class="desc">All providers below are reached over DNS-over-TLS (port 853)</div></div>
          <div class="seg"><button data-act="up-mode" data-m="provider" class="on">Provider</button><button data-act="up-mode" data-m="custom">Custom</button></div>
        </div>
        <div class="card-body" id="up-provider">
          <div class="providers">${PROVIDERS.map(p => `
            <button type="button" class="provider" data-act="up-pick" data-id="${p.id}" aria-pressed="false">
              <div class="p-top"><div><div class="p-name">${esc(p.name)}</div><div class="p-org">${esc(p.org)}</div></div><span class="check">${icon('check')}</span></div>
              <div class="p-meta"><span>${esc(p.note)}</span><span class="latency" id="lat-${p.id}"><span class="muted">—</span></span></div>
            </button>`).join('')}</div>
          <p class="hint" style="margin-top:12px">Latency is the TCP connect time from this server to the provider.</p>
        </div>
        <div class="card-body" id="up-custom" hidden>
          <div class="form-grid">
            <div class="field"><label for="up-addr">Primary address</label><input class="input mono" id="up-addr" placeholder="1.1.1.1" spellcheck="false"></div>
            <div class="field"><label for="up-addr2">Secondary address <span class="muted">(optional)</span></label><input class="input mono" id="up-addr2" placeholder="1.0.0.1" spellcheck="false"></div>
            <div class="field"><label for="up-host">TLS server name</label><input class="input mono" id="up-host" placeholder="cloudflare-dns.com" spellcheck="false"><div class="hint">Must match the server's certificate.</div></div>
            <div class="field"><label for="up-port">Port</label><input class="input" id="up-port" type="number" min="1" max="65535" value="853"></div>
          </div>
        </div>
        <div class="card-foot"><span class="hint" id="up-summary">Select a provider</span><button class="btn btn-primary" data-act="up-save" data-busy="Applying…" disabled>Apply</button></div>
      </div>`;
  },
  async mount() {
    $('#up-custom').addEventListener('input', () => this.updateSummary());
    await this.loadActive();
    PROVIDERS.forEach(p => this.measure(p.id, p.ips[0], 853));
  },
  async loadActive() {
    try {
      const cfg = await app.config(true);
      if (!$('#up-active')) return;
      const ups = (cfg?.dns?.upstreams || []).map(upstreamParts).filter(Boolean);
      this.current = ups;
      if (!ups.length) { $('#up-active').innerHTML = emptyState('server', 'No upstream servers', 'Pick a provider below.'); return; }
      $('#up-active').innerHTML = ups.map((u, i) => {
        const prov = PROVIDERS.find(p => p.ips.includes(u.address));
        return `<div class="up-row"><span class="up-idx">${i + 1}</span>
          <div class="up-main"><div style="font-weight:600">${esc(prov ? prov.name : (u.hostname || u.address))}</div>
          <div class="cell-sub mono">${esc(u.address)}:${esc(u.port)}${u.hostname ? ' · ' + esc(u.hostname) : ''}</div></div>
          <span class="tag">${u.proto}</span>${u.proto === 'DoT' ? `<span class="pill good">${icon('lock')}Encrypted</span>` : `<span class="pill warn">${icon('alert')}Plain text</span>`}
          <span class="latency hide-sm" id="lat-active-${i}" style="min-width:64px;justify-content:flex-end"><span class="muted">—</span></span></div>`;
      }).join('');
      ups.forEach((u, i) => this.measure(`active-${i}`, u.address, u.port));
      const match = PROVIDERS.find(p => ups[0] && p.ips.includes(ups[0].address));
      if (match) this.pick(match.id, true);
    } catch (e) { $('#up-active') && ($('#up-active').innerHTML = errorState(e)); }
  },
  async measure(id, ip, port) {
    const el = () => $(`#lat-${id}`);
    if (!el()) return;
    el().innerHTML = `<span class="skeleton" style="width:40px;height:12px;display:inline-block"></span>`;
    try {
      const r = await api('/api/dns/benchmark', { method: 'POST', body: { ip, port } });
      if (!el()) return;
      const ms = r?.latency_ms;
      el().innerHTML = ms == null
        ? `<span class="dot bad"></span><span>Unreachable</span>`
        : `<span class="dot ${ms < 50 ? 'good' : ms < 150 ? 'warn' : 'bad'}"></span><span>${nf.format(ms)} ms</span>`;
    } catch { el() && (el().innerHTML = `<span class="muted">—</span>`); }
  },
  pick(id, initial) {
    this.selected = id;
    $$('.provider').forEach(b => { const on = b.dataset.id === id; b.classList.toggle('on', on); b.setAttribute('aria-pressed', on); });
    this.initialPick = initial ? id : this.initialPick;
    this.updateSummary();
  },
  build() {
    if (this.mode === 'provider') {
      const p = PROVIDERS.find(x => x.id === this.selected);
      return p ? p.ips.map(ip => ({ Tls: { address: ip, port: 853, hostname: p.hostname } })) : null;
    }
    const a = $('#up-addr').value.trim(), a2 = $('#up-addr2').value.trim(), host = $('#up-host').value.trim(), port = parseInt($('#up-port').value, 10);
    const ipOk = v => IPV4.test(v) || /^[0-9a-f:]+$/i.test(v) && v.includes(':');
    if (!ipOk(a) || (a2 && !ipOk(a2)) || !DOMAIN.test(host) || !(port > 0 && port < 65536)) return null;
    return [a, a2].filter(Boolean).map(ip => ({ Tls: { address: ip, port, hostname: host } }));
  },
  updateSummary() {
    const ups = this.build();
    const btn = $('[data-act="up-save"]');
    const unchanged = this.mode === 'provider' && this.selected === this.initialPick;
    btn.disabled = !ups || unchanged;
    $('#up-summary').textContent = !ups
      ? (this.mode === 'provider' ? 'Select a provider' : 'Enter an IP address, TLS name and port')
      : unchanged ? 'Currently in use' : `${ups.length} server${ups.length > 1 ? 's' : ''} · ${ups[0].Tls.hostname}`;
  },
  actions: {
    'up-pick'(el) { pages.upstreams.pick(el.dataset.id); },
    'up-mode'(el) {
      const p = pages.upstreams;
      p.mode = el.dataset.m;
      $$('[data-act="up-mode"]').forEach(b => b.classList.toggle('on', b === el));
      $('#up-provider').hidden = p.mode !== 'provider';
      $('#up-custom').hidden = p.mode !== 'custom';
      p.updateSummary();
    },
    async 'up-save'(el) {
      const p = pages.upstreams, ups = p.build();
      if (!ups) return;
      try {
        await withBusy(el, () => api('/api/config', { method: 'PATCH', body: { dns: { upstreams: ups } } }));
        app.invalidateConfig();
        toast('Upstream servers updated');
        p.initialPick = p.mode === 'provider' ? p.selected : null;
        p.loadActive();
      } catch (e) { toast(e.message, 'error'); }
    },
  },
};

// DHCP ────────────────────────────────────────────────────────────────────────
pages.dhcp = {
  title: 'DHCP', sub: 'Address assignment for devices on your LAN',
  render() {
    return `
      <div class="grid grid-4" id="dh-tiles">${[0, 1, 2, 3].map(() => `<div class="card stat"><div class="skeleton" style="height:14px;width:50%"></div><div class="skeleton" style="height:24px;width:60%;margin-top:12px"></div></div>`).join('')}</div>
      <div class="card" style="margin-top:16px">
        <div class="card-head"><div><h2>Leases</h2><div class="desc">Devices that currently hold an address</div></div>
          <div class="input-group" style="width:260px">${icon('search')}<input class="input" id="dh-q" placeholder="Filter by name, IP, MAC, vendor" autocomplete="off" spellcheck="false"></div></div>
        <div id="dh-leases">${skeletonRows(6)}</div>
      </div>
      <form novalidate class="card" style="margin-top:16px" id="dh-form" autocomplete="off">
        <div class="card-head"><div><h2>Server settings</h2><div class="desc">Only one DHCP server should run on a network</div></div>
          <label class="switch" title="Enable DHCP server"><input type="checkbox" id="dh-enabled"><span class="track"></span><span class="sr-only">Enable DHCP server</span></label></div>
        <div class="card-body">
          <div class="form-grid">
            <div class="field"><label for="dh-start">Range start</label><input class="input mono" id="dh-start" placeholder="192.168.1.100"></div>
            <div class="field"><label for="dh-end">Range end</label><input class="input mono" id="dh-end" placeholder="192.168.1.200"></div>
            <div class="field"><label for="dh-router">Gateway</label><input class="input mono" id="dh-router" placeholder="192.168.1.1"></div>
            <div class="field"><label for="dh-lease">Lease duration</label><div class="input-suffix"><input class="input" id="dh-lease" type="number" min="1" step="1"><span class="addon">hours</span></div></div>
          </div>
        </div>
        <div class="card-foot"><span class="hint" id="dh-note"></span><button class="btn btn-primary" type="submit" data-busy="Saving…" id="dh-save">Save changes</button></div>
      </form>`;
  },
  async mount() {
    $('#dh-q').addEventListener('input', () => this.drawLeases());
    $('#dh-form').addEventListener('submit', e => { e.preventDefault(); this.save(); });
    $('#dh-enabled').addEventListener('change', () => this.syncForm());
    const [st, leases, cfg] = await Promise.allSettled([api('/api/dhcp'), api('/api/dhcp/leases'), app.config(true)]);
    if (!$('#dh-tiles')) return;
    const c = cfg.status === 'fulfilled' ? cfg.value?.dhcp || {} : {};
    this.leases = leases.status === 'fulfilled' ? (leases.value || []) : null;
    const enabled = st.status === 'fulfilled' ? st.value.enabled : !!c.enabled;
    const start = c['pool-start'], end = c['pool-end'];
    const size = start && end && IPV4.test(start) && IPV4.test(end) ? ipNum(end) - ipNum(start) + 1 : null;
    const used = this.leases ? this.leases.length : null;
    $('#dh-tiles').innerHTML = [
      { ic: 'network', label: 'Server', value: enabled ? `<span class="pill good">${icon('check')}Running</span>` : `<span class="pill">Disabled</span>`, meta: c.interface ? `Interface ${esc(c.interface)}` : 'All interfaces', small: true },
      { ic: 'users', label: 'Active leases', value: used != null ? nf.format(used) : '—', meta: size ? `${fmtPct((used / size) * 100, 0)} of the pool in use` : '' },
      { ic: 'layers', label: 'Address pool', value: size ? nf.format(size) : '—', meta: start && end ? `<span class="mono">${esc(start)} – ${esc(end)}</span>` : 'Not configured', meter: size && used != null ? used / size : null },
      { ic: 'clock', label: 'Lease duration', value: esc(fmtLease(c['lease-time'])), meta: c.router ? `Gateway <span class="mono">${esc(c.router)}</span>` : '' },
    ].map(t => `<div class="card stat"><div class="stat-label">${icon(t.ic)}${t.label}</div><div class="stat-value" ${t.small ? 'style="font-size:20px;margin-top:12px"' : ''}>${t.value}</div>${t.meter != null ? `<div class="meter"><span style="width:${Math.min(100, t.meter * 100)}%"></span></div>` : ''}<div class="stat-meta">${t.meta}</div></div>`).join('');
    $('#dh-enabled').checked = enabled;
    $('#dh-start').value = start || '';
    $('#dh-end').value = end || '';
    $('#dh-router').value = c.router || '';
    $('#dh-lease').value = c['lease-time'] ? Math.max(1, Math.round(c['lease-time'] / 3600)) : 24;
    this.syncForm();
    this.drawLeases();
  },
  syncForm() {
    const on = $('#dh-enabled').checked;
    $$('#dh-form .form-grid input').forEach(i => { i.disabled = !on; });
    $('#dh-note').textContent = on ? 'Changes apply to new and renewed leases.' : 'DHCP is off: devices must get addresses elsewhere.';
  },
  drawLeases() {
    const el = $('#dh-leases');
    if (!el) return;
    if (!this.leases) { el.innerHTML = errorState({ message: 'Leases are unavailable' }); return; }
    const q = $('#dh-q').value.trim().toLowerCase();
    const rows = this.leases
      .map(l => ({ ...l, macS: macStr(l.mac) }))
      .filter(l => !q || [l.hostname, l.ip, l.macS, l.vendor].some(v => String(v || '').toLowerCase().includes(q)))
      .sort((a, b) => ipNum(a.ip) - ipNum(b.ip));
    if (!rows.length) { el.innerHTML = emptyState('wifi', q ? 'No matching devices' : 'No active leases', q ? '' : 'Devices appear here once they request an address.'); return; }
    el.innerHTML = `<div class="table-wrap"><table class="table"><thead><tr><th>Device</th><th>IP address</th><th class="hide-sm">MAC address</th><th>Expires</th></tr></thead>
      <tbody>${rows.map(l => `<tr>
        <td><div style="font-weight:550">${l.hostname ? esc(l.hostname) : '<span class="muted">Unnamed device</span>'}</div><div class="cell-sub">${esc(l.vendor || 'Unknown vendor')}</div></td>
        <td class="mono"><a href="#/queries?client=${encodeURIComponent(l.ip)}" title="Show this device's queries">${esc(l.ip)}</a></td>
        <td class="mono hide-sm">${esc(l.macS)}</td>
        <td title="${esc(fmtTime(l.expires_at))}">${esc(fmtIn(l.expires_at))}</td></tr>`).join('')}</tbody></table></div>`;
  },
  async save() {
    const on = $('#dh-enabled').checked;
    const v = id => $(id).value.trim();
    const dhcp = { enabled: on };
    if (on) {
      for (const id of ['#dh-start', '#dh-end', '#dh-router']) {
        const ok = IPV4.test(v(id));
        $(id).classList.toggle('invalid', !ok);
        if (!ok) { toast('Enter valid IPv4 addresses', 'error'); return; }
      }
      if (ipNum(v('#dh-start')) > ipNum(v('#dh-end'))) { toast('The range start must come before the range end', 'error'); return; }
      const hours = parseInt(v('#dh-lease'), 10);
      if (!(hours > 0)) { toast('Lease duration must be at least one hour', 'error'); return; }
      Object.assign(dhcp, { 'pool-start': v('#dh-start'), 'pool-end': v('#dh-end'), router: v('#dh-router'), 'lease-time': hours * 3600 });
    }
    try {
      await withBusy($('#dh-save'), () => api('/api/config', { method: 'PATCH', body: { dhcp } }));
      app.invalidateConfig();
      toast('DHCP settings saved');
    } catch (e) { toast(e.message, 'error'); }
  },
  actions: {},
};

// Settings ────────────────────────────────────────────────────────────────────
pages.settings = {
  title: 'Settings', sub: 'Filtering behaviour, performance and security',
  render() {
    const t = theme.get();
    return `
      <form novalidate class="card" id="st-form" autocomplete="off">
        <div class="card-head"><div><h2>DNS</h2><div class="desc">How blocked queries are answered and how the resolver behaves</div></div></div>
        <div class="setting-row"><div class="s-text"><div class="s-title">Blocking response</div><div class="s-desc" id="st-mode-desc">What clients receive for a blocked domain</div></div>
          <div class="s-control"><select class="select" id="st-mode">${BLOCKING_MODES.map(m => `<option value="${m.v}">${m.label}</option>`).join('')}<option value="DISABLED">Off (no blocking)</option></select></div></div>
        <div class="setting-row" id="st-ip-row" hidden><div class="s-text"><div class="s-title">Blocking address</div><div class="s-desc">Returned for blocked A/AAAA queries</div></div>
          <div class="s-control"><input class="input mono" id="st-ip" placeholder="0.0.0.0"></div></div>
        <div class="setting-row"><div class="s-text"><div class="s-title">Query logging</div><div class="s-desc">Store every query for the query log and top lists. Turn off for maximum privacy.</div></div>
          <div class="s-control auto"><label class="switch"><input type="checkbox" id="st-log"><span class="track"></span><span class="sr-only">Query logging</span></label></div></div>
        <div class="setting-row"><div class="s-text"><div class="s-title">Cache size</div><div class="s-desc">Answers kept in memory. Larger caches answer more queries instantly.</div></div>
          <div class="s-control"><div class="input-suffix"><input class="input" type="number" id="st-cache" min="0" max="1000000" step="1"><span class="addon">entries</span></div></div></div>
        <div class="setting-row"><div class="s-text"><div class="s-title">Rate limit</div><div class="s-desc">Maximum queries per second from a single client. Excess queries are refused.</div></div>
          <div class="s-control"><div class="input-suffix"><input class="input" type="number" id="st-rate" min="1" max="100000" step="1"><span class="addon">per second</span></div></div></div>
        <div class="setting-row"><div class="s-text"><div class="s-title">Blocklist updates</div><div class="s-desc">How often the source list is downloaded again</div></div>
          <div class="s-control"><select class="select" id="st-refresh">
            ${[[21600, 'Every 6 hours'], [43200, 'Every 12 hours'], [86400, 'Every day'], [172800, 'Every 2 days'], [604800, 'Every week']].map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}
          </select></div></div>
        <div class="card-foot"><span class="hint" id="st-dirty">All changes saved</span><div class="toolbar"><button class="btn" type="button" data-act="st-reset" id="st-reset" disabled>Discard</button><button class="btn btn-primary" type="submit" id="st-save" data-busy="Saving…" disabled>Save changes</button></div></div>
      </form>

      <div class="grid grid-2" style="margin-top:16px;align-items:start">
        <form novalidate class="card" id="pw-form" autocomplete="off">
          <div class="card-head"><div><h2>Admin password</h2><div class="desc" id="pw-desc">Protects this panel and its API</div></div></div>
          <div class="card-body stack">
            <input type="text" autocomplete="username" value="admin" hidden>
            <div class="field"><label for="pw-new">New password</label><input class="input" type="password" id="pw-new" autocomplete="new-password" minlength="8"></div>
            <div class="field"><label for="pw-confirm">Confirm password</label><input class="input" type="password" id="pw-confirm" autocomplete="new-password"><div class="hint">At least 8 characters.</div></div>
          </div>
          <div class="card-foot"><span></span><button class="btn btn-primary" type="submit" data-busy="Saving…" id="pw-save">${icon('key')}Update password</button></div>
        </form>
        <div class="stack">
          <div class="card">
            <div class="card-head"><div><h2>Appearance</h2><div class="desc">Applies to this browser</div></div></div>
            <div class="card-body"><div class="seg" role="radiogroup" aria-label="Theme">
              ${[['system', 'monitor', 'System'], ['light', 'sun', 'Light'], ['dark', 'moon', 'Dark']].map(([v, ic, l]) => `<button type="button" data-act="st-theme" data-v="${v}" class="${t === v ? 'on' : ''}" role="radio" aria-checked="${t === v}" style="display:inline-flex;align-items:center;gap:6px">${icon(ic)}${l}</button>`).join('')}
            </div></div>
          </div>
          <div class="card">
            <div class="card-head"><div><h2>About</h2></div><a class="btn btn-sm btn-ghost" href="https://github.com/ismkdc/nimbusdns" target="_blank" rel="noopener">GitHub ${icon('external')}</a></div>
            <div id="st-about">${skeletonRows(3)}</div>
          </div>
        </div>
      </div>`;
  },
  async mount() {
    const form = $('#st-form');
    form.addEventListener('input', () => this.dirty());
    form.addEventListener('change', () => this.dirty());
    form.addEventListener('submit', e => { e.preventDefault(); this.save(); });
    $('#pw-form').addEventListener('submit', e => { e.preventDefault(); this.changePassword(); });
    $('#pw-desc').textContent = app.info?.password_set ? 'Protects this panel and its API' : 'No password is set: anyone on your network can change settings';
    try {
      this.cfg = await app.config(true);
      if (!$('#st-form')) return;
      this.fill();
    } catch (e) { toast(e.message, 'error'); }
    this.loadAbout();
  },
  values() {
    return {
      mode: $('#st-mode').value, ip: $('#st-ip').value.trim(), log: $('#st-log').checked,
      cache: $('#st-cache').value, rate: $('#st-rate').value, refresh: $('#st-refresh').value,
    };
  },
  fill() {
    const d = this.cfg?.dns || {}, b = this.cfg?.blocking || {};
    const mode = String(d['blocking-mode'] || 'NULL').toUpperCase();
    $('#st-mode').value = $(`#st-mode option[value="${mode}"]`) ? mode : 'NULL';
    $('#st-ip').value = d['blocking-ip'] || '0.0.0.0';
    $('#st-log').checked = !!d['query-log'];
    $('#st-cache').value = d['cache-size'] ?? 10000;
    $('#st-rate').value = d['rate-limit'] ?? 1000;
    const r = b['refresh-interval'] ?? 86400;
    if (!$(`#st-refresh option[value="${r}"]`)) $('#st-refresh').insertAdjacentHTML('beforeend', `<option value="${r}">Every ${esc(fmtDuration(r))}</option>`);
    $('#st-refresh').value = r;
    this.initial = JSON.stringify(this.values());
    this.dirty();
  },
  dirty() {
    const v = this.values();
    $('#st-ip-row').hidden = v.mode !== 'IP';
    const m = BLOCKING_MODES.find(x => x.v === v.mode);
    $('#st-mode-desc').textContent = m ? m.desc : 'Blocked domains resolve normally';
    const changed = JSON.stringify(v) !== this.initial;
    $('#st-save').disabled = !changed; $('#st-reset').disabled = !changed;
    $('#st-dirty').textContent = changed ? 'You have unsaved changes' : 'All changes saved';
  },
  async save() {
    const v = this.values();
    if (v.mode === 'IP' && !IPV4.test(v.ip) && !/^[0-9a-f:]+$/i.test(v.ip)) { $('#st-ip').classList.add('invalid'); toast('Enter a valid IP address', 'error'); return; }
    $('#st-ip').classList.remove('invalid');
    const body = {
      dns: { 'blocking-mode': v.mode, 'query-log': v.log, 'cache-size': Math.max(0, parseInt(v.cache, 10) || 0), 'rate-limit': Math.max(1, parseInt(v.rate, 10) || 1) },
      blocking: { 'refresh-interval': parseInt(v.refresh, 10) || 86400 },
    };
    if (v.mode === 'IP') body.dns['blocking-ip'] = v.ip;
    try {
      await withBusy($('#st-save'), () => api('/api/config', { method: 'PATCH', body }));
      app.invalidateConfig();
      this.cfg = await app.config(true);
      this.fill();
      app.refreshProtection();
      toast('Settings saved');
    } catch (e) { toast(e.message, 'error'); }
  },
  async changePassword() {
    const p1 = $('#pw-new').value, p2 = $('#pw-confirm').value;
    if (p1.length < 8) { toast('Use at least 8 characters', 'error'); $('#pw-new').focus(); return; }
    if (p1 !== p2) { toast('The passwords do not match', 'error'); $('#pw-confirm').focus(); return; }
    try {
      await withBusy($('#pw-save'), () => api('/api/auth/setup', { method: 'POST', body: { password: p1 } }));
      $('#pw-new').value = ''; $('#pw-confirm').value = '';
      const first = !app.info?.password_set;
      if (first) {
        // Setting the first password turns authentication on: sign in now.
        const s = await api('/api/auth', { method: 'POST', body: { password: p1 }, auth: false });
        store.sid = s?.session?.sid || null;
        app.info.password_set = true;
        app.renderShell();
        app.route();
      }
      toast(first ? 'Password set · the panel is now protected' : 'Password updated');
    } catch (e) { toast(e.message, 'error'); }
  },
  async loadAbout() {
    const [ver, info] = await Promise.allSettled([api('/api/version', { auth: false }), api('/api/info', { auth: false })]);
    if (!$('#st-about')) return;
    const v = ver.status === 'fulfilled' ? ver.value : {}, i = info.status === 'fulfilled' ? info.value : {};
    const row = (k, val) => `<div class="up-row"><div class="up-main muted">${k}</div><div class="num">${val}</div></div>`;
    const u = v.update;
    const latest = !u ? '<span class="muted">Not checked yet</span>'
      : u.update_available ? `<a href="${esc(u.url)}" target="_blank" rel="noopener noreferrer">${esc(u.latest)} available</a>`
      : 'Up to date';
    $('#st-about').innerHTML = row('Version', esc(v.version || '—')) + row('Latest release', latest) + row('Host', `<span class="mono">${esc(i.hostname || '—')}</span>`) + row('Uptime', esc(fmtDuration(i.uptime_seconds)));
  },
  actions: {
    'st-reset'() { pages.settings.fill(); },
    'st-theme'(el) { theme.set(el.dataset.v); $$('[data-act="st-theme"]').forEach(b => { const on = b === el; b.classList.toggle('on', on); b.setAttribute('aria-checked', on); }); },
  },
};

// ── App shell, routing, auth ────────────────────────────────────────────────

const NAV = [
  { group: 'Monitor', items: [['overview', 'Overview', 'overview'], ['queries', 'Query log', 'log']] },
  { group: 'Filtering', items: [['blocklists', 'Blocklists', 'shield'], ['rules', 'Allow & deny', 'rules']] },
  { group: 'Network', items: [['upstreams', 'Upstream DNS', 'globe'], ['dhcp', 'DHCP', 'network']] },
  { group: 'System', items: [['settings', 'Settings', 'settings']] },
];
const BRAND = `<span class="brand-mark"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS.cloud}</svg></span>`;

const app = {
  ready: false,
  current: null,
  _config: null,

  async config(fresh) {
    if (!this._config || fresh) this._config = api('/api/config').catch(e => { this._config = null; throw e; });
    return this._config;
  },
  invalidateConfig() { this._config = null; },

  async boot() {
    document.addEventListener('click', e => this.onClick(e));
    window.addEventListener('hashchange', () => this.route());
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', () => this.onThemeChange());
    try {
      this.info = await api('/api/info', { auth: false });
    } catch (e) {
      return this.renderFatal(e);
    }
    let skipped = false;
    try { skipped = localStorage.getItem('nimbus.setupSkipped') === '1'; } catch {}
    // First visit with no password: offer to create one before anything else.
    if (!this.info.password_set && !skipped) return this.renderSetup();
    if (store.sid || !this.info.password_set) {
      try {
        await api('/api/stats/summary');
        return this.start();
      } catch (e) {
        if (e.status !== 401) return this.renderFatal(e);
        store.sid = null;
      }
    }
    if (this.info.password_set) this.renderLogin();
    else this.renderSetup();
  },

  start() {
    this.ready = true;
    this.renderShell();
    if (!location.hash) location.replace('#/overview');
    this.route();
    this.refreshProtection();
    this.loadVersion();
    // The backend re-checks GitHub every 12 hours; pick that up in long-open tabs.
    clearInterval(this.versionTimer);
    this.versionTimer = setInterval(() => { if (!document.hidden) this.loadVersion(); }, 30 * 60 * 1000);
  },

  async loadVersion() {
    try { this.version = await api('/api/version', { auth: false }); } catch { return; }
    const el = $('#sb-ver');
    if (el && this.version?.version) {
      const u = updateInfo();
      el.innerHTML = `v${esc(this.version.version)}` + (u ? ` · <a class="upd-link" href="${esc(u.url)}" target="_blank" rel="noopener noreferrer">${esc(u.latest)} available</a>` : '');
    }
    const slot = $('#ov-update');
    if (slot) slot.innerHTML = updateBanner();
  },

  sessionExpired() {
    if (!this.ready) return;
    this.ready = false;
    this.current?.unmount?.();
    store.sid = null;
    this.renderLogin('Your session has expired. Please sign in again.');
  },

  renderFatal(e) {
    $('#root').innerHTML = `<div class="auth"><div class="auth-card"><div class="card">${emptyState('alertCircle', 'NimbusDNS is not responding', esc(e.message), `<button class="btn" onclick="location.reload()">${icon('refresh')}Retry</button>`)}</div></div></div>`;
  },

  renderLogin(message = '') {
    $('#root').innerHTML = `
      <div class="auth"><div class="auth-card">
        <div class="auth-brand">${BRAND}<div><h1>Sign in to NimbusDNS</h1><p>${esc(this.info?.hostname || '')}</p></div></div>
        <div class="card"><form novalidate id="login" autocomplete="on">
          <input type="text" name="username" autocomplete="username" value="admin" hidden>
          <div class="field"><label for="lg-pass">Admin password</label><input class="input" type="password" id="lg-pass" name="password" autocomplete="current-password" required autofocus></div>
          <div class="err" id="lg-err">${esc(message)}</div>
          <button class="btn btn-primary" type="submit" id="lg-btn" data-busy="Signing in…">Sign in</button>
        </form></div>
        <div class="auth-foot">Forgot the password? Remove <span class="mono">password-hash</span> from nimbus.toml and restart.</div>
      </div></div>`;
    $('#login').addEventListener('submit', async e => {
      e.preventDefault();
      const pw = $('#lg-pass').value;
      $('#lg-err').textContent = '';
      try {
        const s = await withBusy($('#lg-btn'), () => api('/api/auth', { method: 'POST', body: { password: pw }, auth: false }));
        store.sid = s?.session?.sid || null;
        this.start();
      } catch (err) {
        $('#lg-err').textContent = err.status === 401 ? 'Incorrect password' : err.status === 429 ? 'Too many attempts. Wait a minute and try again.' : err.message;
        $('#lg-pass').select();
      }
    });
  },

  renderSetup() {
    $('#root').innerHTML = `
      <div class="auth"><div class="auth-card">
        <div class="auth-brand">${BRAND}<div><h1>Welcome to NimbusDNS</h1><p>Create an admin password to protect this panel.</p></div></div>
        <div class="card"><form novalidate id="setup" autocomplete="off">
          <input type="text" autocomplete="username" value="admin" hidden>
          <div class="field"><label for="su-p1">Password</label><input class="input" type="password" id="su-p1" autocomplete="new-password" required autofocus><div class="hint">At least 8 characters.</div></div>
          <div class="field"><label for="su-p2">Confirm password</label><input class="input" type="password" id="su-p2" autocomplete="new-password" required></div>
          <div class="err" id="su-err"></div>
          <button class="btn btn-primary" type="submit" id="su-btn" data-busy="Setting up…">Create password</button>
        </form>
        <div class="alt"><button type="button" id="su-skip">Continue without a password</button></div></div>
      </div></div>`;
    $('#su-skip').addEventListener('click', () => {
      try { localStorage.setItem('nimbus.setupSkipped', '1'); } catch {}
      this.start();
    });
    $('#setup').addEventListener('submit', async e => {
      e.preventDefault();
      const p1 = $('#su-p1').value, p2 = $('#su-p2').value;
      if (p1.length < 8) { $('#su-err').textContent = 'Use at least 8 characters.'; return; }
      if (p1 !== p2) { $('#su-err').textContent = 'The passwords do not match.'; return; }
      try {
        await withBusy($('#su-btn'), async () => {
          await api('/api/auth/setup', { method: 'POST', body: { password: p1 }, auth: false });
          const s = await api('/api/auth', { method: 'POST', body: { password: p1 }, auth: false });
          store.sid = s?.session?.sid || null;
        });
        this.info.password_set = true;
        this.start();
        toast('Password created · welcome to NimbusDNS');
      } catch (err) { $('#su-err').textContent = err.message; }
    });
  },

  renderShell() {
    $('#root').innerHTML = `
      <div class="app" id="app">
        <aside class="sidebar" aria-label="Main navigation">
          <div class="brand">${BRAND}<div><div class="brand-name">NimbusDNS</div><div class="brand-sub">Private DNS &amp; ad blocking</div></div></div>
          <nav class="nav">${NAV.map(g => `<div class="nav-group"><div class="nav-label">${g.group}</div>${g.items.map(([id, label, ic]) => `<a href="#/${id}" data-nav="${id}">${icon(ic)}<span>${label}</span></a>`).join('')}</div>`).join('')}</nav>
          <div class="sidebar-foot">
            <div class="host-card"><span class="dot good" title="Service running"></span><div style="min-width:0"><div class="host-name">${esc(this.info?.hostname || 'NimbusDNS')}</div><div class="host-ver" id="sb-ver">&nbsp;</div></div></div>
            <div class="foot-actions">
              <button class="btn btn-sm btn-ghost" data-act="theme-cycle" id="theme-btn" title="Theme"></button>
              ${this.info?.password_set ? `<button class="btn btn-sm btn-ghost" data-act="logout" title="Sign out">${icon('logout')}Sign out</button>` : ''}
            </div>
          </div>
        </aside>
        <div class="main">
          <header class="topbar">
            <button class="btn btn-ghost btn-icon menu-btn" data-act="nav-toggle" aria-label="Open navigation">${icon('menu')}</button>
            <div style="min-width:0"><h1 id="tb-title"></h1><div class="sub" id="tb-sub"></div></div>
            <div class="spacer"></div>
            <label class="protect" id="protect" title="Pause or resume ad blocking for the whole network">
              <span class="state"><span class="dot" id="pr-dot"></span><span class="label-text" id="pr-text">Protection</span></span>
              <span class="switch"><input type="checkbox" id="pr-toggle" aria-label="Protection"><span class="track"></span></span>
            </label>
          </header>
          <main class="content" id="view" tabindex="-1"></main>
        </div>
      </div>`;
    $('#pr-toggle').addEventListener('change', e => this.setProtection(e.target.checked));
    this.onThemeChange();
  },

  route() {
    if (!this.ready) return;
    const [path, qs] = location.hash.replace(/^#\/?/, '').split('?');
    const id = pages[path] ? path : 'overview';
    this.current?.unmount?.();
    const page = pages[id];
    this.current = page;
    $$('[data-nav]').forEach(a => { const on = a.dataset.nav === id; a.classList.toggle('active', on); on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'); });
    $('#tb-title').textContent = page.title;
    $('#tb-sub').textContent = page.sub || '';
    document.title = `${page.title} · NimbusDNS`;
    $('#app').classList.remove('nav-open');
    const view = $('#view');
    view.innerHTML = page.render(new URLSearchParams(qs || ''));
    window.scrollTo(0, 0);
    Promise.resolve(page.mount?.()).catch(e => toast(e.message, 'error'));
  },

  onClick(e) {
    const el = e.target.closest('[data-act]');
    if (!el || el.disabled) return;
    const act = el.dataset.act;
    const global = {
      'nav-toggle': () => $('#app').classList.toggle('nav-open'),
      'theme-cycle': () => { const order = ['system', 'light', 'dark']; theme.set(order[(order.indexOf(theme.get()) + 1) % 3]); },
      logout: async () => {
        try { await api('/api/auth/session', { method: 'DELETE' }); } catch {}
        store.sid = null;
        this.ready = false;
        this.current?.unmount?.();
        this.renderLogin();
      },
      'update-dismiss': () => {
        const u = updateInfo();
        try { if (u) localStorage.setItem('nimbus.dismissedUpdate', u.latest); } catch {}
        const slot = $('#ov-update');
        if (slot) slot.innerHTML = '';
      },
    };
    const fn = global[act] || this.current?.actions?.[act];
    if (fn) { e.preventDefault(); fn.call(this.current, el, e); }
  },

  onThemeChange() {
    const t = theme.get();
    const btn = $('#theme-btn');
    if (btn) btn.innerHTML = `${icon(t === 'light' ? 'sun' : t === 'dark' ? 'moon' : 'monitor')}${t[0].toUpperCase() + t.slice(1)}`;
    if (this.current === pages.overview) pages.overview.drawChart();
  },

  async refreshProtection() {
    try {
      const s = await api('/api/blocking');
      this.paintProtection(!!s.enabled);
    } catch {}
  },
  paintProtection(on) {
    const t = $('#pr-toggle');
    if (!t) return;
    t.checked = on;
    $('#pr-dot').className = `dot ${on ? 'good' : 'warn'}`;
    $('#pr-text').textContent = on ? 'Protection on' : 'Protection paused';
  },
  async setProtection(on) {
    if (!on && !await confirmDialog({ title: 'Pause protection?', message: 'Ads and trackers will no longer be blocked for any device on your network until you turn protection back on.', confirm: 'Pause protection', danger: true })) {
      this.paintProtection(true);
      return;
    }
    try {
      if (on) {
        // Restore the blocking response that was in use before pausing.
        let mode = null;
        try { mode = localStorage.getItem('nimbus.lastMode'); } catch {}
        if (mode && mode !== 'NULL') await api('/api/config', { method: 'PATCH', body: { dns: { 'blocking-mode': mode } } });
        else await api('/api/blocking', { method: 'POST', body: { action: 'enable' } });
      } else {
        const cfg = await this.config(true).catch(() => null);
        const mode = String(cfg?.dns?.['blocking-mode'] || '').toUpperCase();
        try { if (mode && mode !== 'DISABLED') localStorage.setItem('nimbus.lastMode', mode); } catch {}
        await api('/api/blocking', { method: 'POST', body: { action: 'disable' } });
      }
      this.invalidateConfig();
      this.paintProtection(on);
      toast(on ? 'Protection resumed' : 'Protection paused', on ? 'success' : 'info');
      if (this.current === pages.blocklists) pages.blocklists.loadInfo();
      if (this.current === pages.settings) { pages.settings.cfg = await this.config(true); pages.settings.fill(); }
    } catch (e) {
      toast(e.message, 'error');
      this.refreshProtection();
    }
  },
};

app.boot();
