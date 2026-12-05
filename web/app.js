function decodePath(p){if(!p)return "";try{return decodeURIComponent(p)}catch(e){return p}}

/* palog 日志审计控制台 — vanilla JS,无构建步骤
 * 多设备(端口命名) + 多用户(按设备授权) + Bearer token 鉴权
 */
'use strict';

/* ---------------- helpers ---------------- */
const $ = (id) => document.getElementById(id);

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function fmtTime(ts) {
  if (!ts) return '<span class="faint">-</span>';
  const d = new Date(ts * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
    ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

function relTime(ts) {
  const diff = Math.floor(Date.now() / 1000) - ts;
  if (diff < 0) return '';
  if (diff < 60) return diff + ' 秒前';
  if (diff < 3600) return Math.floor(diff / 60) + ' 分钟前';
  if (diff < 86400) return Math.floor(diff / 3600) + ' 小时前';
  return Math.floor(diff / 86400) + ' 天前';
}

function kindBadge(kind) {
  const map = {
    dnsquery: ['dns', 'DNS'],
    http: ['http', 'HTTP'],
    session: ['sess', '会话'],
    qqlogin: ['qq', 'QQ登录']
  };
  const m = map[kind] || ['', kind];
  return '<span class="badge ' + m[0] + '">' + esc(m[1]) + '</span>';
}

function protoBadge(p) {
  if (p === 6) return '<span class="badge proto">TCP</span>';
  if (p === 17) return '<span class="badge proto">UDP</span>';
  return '<span class="faint">-</span>';
}

function ipPort(ip, port) {
  if (!ip) return '<span class="faint">-</span>';
  let out = esc(ip);
  if (port) out += ':' + esc(port);
  return out;
}

function fmtBytes(b) {
  if (!b) return '0';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = b;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return v.toFixed(i === 0 ? 0 : 1) + ' ' + u[i];
}

function fmtNum(n) {
  if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
  if (n >= 1e4) return (n / 1e3).toFixed(1) + 'k';
  return String(n);
}

function devBadge(name) {
  if (!name) return '<span class="faint">-</span>';
  return '<span class="badge dev">' + esc(name) + '</span>';
}

/* 设备在线灯:绿 = 最近 DEV_ONLINE_WINDOW 秒内有数据;红 = 无数据(设备可能已掉线);
 * 灰 = 已禁用(不监听,属正常状态,不用红色误报)。窗口单位为秒,必须与后端
 * api.deviceOnlineWindow 保持一致。 */
const DEV_ONLINE_WINDOW = 60;
function devDot(d) {
  if (d.online === undefined || d.online === null) return '<span class="faint">-</span>';
  if (!d.enabled) return '<span class="dev-dot idle" title="设备已禁用，未监听端口"></span>';
  if (d.online) return '<span class="dev-dot on" title="最近 ' + DEV_ONLINE_WINDOW + ' 秒内有数据"></span>';
  const ago = d.last_recv
    ? '；最后数据 ' + Math.max(0, Math.floor(Date.now() / 1000) - d.last_recv) + ' 秒前'
    : '；本进程启动以来未收到过数据';
  return '<span class="dev-dot off" title="最近 ' + DEV_ONLINE_WINDOW + ' 秒内无数据，设备可能已掉线' + ago + '"></span>';
}

/* appid → appname mapping. Authoritative source: web/app_names.json,
 * generated from the official Panabit app dictionary (axp_merge.dic, UTF-16LE).
 * Loaded at startup; fallback to "App <id>" for unmapped ids. */
let APP_NAMES = null; // Map<appid(string), name> or null if not yet loaded

async function loadAppNames() {
  try {
    // no-store: the dictionary is embedded in the binary behind a stable URL,
    // so a cached copy would pin stale names (e.g. the garbled pre-repair
    // entries) in any browser that ever loaded it. Always refetch so repaired
    // names reach every client.
    const res = await fetch('/app_names.json', { cache: 'no-store' });
    if (!res.ok) return;
    const obj = await res.json();
    APP_NAMES = new Map(Object.entries(obj));
  } catch (e) { /* keep hardcoded fallback below */ }
}

/* Small hardcoded fallback for when the JSON fails to load (offline/embedded). */
const APP_NAME_FALLBACK = {
  0: 'Other',
  1: 'WWW',
  2: 'SSH',
  5: 'DNS',
  10: 'NTP',
  20: 'HTTPS',
};

function appNameOf(appid) {
  if (appid == null || appid < 0) return '';
  if (APP_NAMES && APP_NAMES.has(String(appid))) return APP_NAMES.get(String(appid));
  return APP_NAME_FALLBACK[appid] || '';
}

function appidBadge(appid) {
  if (appid == null || appid < 0) return '<span class="faint">-</span>';
  const name = appNameOf(appid);
  const label = name ? name + ' (' + appid + ')' : 'App ' + appid;
  return '<span class="badge appid" title="' + esc(String(appid)) + '">' + esc(label) + '</span>';
}

/* toasts */
function toast(msg, isErr) {
  const el = document.createElement('div');
  el.className = 'toast' + (isErr ? ' err' : '');
  el.textContent = msg;
  $('toasts').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s'; }, 3600);
  setTimeout(() => el.remove(), 4000);
}

/* ---------------- auth ---------------- */
const TOKEN_KEY = 'palog_token';
let ME = null; // {id,username,role,devices}

function getToken() { return localStorage.getItem(TOKEN_KEY) || ''; }
function setToken(t) { t ? localStorage.setItem(TOKEN_KEY, t) : localStorage.removeItem(TOKEN_KEY); }

async function api(path, options) {
  options = options || {};
  const headers = Object.assign({}, options.headers || {});
  const tok = getToken();
  if (tok) headers['Authorization'] = 'Bearer ' + tok;
  const res = await fetch(path, Object.assign({}, options, { headers }));
  let data = null;
  try { data = await res.json(); } catch (e) { /* non-json */ }
  if (res.status === 401 && !path.startsWith('/api/login')) {
    showLogin('会话已过期，请重新登录');
    throw new Error('unauthorized');
  }
  if (!res.ok) {
    const msg = data && data.error ? data.error : ('HTTP ' + res.status);
    const e = new Error(msg);
    e.status = res.status;
    e.data = data;
    throw e;
  }
  return data;
}

let liCaptchaEnabled = false; // 服务端是否开启算术验证码
let liTotpRequired = false;   // 当前登录账户是否已启用两步验证

function showLogin(msg) {
  setToken('');
  ME = null;
  liTotpRequired = false;
  $('li-totp-row').style.display = 'none';
  $('li-totp').value = '';
  $('login-err').textContent = msg || '';
  $('login-bg').classList.add('open');
  refreshLoginCaptcha();
  setTimeout(() => $('li-user').focus(), 60);
}

async function refreshLoginCaptcha() {
  try {
    const r = await api('/api/captcha');
    liCaptchaEnabled = !!r.enabled;
    $('li-cap-row').style.display = liCaptchaEnabled ? '' : 'none';
    if (liCaptchaEnabled) {
      $('li-cap-q').textContent = r.question || '';
      $('li-cap-q').dataset.id = r.id || '';
      $('li-cap').value = '';
    }
  } catch (e) { /* ignore */ }
}

async function setupAuth() {
  if (!getToken()) { showLogin(''); return; }
  try {
    ME = await api('/api/me');
    applyMe();
  } catch (e) {
    showLogin('无法验证登录状态');
  }
}

function applyMe() {
  $('login-bg').classList.remove('open');
  const who = $('whoami');
  who.textContent = ME.username + ' · ' + (ME.role === 'admin' ? '管理员' : '用户');
  who.title = '可访问设备: ' + (ME.devices || '*');
  // admin-only controls
  document.querySelectorAll('.admin-only').forEach(el => el.style.display =
    ME.role === 'admin' ? '' : 'none');
  if (ME.role !== 'admin' && $('sys-devices') && $('sys-devices').classList.contains('active')) {
    switchSub('stat');
  }
  // announce to global listeners
  document.dispatchEvent(new CustomEvent('palog:me', { detail: ME }));
}

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('li-btn');
  btn.disabled = true;
  $('login-err').textContent = '';
  const body = {
    username: $('li-user').value.trim(),
    password: $('li-pass').value,
  };
  if (liCaptchaEnabled) {
    body.captcha_id = $('li-cap-q').dataset.id || '';
    body.captcha_answer = $('li-cap').value.trim();
  }
  if (liTotpRequired) body.totp = $('li-totp').value.trim();
  try {
    const r = await api('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    setToken(r.token);
    ME = r.user;
    liTotpRequired = false;
    $('li-totp-row').style.display = 'none';
    $('li-totp').value = '';
    applyMe();
    $('li-pass').value = '';
    refreshLive(); refreshDash(); refreshDevices(); refreshUsersTable();
    toast('欢迎，' + ME.username);
    if (r.tfa_setup_required) {
      toast('管理员已要求你绑定两步验证，请完成设置', true);
      openTFA();
    }
  } catch (err) {
    const d = err.data || {};
    if (d.totp_required) {
      liTotpRequired = true;
      $('li-totp-row').style.display = '';
      setTimeout(() => $('li-totp').focus(), 40);
    }
    if (liCaptchaEnabled) refreshLoginCaptcha();
    $('login-err').textContent = err.message;
  } finally {
    btn.disabled = false;
  }
});

$('li-cap-refresh').addEventListener('click', refreshLoginCaptcha);

$('btn-logout').addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST' }); } catch (e) { /* ignore */ }
  setToken('');
  ME = null;
  showLogin('已退出登录');
});

/* ---------------- change password ---------------- */
const pwdBg = $('pwd-bg');

function openPwd() {
  $('pwd-err').textContent = '';
  $('pwd-form').reset();
  pwdBg.classList.add('open');
  setTimeout(() => $('pw-old').focus(), 60);
}
function closePwd() {
  pwdBg.classList.remove('open');
}

$('btn-chgpwd').addEventListener('click', openPwd);
$('pw-cancel').addEventListener('click', closePwd);
pwdBg.addEventListener('click', (e) => { if (e.target === pwdBg) closePwd(); });
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  if (pwdBg.classList.contains('open')) closePwd();
  const t = $('tfa-bg');
  if (t && t.classList.contains('open')) closeTFA();
});

$('pwd-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('pw-btn');
  const err = $('pwd-err');
  err.textContent = '';
  const oldPw = $('pw-old').value;
  const newPw = $('pw-new').value;
  if (newPw !== $('pw-new2').value) {
    err.textContent = '两次输入的新密码不一致';
    return;
  }
  if (newPw.length < 6) {
    err.textContent = '新密码至少 6 位';
    return;
  }
  btn.disabled = true;
  try {
    await api('/api/me/password', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ old_password: oldPw, new_password: newPw }),
    });
    closePwd();
    toast('密码修改成功');
  } catch (err2) {
    err.textContent = err2.message;
  } finally {
    btn.disabled = false;
  }
});

/* ---------------- 两步验证 (Google Authenticator / TOTP) ---------------- */
const tfaBg = $('tfa-bg');
let tfaSecret = '';

function openTFA() {
  if (!tfaBg) return;
  $('tfa-err').textContent = '';
  const enabled = !!(ME && ME.tfa_enabled);
  $('tfa-enabled-view').style.display = enabled ? '' : 'none';
  $('tfa-setup-view').style.display = enabled ? 'none' : '';
  $('tfa-off-pass').value = '';
  tfaBg.classList.add('open');
  if (!enabled) beginTFASetup();
  else setTimeout(() => $('tfa-off-pass').focus(), 60);
}
function closeTFA() { if (tfaBg) tfaBg.classList.remove('open'); }

async function beginTFASetup() {
  try {
    const r = await api('/api/me/tfa/setup', { method: 'POST' });
    tfaSecret = r.secret;
    $('tfa-qr').src = r.qr;
    $('tfa-secret').textContent = r.secret;
    $('tfa-code').value = '';
    setTimeout(() => $('tfa-code').focus(), 60);
  } catch (e) {
    $('tfa-err').textContent = e.message;
  }
}

$('btn-tfa').addEventListener('click', openTFA);
$('tfa-cancel').addEventListener('click', closeTFA);
if (tfaBg) tfaBg.addEventListener('click', (e) => { if (e.target === tfaBg) closeTFA(); });

$('tfa-enable').addEventListener('click', async () => {
  const code = $('tfa-code').value.trim();
  if (code.length !== 6) { $('tfa-err').textContent = '请输入 6 位验证码'; return; }
  $('tfa-err').textContent = '';
  try {
    await api('/api/me/tfa/enable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret: tfaSecret, code }),
    });
    if (ME) ME.tfa_enabled = true;
    toast('两步验证已启用');
    closeTFA();
    refreshUsersTable();
  } catch (e) {
    $('tfa-err').textContent = e.message;
  }
});

$('tfa-disable').addEventListener('click', async () => {
  const pw = $('tfa-off-pass').value;
  if (!pw) { $('tfa-err').textContent = '请输入当前密码'; return; }
  $('tfa-err').textContent = '';
  try {
    await api('/api/me/tfa/disable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pw }),
    });
    if (ME) ME.tfa_enabled = false;
    toast('两步验证已关闭');
    closeTFA();
    refreshUsersTable();
  } catch (e) {
    $('tfa-err').textContent = e.message;
  }
});

/* datetime-local <-> unix */
function toDTLocal(ts) {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
    'T' + p(d.getHours()) + ':' + p(d.getMinutes());
}
function fromDTLocal(v) {
  if (!v) return 0;
  const t = new Date(v).getTime();
  return isNaN(t) ? 0 : Math.floor(t / 1000);
}

/* ---------------- device filter ---------------- */
let DEVICES = []; // visible devices (server already scoped by role)

async function refreshDevices() {
  try {
    const r = await api('/api/devices');
    DEVICES = (r.devices || []);
    const opts = (['<option value="">全部设备</option>']).concat(
      DEVICES.map(d => '<option value="' + esc(d.name) + '">' + esc(d.name) + (d.enabled ? '' : ' (已禁用)') + '</option>')
    ).join('');
    ['d-device', 'au-device', 'an-device'].forEach(id => {
      const el = $(id);
      if (el) el.innerHTML = opts;
    });
  } catch (e) { /* 401 handled globally */ }
}

/* ---------------- tab navigation ---------------- */
function switchView(name) {
  document.querySelectorAll('nav.tabs button').forEach(b =>
    b.classList.toggle('active', b.dataset.view === name));
  document.querySelectorAll('.view').forEach(v => {
    v.classList.toggle('active', v.id === 'view-' + name);
  });
  if (name === 'dash') refreshDash();
  if (name === 'sys') refreshSys();
  if (name === 'audit') runAuditQuery();
  if (name === 'analysis') refreshAnalysis();
}
document.querySelectorAll('nav.tabs button').forEach(b =>
  b.addEventListener('click', () => switchView(b.dataset.view)));

/* system subtabs */
function switchSub(name) {
  document.querySelectorAll('#sys-tabs button').forEach(b =>
    b.classList.toggle('active', b.dataset.sub === name));
  document.querySelectorAll('.subview').forEach(v => {
    v.classList.toggle('active', v.id === 'sys-' + name);
  });
  if (name === 'devices') refreshDevTable();
  if (name === 'users') refreshUsersTable();
  if (name === 'config') refreshConfig();
  if (name === 'stat') refreshSys();
}
document.querySelectorAll('#sys-tabs button').forEach(b =>
  b.addEventListener('click', () => switchSub(b.dataset.sub)));

/* ---------------- live header ---------------- */
async function refreshLive() {
  try {
    const h = await api('/api/health');
    $('live-stats').textContent = h.packets + ' 包 / ' + h.records + ' 记录 / 错 ' + h.parse_errors;
    $('live-dot').classList.toggle('paused', !h.ok);
    if (h.version && $('brand-ver')) $('brand-ver').textContent = 'Panabit 日志审计 · v' + h.version;
  } catch (e) {
    $('live-stats').textContent = '服务离线';
    $('live-dot').classList.add('paused');
  }
}

/* ---------------- drawer (detail) ---------------- */
let drawerId = 0;
function openDrawer(id) {
  drawerId = id;
  api('/api/logs/' + id).then(renderDrawer).catch(err => {
    if (err.message !== 'unauthorized') toast('加载详情失败: ' + err.message, true);
  });
}
async function renderDrawer(item) {
  const m = { dnsquery: 'dns', http: 'http', session: 'sess', qqlogin: 'qq' };
  const b = m[item.kind] || '';
  $('d-kind').className = 'badge ' + b;
  $('d-kind').textContent = item.kind;

  const rows = [
    ['ID', item.id], ['设备', item.device], ['类型', item.kind],
    ['接收时间', item.recv_ts ? fmtTime(item.recv_ts) : '-'],
    ['记录时间', item.ts ? fmtTime(item.ts) : '-'], ['结束时间', item.ts_end ? fmtTime(item.ts_end) : '-'],
    ['源地址', item.src_ip ? item.src_ip + (item.src_port ? ':' + item.src_port : '') : ''],
    ['目的地址', item.dst_ip ? item.dst_ip + (item.dst_port ? ':' + item.dst_port : '') : ''],
    ['协议', item.proto === 6 ? 'TCP(6)' : item.proto === 17 ? 'UDP(17)' : (item.proto || '')],
    ['MAC', item.mac], ['接口', item.iface], ['对端接口', item.iface2],
    ['应用 ID', item.appid >= 0 ? (appNameOf(item.appid) ? appNameOf(item.appid) + ' (' + item.appid + ')' : String(item.appid)) : ''],
    ['域名', item.domain], ['Host', item.host], ['路径', decodePath(item.path)],
    ['方法', item.method], ['用户', item.user],
    ['流出字节', item.bytes_in], ['流入字节', item.bytes_out],
    ['计数器', item.counters ? JSON.stringify(item.counters) : ''],
    ['标志位', item.flags], ['记录类型', item.rec_type ? '0x' + item.rec_type.toString(16) : ''],
    ['未知 TLV', item.extra && Object.keys(item.extra).length ? JSON.stringify(item.extra) : ''],
  ];
  const html = rows.map(([k, v]) =>
    '<dt>' + esc(k) + '</dt><dd' + (v ? '' : ' class="empty"') + '>' + esc(v) + '</dd>').join('');
  $('d-fields').innerHTML = html;
  $('d-raw').textContent = item.raw || '(无原始内容)';

  $('drawer').classList.add('open');
  $('drawer-bg').classList.add('open');
  $('d-close').focus();
}
function closeDrawer() {
  $('drawer').classList.remove('open');
  $('drawer-bg').classList.remove('open');
}
$('d-close').addEventListener('click', closeDrawer);
$('drawer-bg').addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeDrawer();
});

/* ---------------- dashboard ---------------- */
function barList(el, items) {
  if (!items || items.length === 0) {
    el.innerHTML = '<div class="h-empty">暂无数据</div>';
    return;
  }
  const max = items[0].count || 1;
  el.innerHTML = items.map(it =>
    '<div class="bar-row">' +
    '<span class="key" title="' + esc(it.value) + '">' + esc(it.value) + '</span>' +
    '<div class="track"><div class="fill" style="width:' + Math.max(2, Math.round(it.count / max * 100)) + '%"></div></div>' +
    '<span class="cnt">' + it.count + '</span></div>'
  ).join('');
}

function renderHourly(hourly) {
  const el = $('s-hourly');
  const data = hourly || [];
  const max = Math.max(1, ...data.map(d => d.count));
  if (data.length === 0) { el.innerHTML = '<div class="h-empty">暂无数据</div>'; return; }
  const barOf = (d) => {
    const h = Math.max(1, Math.round(d.count / max * 100));
    const tipTime = new Date(d.hour);
    const label = tipTime.toLocaleDateString('zh-CN', { month: 'numeric', day: 'numeric' }) + ' ' +
      String(tipTime.getHours()).padStart(2, '0') + ':00';
    return '<div class="h-col" title="' + esc(label) + ' · ' + d.count + ' 条">' +
      '<div class="tip">' + esc(label) + ' · ' + d.count + ' 条</div>' +
      '<div class="h-bar" style="height:' + h + '%"></div></div>';
  };
  el.innerHTML = '<div class="hourly">' + data.map(barOf).join('') + '</div>';
}

function kindShare(byKind) {
  const names = { dnsquery: 'DNS 查询', http: 'HTTP 会话', session: '协议会话', qqlogin: 'QQ 登录' };
  const entries = Object.entries(byKind || {}).map(([k, v]) =>
    [names[k] || k, v]).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((s, e) => s + e[1], 0) || 1;
  const el = $('s-kinds');
  if (entries.length === 0) { el.innerHTML = '<div class="h-empty">暂无数据</div>'; return; }
  el.innerHTML = entries.map(([k, v]) => {
    const pct = Math.round(v / total * 100);
    return '<div class="bar-row">' +
      '<span class="key" style="font-family:var(--sans)">' + esc(k) + '</span>' +
      '<div class="track"><div class="fill" style="width:' + pct + '%"></div></div>' +
      '<span class="cnt">' + pct + '%</span></div>';
  }).join('');
}

function devShare(byDevice) {
  const entries = Object.entries(byDevice || {}).sort((a, b) => b[1] - a[1]);
  const el = $('s-devices');
  if (entries.length === 0) { el.innerHTML = '<div class="h-empty">暂无数据或无跨设备数据</div>'; return; }
  const total = entries.reduce((s, e) => s + e[1], 0) || 1;
  el.innerHTML = entries.map(([k, v]) => {
    const pct = Math.round(v / total * 100);
    return '<div class="bar-row">' +
      '<span class="key" style="font-family:var(--sans)">' + esc(k) + '</span>' +
      '<div class="track"><div class="fill" style="width:' + pct + '%"></div></div>' +
      '<span class="cnt">' + fmtNum(v) + ' (' + pct + '%)</span></div>';
  }).join('');
}

function recentRow(item) {
  const target = item.kind === 'dnsquery' ? item.domain : item.kind === 'qqlogin' ? item.user : item.host;
  const path = item.kind === 'http' ? item.path : '';
  const id = item.id;
  return '<tr class="row-link" tabindex="0" data-id="' + id + '">' +
    '<td class="mono dim" title="' + esc(fmtTime(item.ts)) + '">' + esc(fmtTime(item.ts)) + ' <span class="faint">' + esc(relTime(item.ts)) + '</span></td>' +
    '<td>' + devBadge(item.device) + '</td>' +
    '<td>' + kindBadge(item.kind) + '</td>' +
    '<td class="mono">' + ipPort(item.src_ip, item.src_port) + '</td>' +
    '<td class="mono">' + ipPort(item.dst_ip, item.dst_port) + '</td>' +
    '<td class="mono trunc">' + esc(target || '') + '</td>' +
    '<td class="mono trunc">' + esc(decodePath(path)) + '</td>' +
    '<td>' + appidBadge(item.appid) + '</td>' +
    '<td class="mono dim">' + fmtBytes(item.bytes_in) + ' / ' + fmtBytes(item.bytes_out) + '</td>' +
    '</tr>';
}

// 后端在时间窗过大、聚合预算耗尽时会放弃部分面板,并把它们的名字放进
// warnings(响应仍为 200,其余面板照常返回)。这里把缺失项提示出来,免得
// 用户把「超时未算」误当成「没有数据」。
const PANEL_CN = {
  traffic: '流量汇总', by_kind: '日志类型分布', by_device: '设备分布',
  ip_ranking: 'IP 排名', app_ranking: '应用排名', top_domains: 'Top 域名',
  top_src_ip: 'Top 源 IP', recent: '最近记录',
};
function noteWarnings(o) {
  if (!o || !o.warnings || !o.warnings.length) return;
  toast('部分统计项超时未完成: ' + o.warnings.map(w => PANEL_CN[w] || w).join('、'), false);
}

let dashBusy = false;
async function refreshDash() {
  // A windowed deep-dive aggregates up to 24h of a multi-GB table and takes
  // tens of seconds (longer on a cold cache). Refuse to start a second run
  // while one is in flight so the 10s auto-refresh timer cannot pile heavy
  // queries behind each other; the server memoizes results for 30s, so
  // repeats are cheap once the first run completes.
  if (dashBusy) return;
  dashBusy = true;
  const loading = $('d-loading');
  if (loading) loading.style.display = 'inline-block';
  try {
    const dev = $('d-device').value;
    const from = fromDTLocal($('d-from').value) || 0;
    const to = fromDTLocal($('d-to').value) || 0;
    const op = new URLSearchParams();
    if (dev) op.set('device', dev);
    if (from) op.set('from', from);
    if (to) op.set('to', to);
    // 系统概况 默认 1h 走 cheap 路径：流量汇总 / by_kind / by_device /
    // top_domains / top_src_ip 全部为尾小时窗口内的索引限定查询，可直接
    // 渲染各面板；「详细统计」(?full=1) 额外拉最近记录，24h/全部时间
    // 窗口自动附带 full=1。
    const full = (($('d-full') && $('d-full').checked) || (from && to - from >= 86400));
    const [o, h, s] = await Promise.all([
      api('/api/official-stats?' + op.toString() + (full ? '&full=1' : '')),
      api('/api/health'),
      // 24h 趋势图：/api/stats 仅计算 24 个小时桶 + 尾小时计数，成本可控。
      api('/api/stats' + (dev ? '?device=' + encodeURIComponent(dev) : '')),
    ]);
    noteWarnings(o);
    $('s-pps').innerHTML = (h.packets && h.uptime_sec ? (h.packets / h.uptime_sec).toFixed(2) : '0') + ' <small>包/秒</small>';
    $('s-pkts').innerHTML = fmtNum(h.packets) + ' / ' + fmtNum(h.records);
    $('s-errs').textContent = fmtNum(h.parse_errors);
    kindShare(o.traffic.by_kind || {});
    barList($('s-domains'), o.top_domains);
    barList($('s-srcip'), o.top_src_ip);
    devShare(o.by_device);
    renderHourly(s.hourly);
    const tb = $('s-recent');
    if (o.recent && o.recent.length) {
      tb.innerHTML = o.recent.map(recentRow).join('');
      $('s-recent-empty').style.display = 'none';
    } else {
      tb.innerHTML = '';
      $('s-recent-empty').style.display = 'block';
    }
    $('s-total').textContent = fmtNum(o.traffic.total_records);
    $('s-hour').textContent = fmtNum(o.traffic.last_hour);
    $('ov-tr-up').innerHTML = fmtBytes(o.traffic.bytes_in) + ' <small>流出</small>';
    $('ov-tr-down').innerHTML = fmtBytes(o.traffic.bytes_out) + ' <small>流入</small>';
    $('ov-sec-err').textContent = fmtNum(o.security.parse_errors);
    $('ov-sec-hour').textContent = fmtNum(o.security.last_hour);
  } catch (err) {
    if (err.message !== 'unauthorized') toast('系统概况加载失败: ' + err.message, true);
  } finally {
    dashBusy = false;
    if (loading) loading.style.display = 'none';
  }
}

$('d-device').addEventListener('change', refreshDash);
['d-from', 'd-to'].forEach(id => $(id).addEventListener('change', refreshDash));
$('d-full').addEventListener('change', refreshDash);

/* 系统概况 time-range presets */
function applyDashRangePreset() {
  const v = $('d-range').value;
  const now = Math.floor(Date.now() / 1000);
  const to = Math.ceil(now / 60) * 60;
  if (v === 'custom') { /* user editing the datetime inputs directly */
    return;
  }
  if (v === '0') {
    $('d-from').value = '';
    $('d-to').value = '';
  } else {
    const sec = parseInt(v, 10);
    $('d-from').value = toDTLocal(to - sec);
    $('d-to').value = toDTLocal(to);
  }
  refreshDash();
}
$('d-range').addEventListener('change', applyDashRangePreset);
$('d-search').addEventListener('click', refreshDash);

/* recent table row click (event delegation) */
document.addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-id]');
  if (tr) openDrawer(Number(tr.dataset.id));
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    const tr = e.target.closest && e.target.closest('tr[data-id]');
    if (tr) openDrawer(Number(tr.dataset.id));
  }
});

/* ---------------- 日志审计（含日志查询） ---------------- */
const auditQueryState = { limit: 100, offset: 0, timeSet: false };

function defaultAuditWindow() {
  const now = Math.floor(Date.now() / 1000);
  const to = Math.ceil(now / 60) * 60;
  $('au-from').value = toDTLocal(now - 3600);
  $('au-to').value = toDTLocal(to);
}

function buildAuditParams() {
  const p = new URLSearchParams();
  const dev = $('au-device').value; if (dev) p.set('device', dev);
  const k = $('au-kind').value; if (k) p.set('kind', k);
  const q = $('au-q').value.trim(); if (q) p.set('q', q);
  const s = $('au-src').value.trim(); if (s) p.set('src_ip', s);
  const d = $('au-dst').value.trim(); if (d) p.set('dst_ip', d);
  const dom = $('au-domain').value.trim(); if (dom) p.set('domain', dom);
  const from = fromDTLocal($('au-from').value); if (from) p.set('from', from);
  const to = fromDTLocal($('au-to').value); if (to) p.set('to', to);
  p.set('order', $('au-order').value);
  p.set('limit', auditQueryState.limit);
  p.set('offset', auditQueryState.offset);
  return p;
}

function auditRow(item) {
  const target = item.kind === 'dnsquery' ? item.domain
    : item.kind === 'http' ? item.host
      : item.kind === 'qqlogin' ? item.user
        : (item.domain || item.host || '');
  const path = item.kind === 'http' ? item.path : '';
  const id = item.id;
  return '<tr class="row-link" tabindex="0" data-id="' + id + '">' +
    '<td class="mono dim nowrap">' + esc(fmtTime(item.ts)) + '</td>' +
    '<td>' + devBadge(item.device) + '</td>' +
    '<td>' + kindBadge(item.kind) + '</td>' +
    '<td class="mono">' + ipPort(item.src_ip, item.src_port) + '</td>' +
    '<td class="mono">' + ipPort(item.dst_ip, item.dst_port) + '</td>' +
    '<td>' + protoBadge(item.proto) + '</td>' +
    '<td class="mono trunc">' + esc(target || '') + '</td>' +
    '<td class="mono trunc wide">' + esc(decodePath(path)) + '</td>' +
    '<td>' + appidBadge(item.appid) + '</td>' +
    '<td class="mono dim">' + fmtBytes(item.bytes_in) + ' / ' + fmtBytes(item.bytes_out) + '</td>' +
    '</tr>';
}

async function runAuditQuery() {
  const tb = $('au-body');
  tb.innerHTML = '<tr><td colspan="10"><div class="empty"><span class="spin" style="vertical-align:-2px;margin-right:8px;"></span>查询中…</div></td></tr>';
  $('au-loading').style.display = 'inline-block';
  $('au-prev').disabled = true;
  $('au-next').disabled = true;
  try {
    const r = await api('/api/logs?' + buildAuditParams().toString());
    const items = r.items || [];
    $('au-total').textContent = r.total;
    $('au-page').textContent = Math.floor(r.offset / r.limit) + 1;
    $('au-empty').style.display = items.length ? 'none' : 'block';
    tb.innerHTML = items.map(auditRow).join('');
    $('au-prev').disabled = auditQueryState.offset <= 0;
    $('au-next').disabled = auditQueryState.offset + items.length >= r.total;
  } catch (err) {
    if (err.message === 'unauthorized') return;
    tb.innerHTML = '';
    $('au-empty').style.display = 'block';
    $('au-empty').textContent = '查询失败: ' + err.message;
    toast('查询失败: ' + err.message, true);
  } finally {
    $('au-loading').style.display = 'none';
  }
}

/* debounce q */
let auQTimer = null;
$('au-q').addEventListener('input', () => {
  clearTimeout(auQTimer);
  auQTimer = setTimeout(() => { auditQueryState.offset = 0; runAuditQuery(); }, 300);
});
$('au-search').addEventListener('click', () => { auditQueryState.offset = 0; runAuditQuery(); });
$('au-kind').addEventListener('change', () => { auditQueryState.offset = 0; runAuditQuery(); });
$('au-order').addEventListener('change', () => { auditQueryState.offset = 0; runAuditQuery(); });
$('au-device').addEventListener('change', () => { auditQueryState.offset = 0; runAuditQuery(); });
['au-src', 'au-dst', 'au-domain', 'au-from', 'au-to'].forEach(id =>
  $(id).addEventListener('change', () => { auditQueryState.offset = 0; runAuditQuery(); }));
$('au-prev').addEventListener('click', () => {
  auditQueryState.offset = Math.max(0, auditQueryState.offset - auditQueryState.limit);
  runAuditQuery();
});
$('au-next').addEventListener('click', () => {
  auditQueryState.offset += auditQueryState.limit;
  runAuditQuery();
});
$('au-reset').addEventListener('click', () => {
  ['au-device', 'au-kind', 'au-q', 'au-src', 'au-dst', 'au-domain'].forEach(id => {
    $(id).value = '';
  });
  $('au-order').value = 'desc';
  defaultAuditWindow();
  auditQueryState.offset = 0;
  runAuditQuery();
});

/* ---------------- 系统管理: 运行状态 ---------------- */
async function refreshSys() {
  try {
    const h = await api('/api/health');
    const cells = [
      [secToDur(h.uptime_sec || 0), '运行时长(Uptime)'],
      [h.packets, '已收 UDP 包'],
      [h.records, '已存记录'],
      [h.parse_errors, '解析错误'],
      [h.version || '-', '版本'],
    ];
    $('h-cells').innerHTML = cells.map(([v, l]) =>
      '<div class="cell"><b>' + esc(typeof v === 'string' ? v : fmtNum(v)) + '</b><span>' + esc(l) + '</span></div>').join('');
    const listeners = (h.listeners || []).map(l =>
      '<span class="badge dev" style="margin-right:4px;">' + esc(l.device) +
      ' :' + esc(l.port) + (l.active ? '' : ' (关)') + '</span>').join('');
    $('h-listeners').innerHTML = listeners || '无';
    $('h-live').textContent = h.ok ? '服务运行中' : '服务异常';
  } catch (e) {
    if (e.message !== 'unauthorized') { $('h-live').textContent = '无法连接服务'; }
  }
}

function secToDur(sec) {
  const d = Math.floor(sec / 86400), hh = Math.floor((sec % 86400) / 3600),
    mm = Math.floor((sec % 3600) / 60);
  return (d ? d + ' 天 ' : '') + hh + ' 时 ' + mm + ' 分';
}

/* ---------------- 系统管理: 设备管理 (admin) ---------------- */
let editingDeviceId = 0;

async function refreshDevTable() {
  try {
    const r = await api('/api/devices');
    const items = r.devices || [];
    $('dv-hint').textContent = '共 ' + items.length + ' 个设备';
    const tb = $('dv-body');
    tb.innerHTML = items.map(d =>
      '<tr>' +
      '<td class="faint">' + d.id + '</td>' +
      '<td>' + devBadge(d.name) + '</td>' +
      '<td>' + devDot(d) + '</td>' +
      '<td class="mono">' + d.port + '</td>' +
      '<td>' + (d.enabled ? '<span class="ok-txt">启用</span>' : '<span class="faint">已禁用</span>') + '</td>' +
      '<td>' +
      '<button class="btn sm" data-edit="' + d.id + '">编辑</button> ' +
      '<button class="btn sm danger" data-del="' + d.id + '">删除</button>' +
      '</td></tr>'
    ).join('');
  } catch (e) { /* 401 global */ }
}

$('dv-add').addEventListener('click', async () => {
  const name = $('dv-name').value.trim();
  const port = parseInt($('dv-port').value, 10);
  if (!name) { toast('请填写设备名称', true); return; }
  if (!port || port < 1 || port > 65535) { toast('端口须为 1-65535', true); return; }
  try {
    await api('/api/devices', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: editingDeviceId, name, port, enabled: $('dv-enabled').checked }),
    });
    toast(editingDeviceId ? '设备已更新，监听将在 1 秒内迁移' : '设备已添加，监听已启动');
    editingDeviceId = 0;
    $('dv-add').textContent = '添加 / 更新设备';
    $('dv-name').value = ''; $('dv-port').value = '';
    refreshDevTable(); refreshDevices();
  } catch (e) {
    if (e.message !== 'unauthorized') toast('保存失败: ' + e.message, true);
  }
});

$('dv-body').addEventListener('click', async (e) => {
  const editBtn = e.target.closest('button[data-edit]');
  if (editBtn) {
    try {
      const r = await api('/api/devices');
      const d = (r.devices || []).find(x => x.id === Number(editBtn.dataset.edit));
      if (!d) return;
      editingDeviceId = d.id;
      $('dv-name').value = d.name;
      $('dv-port').value = d.port;
      $('dv-enabled').checked = d.enabled;
      $('dv-add').textContent = '保存修改(' + d.name + ')';
      toast('正在编辑「' + d.name + '」');
      return;
    } catch (err) { return; }
  }
  const delBtn = e.target.closest('button[data-del]');
  if (delBtn) {
    const id = Number(delBtn.dataset.del);
    if (!confirm('确定删除该设备及其监听端口吗？历史日志会保留，但需重新配置。')) return;
    try {
      const r = await api('/api/devices/' + id, { method: 'DELETE' });
      toast('设备已删除');
      refreshDevTable(); refreshDevices();
    } catch (err) {
      if (err.message !== 'unauthorized') toast('删除失败: ' + err.message, true);
    }
  }
});

/* ---------------- 系统管理: 用户管理 (admin) ---------------- */
const ROLE_NAME = { admin: '管理员', user: '普通用户' };

async function refreshUsersTable() {
  try {
    const r = await api('/api/users');
    const items = r.users || [];
    const tb = $('us-body');
    tb.innerHTML = items.map(u =>
      '<tr>' +
      '<td class="faint">' + u.id + '</td>' +
      '<td>' + esc(u.username) + (u.id === ME.id ? ' <span class="faint">(当前)</span>' : '') + '</td>' +
      '<td>' + (u.role === 'admin' ? '<span class="badge dev">管理员</span>' : '<span class="badge proto">用户</span>') + '</td>' +
      '<td class="mono dim">' + esc(u.devices || '') + '</td>' +
      '<td>' + tfaCell(u) + '</td>' +
      '<td class="faint">' + fmtTime(u.created_at) + '</td>' +
      '<td>' +
      '<button class="btn sm" data-u-edit="' + u.id + '">编辑</button> ' +
      (u.tfa_enabled ? '<button class="btn sm warn" data-u-tfa-reset="' + u.id + '" title="清除该用户已绑定的验证器">重置2FA</button> ' : '') +
      (u.id !== ME.id ? '<button class="btn sm danger" data-u-del="' + u.id + '">删除</button>' : '') +
      '</td></tr>'
    ).join('');
  } catch (e) { /* 401 */ }
}

function tfaCell(u) {
  if (u.tfa_enabled) return '<span class="badge sess">已启用</span>' + (u.tfa_required ? ' <span class="faint">(强制)</span>' : '');
  if (u.tfa_required) return '<span class="badge proto">待绑定</span> <span class="faint">(强制)</span>';
  return '<span class="faint">未启用</span>';
}

let editingUserId = 0;

function fillUserForm(u) {
  editingUserId = u.id;
  $('us-name').value = u.username;
  $('us-name').disabled = true;
  $('us-pass').value = '';
  $('us-pass').placeholder = '留空则不修改密码';
  $('us-role').value = u.role;
  $('us-devices').value = u.role === 'admin' ? '*' : (u.devices || '');
  $('us-tfa').checked = !!u.tfa_required;
  $('us-add').textContent = '保存修改(' + u.username + ')';
}

$('us-add').addEventListener('click', async () => {
  const name = $('us-name').value.trim();
  const role = $('us-role').value;
  if (!name) { toast('请填写用户名', true); return; }
  const payload = { username: name, role };
  payload.tfa_required = $('us-tfa').checked;
  if (role === 'admin') {
    payload.devices = '*';
  } else {
    const devs = $('us-devices').value.trim();
    payload.devices = devs ? devs.replace(/，/g, ',').split(',').map(s => s.trim()).filter(Boolean).join(',') : '';
  }
  try {
    if (editingUserId) {
      const devs = $('us-devices').value.trim();
      await api('/api/users/' + editingUserId, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          role,
          devices: role === 'admin' ? '*' : devs,
          password: $('us-pass').value,
          tfa_required: $('us-tfa').checked,
        }),
      });
      toast('用户已更新');
    } else {
      payload.password = $('us-pass').value;
      await api('/api/users', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      toast('用户已创建');
    }
    editingUserId = 0;
    $('us-name').disabled = false;
    $('us-pass').value = '';
    $('us-pass').placeholder = '密码(仅创建时填写)';
    $('us-tfa').checked = false;
    $('us-add').textContent = '创建用户';
    refreshUsersTable();
  } catch (e) {
    if (e.message !== 'unauthorized') toast('保存失败: ' + e.message, true);
  }
});

$('us-body').addEventListener('click', async (e) => {
  const editBtn = e.target.closest('button[data-u-edit]');
  if (editBtn) {
    try {
      const r = await api('/api/users');
      const u = (r.users || []).find(x => x.id === Number(editBtn.dataset.uEdit));
      if (u) fillUserForm(u);
    } catch (err) { /* ignore */ }
    return;
  }
  const resetBtn = e.target.closest('button[data-u-tfa-reset]');
  if (resetBtn) {
    const id = Number(resetBtn.dataset.uTfaReset);
    if (!confirm('确定重置该用户的两步验证？其现有验证器将失效，需重新绑定。')) return;
    try {
      await api('/api/users/' + id, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reset_tfa: true }),
      });
      toast('两步验证已重置');
      refreshUsersTable();
    } catch (err) {
      if (err.message !== 'unauthorized') toast('重置失败: ' + err.message, true);
    }
    return;
  }
  const delBtn = e.target.closest('button[data-u-del]');
  if (delBtn) {
    const id = Number(delBtn.dataset.uDel);
    if (!confirm('确定删除该用户？')) return;
    try {
      await api('/api/users/' + id, { method: 'DELETE' });
      toast('用户已删除');
      refreshUsersTable();
    } catch (err) {
      if (err.message !== 'unauthorized') toast('删除失败: ' + err.message, true);
    }
  }
});

/* ---------------- 系统管理: 服务配置 (admin) ---------------- */
let cfgCache = null;

async function refreshConfig() {
  try {
    const cfg = await api('/api/config');
    cfgCache = cfg;
    $('c-http').value = cfg.http_addr || '';
    $('c-keep').value = cfg.retention_days != null ? cfg.retention_days : '';
    $('c-disk-threshold').value = cfg.disk_threshold_pct != null ? cfg.disk_threshold_pct : 0;
    $('c-db').textContent = cfg.db_path || '-';
    $('c-proto').value = cfg.tls ? 'https' : 'http';
    $('c-captcha').checked = !!cfg.captcha;
    $('c-cert').value = cfg.tls_cert || '';
    $('c-key').value = cfg.tls_key || '';
    syncTLSFields();
  } catch (e) { /* 401 */ }
}

function syncTLSFields() {
  const on = $('c-proto').value === 'https';
  $('c-cert').disabled = !on;
  $('c-key').disabled = !on;
  $('c-cert').style.opacity = on ? '' : '.5';
  $('c-key').style.opacity = on ? '' : '.5';
}
$('c-proto').addEventListener('change', syncTLSFields);

$('c-save').addEventListener('click', async () => {
  const http = $('c-http').value.trim() || (cfgCache ? cfgCache.http_addr : '');
  const keep = parseInt($('c-keep').value, 10) || (cfgCache ? cfgCache.retention_days : 30);
  const diskRaw = parseInt($('c-disk-threshold').value, 10);
  const disk = isNaN(diskRaw) ? (cfgCache ? cfgCache.disk_threshold_pct || 0 : 0) : Math.min(99, Math.max(0, diskRaw));
  const tlsOn = $('c-proto').value === 'https';
  const cert = $('c-cert').value.trim();
  const key = $('c-key').value.trim();
  if (tlsOn && (!cert || !key)) { toast('启用 HTTPS 需填写证书与私钥 PEM', true); return; }
  const body = {
    http_addr: http,
    retention_days: keep,
    disk_threshold_pct: disk,
    tls: tlsOn,
    tls_cert: cert,
    tls_key: key,
    captcha: $('c-captcha').checked,
  };
  try {
    const r = await api('/api/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    cfgCache = r.config;
    refreshConfig();
    toast(r.restart_required ? '已保存。监听协议/证书变更需重启服务才能生效。' : '配置已保存并生效');
  } catch (e) {
    if (e.message !== 'unauthorized') toast('保存失败: ' + e.message, true);
  }
});

$('c-retention').addEventListener('click', async () => {
  $('c-retention').disabled = true;
  try {
    const r = await api('/api/maintenance/retention', { method: 'POST' });
    toast('清理完成，删除 ' + r.deleted + ' 条记录');
  } catch (e) {
    if (e.message !== 'unauthorized') toast('清理失败: ' + e.message, true);
  } finally {
    $('c-retention').disabled = false;
  }
});

$('c-disk-clean').addEventListener('click', async () => {
  $('c-disk-clean').disabled = true;
  try {
    const r = await api('/api/maintenance/disk', { method: 'POST' });
    if (r.enabled) {
      toast('磁盘占用 ' + r.usage_pct.toFixed(1) + '%（阈值 ' + r.threshold_pct + '%），删除 ' + r.deleted + ' 条最早日志');
    } else {
      toast('自动清理未启用（阈值为 0），当前磁盘占用 ' + r.usage_pct.toFixed(1) + '%');
    }
  } catch (e) {
    if (e.message !== 'unauthorized') toast('磁盘清理失败: ' + e.message, true);
  } finally {
    $('c-disk-clean').disabled = false;
  }
});

document.addEventListener('palog:me', () => { refreshDevices(); });
// inject au-device, an-device into device list refresh (d-device handled by refreshDevices above)
(function patchRefreshDevices() {
  const orig = refreshDevices;
  refreshDevices = async function() {
    await orig();
    if (DEVICES) {
      const opts = ['<option value="">全部设备</option>'].concat(
        DEVICES.map(d => '<option value="' + esc(d.name) + '">' + esc(d.name) + (d.enabled ? '' : ' (已禁用)') + '</option>')
      ).join('');
      ['au-device', 'an-device'].forEach(id => {
        const el = $(id);
        if (el) el.innerHTML = opts;
      });
    }
  };
})();

/* ---------------- 日志审计: 已合并进上方 runAuditQuery 统一查询框 ---------------- */

/* ---------------- 流量分析: 子页签 ---------------- */
const anSubState = { sub: 'iprank' };

function switchAnSub(name) {
  anSubState.sub = name;
  document.querySelectorAll('#an-tabs button').forEach(b =>
    b.classList.toggle('active', b.dataset.sub === name));
  document.querySelectorAll('#view-analysis .subview').forEach(v =>
    v.classList.toggle('active', v.id === 'an-' + name));
  document.body.dataset.anReady = '1';
  refreshAnalysis();
}
document.querySelectorAll('#an-tabs button').forEach(b =>
  b.addEventListener('click', () => switchAnSub(b.dataset.sub)));

$('an-device').addEventListener('change', refreshAnalysis);

/* 流量分析 time-range presets */
function applyAnRangePreset() {
  const v = $('an-range').value;
  const now = Math.floor(Date.now() / 1000);
  const to = Math.ceil(now / 60) * 60;
  if (v === 'custom') { return; }
  if (v === '0') {
    $('an-from').value = '';
    $('an-to').value = '';
  } else {
    const sec = parseInt(v, 10);
    $('an-from').value = toDTLocal(to - sec);
    $('an-to').value = toDTLocal(to);
  }
  // 初始化时不自动查排名(昂贵): 只有用户主动切页签/点查询才触发。
  if (document.body.dataset.anReady) refreshAnalysis();
}
$('an-range').addEventListener('change', applyAnRangePreset);
$('an-search').addEventListener('click', refreshAnalysis);
['an-from', 'an-to'].forEach(id => $(id).addEventListener('change', refreshAnalysis));

async function refreshAnalysis() {
  const dev = $('an-device').value;
  const from = fromDTLocal($('an-from').value) || 0;
  const to = fromDTLocal($('an-to').value) || 0;
  const p = new URLSearchParams();
  if (dev) p.set('device', dev);
  if (from) p.set('from', from);
  if (to) p.set('to', to);
  // 流量分析 只需要 IP/应用排名: 显式传 rank=1(而非昂贵的 full=1),
  // 后端据此只计算排名, 跳过域/top 等 概况 extras。
  p.set('rank', '1');
  try {
    const o = await api('/api/official-stats?' + p.toString());
    noteWarnings(o);
    if (anSubState.sub === 'iprank') {
      renderIpRanking(o.ip_ranking || []);
    }
    if (anSubState.sub === 'apprank') {
      renderAppRanking(o.app_ranking || []);
    }
  } catch (err) {
    if (err.message !== 'unauthorized') toast('流量分析加载失败: ' + err.message, true);
  }
}

function renderIpRanking(items) {
  const body = $('an-iprank-body');
  const empty = $('an-iprank-empty');
  empty.style.display = items.length ? 'none' : 'block';
  body.innerHTML = items.map((v, i) =>
    '<tr>' +
    '<td class="faint">' + (i + 1) + '</td>' +
    '<td class="mono">' + esc(v.ip) + '</td>' +
    '<td class="mono">' + fmtNum(v.records) + '</td>' +
    '<td class="mono dim">' + fmtBytes(v.bytes) + '</td>' +
    '</tr>'
  ).join('');
}

function renderAppRanking(items) {
  const body = $('an-apprank-body');
  const empty = $('an-apprank-empty');
  empty.style.display = items.length ? 'none' : 'block';
  body.innerHTML = items.map((v, i) => {
    // The backend resolves the value to the app name (store.AppNames);
    // unmapped ids come back as the raw numeric id.
    const label = String(v.value);
    const n = parseInt(label, 10);
    const name = isNaN(n) ? '' : appNameOf(n);
    const shown = name && label !== name ? name + ' (' + label + ')' : label;
    return '<tr>' +
    '<td class="faint">' + (i + 1) + '</td>' +
    '<td><span class="badge appid" title="' + esc(label) + '">' + esc(shown) + '</span></td>' +
    '<td class="mono">' + fmtNum(v.count) + '</td>' +
    '</tr>';
  }).join('');
}

/* ---------------- init & timers ---------------- */
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && ME) {
    refreshLive();
    if ($('view-dash').classList.contains('active')) refreshDash();
    if ($('view-analysis').classList.contains('active')) refreshAnalysis();
    if ($('sys-devices').classList.contains('active')) refreshDevTable();
  }
});

// auth gates everything
setupAuth().then(() => {
  refreshLive();
  // default time windows: 系统概况 + 流量分析 = 最近 1 小时,日志审计 = 最近 1 小时
  applyDashRangePreset();
  applyAnRangePreset();
  defaultAuditWindow();
  auditQueryState.timeSet = true;
  runAuditQuery();
  refreshDevices();
});
// load full app dictionary in background; badges render with fallback until ready
loadAppNames();

// auto refresh: dashboard 10s, live 5s, system view when visible
setInterval(() => { if (!document.hidden && ME) refreshLive(); }, 5000);
setInterval(() => { if (!document.hidden && ME && $('view-dash').classList.contains('active')) refreshDash(); }, 10000);
// 设备管理:每 30 秒刷新一次在线灯(仅在该子页可见时轮询,避免无谓请求)
setInterval(() => { if (!document.hidden && ME && $('sys-devices').classList.contains('active')) refreshDevTable(); }, 30000);