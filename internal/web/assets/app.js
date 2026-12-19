'use strict';
const $ = (id) => document.getElementById(id);
const paths = {
  home: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  dns: 'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M2 12h20M12 2C6 8 6 16 12 22 18 16 18 8 12 2',
  exits: 'M4 19v-4a4 4 0 0 1 4-4h11m-4-4 4 4-4 4M4 15V9a5 5 0 0 1 5-5h2',
  rules: 'M8 5h13M8 12h13M8 19h13M3 5h.5M3 12h.5M3 19h.5',
  maps: 'm12 3 10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5',
  config: 'M3 6h4m4 0h10M3 18h10m4 0h4M7 3h4v6H7zM13 15h4v6h-4z',
  plug: 'M4 4h16v16H4zM8 4v5h8V4M8 16v4m4-4v4m4-4v4',
  host: 'M3 4h18v6H3zM3 14h18v6H3zM6 7h1m-1 10h1',
  logout: 'M10 4H4v16h6M9 12h12m-5-5 5 5-5 5',
  refresh: 'M20 10A8 8 0 0 0 6 6L3 9m0-5v5h5m-4 5a8 8 0 0 0 14 4l3-3m0 5v-5h-5',
  trace: 'M9 6h5a4 4 0 0 1 0 8H9a3 3 0 0 0 0 6h9m-3-3 3 3-3 3M3 6a3 3 0 1 0 6 0 3 3 0 1 0-6 0',
  arrow: 'm9 6 6 6-6 6',
  activity: 'M2 12h5l3-9 4 18 3-9h5',
  bolt: 'M14 2 4 14h7l-1 8 10-12h-7z',
  warn: 'M12 8v5m0 4h.01M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0',
};
const icon = (name) =>
  `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
const symbol = (name, color = '') => `<span class="symbol ${color}">${icon(name)}</span>`;
const esc = (x) =>
  String(x ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
const fmt = (n) => n.toLocaleString('en-US');
const clock = (d) => new Date(d).toTimeString().slice(0, 8);
const duration = (seconds) => {
  const n = Math.max(0, Math.floor(seconds));
  if (n < 60) return n + ' 秒';
  if (n < 3600) return Math.floor(n / 60) + ' 分 ' + (n % 60) + ' 秒';
  return (
    (n >= 86400 ? Math.floor(n / 86400) + ' 天 ' : '') +
    (Math.floor(n / 3600) % 24) +
    ' 小时 ' +
    (Math.floor(n / 60) % 60) +
    ' 分'
  );
};
const pill = (label, color = '') => `<span class="pill ${color}"><i class="dot"></i>${esc(label)}</span>`;
const pages = {
  overview: ['home', '运行概览'],
  dns: ['dns', 'DNS 解析'],
  exits: ['exits', '网络出口'],
  mappings: ['maps', '地址映射'],
  rules: ['rules', '策略规则'],
  settings: ['config', '网关配置'],
};
let data,
  token = '',
  live = true,
  range = 15,
  filter = '',
  request = null,
  page = 'overview',
  toastTimer;
const view = $('view');
function nativeView() {
  delete pages.mappings;
  if (data.ResolverOnly) {
    delete pages.exits;
    delete pages.rules;
  }
  pages.settings[1] = '服务配置';
  $('trace-help').textContent = data.ResolverOnly
    ? '检查当前 DNS 分流规则，不会发送查询。'
    : '按客户端和域名检查 DNS 与 SNI 出口，不会建立连接。';
  $('domain-title').textContent = '查询域名';
  $('domain').required = true;
  $('ip-field').hidden = $('transport-fields').hidden = true;
  $('destination').disabled = $('port').disabled = $('protocol').disabled = true;
  renderNav();
  route();
}
function renderNav() {
  document.querySelector('nav').innerHTML = Object.entries(pages)
    .map(
      ([key, [ico, title]]) =>
        (key === 'overview'
          ? '<div class="group">监控</div>'
          : key === 'rules' || (key === 'settings' && !pages.rules)
            ? '<div class="group">管理</div>'
            : '') + `<a href="#${key}">${icon(ico)}${title}</a>`,
    )
    .join('');
}
renderNav();
$('refresh').innerHTML = icon('refresh');
$('simulate').innerHTML = icon('trace') + '策略试算';
$('logout').innerHTML = icon('logout') + '退出登录';

function route() {
  const id = location.hash.slice(1);
  if (view.contains(document.activeElement)) document.activeElement.blur();
  page = Object.hasOwn(pages, id) ? id : 'overview';
  filter = '';
  for (const a of document.querySelectorAll('nav a')) {
    if (a.hash === '#' + page) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  document.title = pages[page][1] + ' · localhost53';
  $('heading').textContent = pages[page][1];
  if (data) render();
  window.scrollTo(0, 0);
}
function toast(text) {
  clearTimeout(toastTimer);
  $('toast').textContent = text;
  $('toast').hidden = false;
  toastTimer = setTimeout(() => ($('toast').hidden = true), 5000);
}
function logout() {
  window.clearDraft?.();
  token = '';
  data = null;
  filter = '';
  request?.abort();
  request = null;
  $('app').hidden = true;
  $('login').hidden = false;
  $('secret').value = '';
  for (const id of [
    'host',
    'view',
    'alert',
    'result',
    'toast',
    'offline',
    'login-error',
    'uptime',
    'updated',
  ])
    $(id).textContent = '';
  $('evaluate').reset();
  $('port').disabled = !pages.rules;
  document.querySelectorAll('dialog').forEach((d) => d.close());
  $('secret').focus();
}
async function api(path, body) {
  const auth = token;
  const response = await fetch('/api/' + path, {
    method: body ? 'POST' : 'GET',
    headers: { Authorization: 'Bearer ' + auth, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.any([request.signal, AbortSignal.timeout(16000)]),
    cache: 'no-store',
    redirect: 'error',
  });
  const text = await response.text();
  if (token !== auth) throw Error('会话已结束');
  if (response.status === 401) {
    logout();
    $('login-error').textContent = '令牌无效或已过期，请检查 web.token。';
    throw Error('令牌无效');
  }
  if (!response.ok)
    throw Error(
      response.status === 400
        ? data?.ResolverOnly
          ? '请检查允许的客户端地址和域名。'
          : '请检查允许的客户端地址、非本地目标 IPv4 和端口。'
        : text,
    );
  return text ? JSON.parse(text) : null;
}
let pending = false;
async function refresh() {
  if (!token || pending) return;
  pending = true;
  $('refresh').disabled = true;
  try {
    data = await api('status');
    $('login').hidden = true;
    $('app').hidden = false;
    $('secret').value = '';
    $('offline').hidden = true;
    $('live').classList.remove('lost');
    if ((data.ResolverOnly || data.AddressMode === 'sni') && pages.mappings) nativeView();
    else render();
  } catch (e) {
    if (token && data) {
      $('offline').textContent = '无法连接服务，当前显示上次成功获取的数据。';
      $('offline').hidden = false;
      $('live').classList.add('lost');
    } else if (token) {
      $('login-error').textContent = '连接失败，请检查服务。';
      token = '';
    }
  } finally {
    pending = false;
    $('refresh').disabled = false;
  }
}
$('signin').onsubmit = async (e) => {
  e.preventDefault();
  if (pending) return;
  token = $('secret').value.trim();
  request = new AbortController();
  $('login-error').textContent = '';
  await refresh();
};
$('logout').onclick = logout;
$('refresh').onclick = refresh;
$('live').onclick = () => {
  live = !live;
  $('live').textContent = live ? '实时更新' : '已暂停';
  if (data) render();
  $('live').title = live ? '暂停自动刷新' : '恢复自动刷新';
  $('live').setAttribute('aria-pressed', String(live));
  if (live) refresh();
};
setInterval(() => {
  if (data && live && !document.hidden) refresh();
}, 5000);
window.addEventListener('hashchange', route);
window.addEventListener('resize', () => {
  if (data && $('chart')) plot();
});
route();

function metric(ico, color, label, value, caption) {
  return `<article class="card metric"><div class="metric-header">${symbol(ico, color)}${label}</div><div class="value">${value}</div><div class="muted">${esc(caption)}</div></article>`;
}
function metrics() {
  const { Total: t } = data.Stats;
  const dns = data.DNS.Enabled;
  const ratio =
    t.Hits + t.Misses ? ((100 * t.Hits) / (t.Hits + t.Misses)).toFixed(1) + '<small> %</small>' : '—';
  const used = (data.Bindings.Leases || []).length,
    p = data.DNS.VIP;
  const ip = (s) => s.split('.').reduce((n, v) => n * 256 + Number(v), 0);
  const capacity = p.Enabled ? ip(p.End) - ip(p.Start) + 1 : 0;
  const up = data.Exits?.filter((e) => !e.Error).length || 0;
  const count = (n, total) => `${n}<small> / ${total}</small>`;
  return (
    `<div class="grid">` +
    metric(
      'activity',
      '',
      'DNS 查询',
      dns ? fmt(t.Queries) : '—',
      dns ? '启动以来 · ' + fmt(t.Failures) + ' 次失败' : 'DNS 未启用',
    ) +
    metric(
      'bolt',
      'mint',
      '缓存命中率',
      dns ? ratio : '—',
      dns ? '命中 ' + fmt(t.Hits) + ' 次查找' : 'DNS 未启用',
    ) +
    (data.ResolverOnly
      ? metric(
          'dns',
          'violet',
          '上游解析器',
          fmt(data.DNS.Resolvers?.length || data.DNS.Upstream?.length || 0),
          '默认 · ' + (data.DNS.DefaultResolver || '按顺序查询'),
        ) + metric('config', 'amber', 'DNS 分流规则', fmt(data.DNS.DNSRules?.length || 0), '首条匹配生效')
      : metric(
          'maps',
          'violet',
          data.AddressMode === 'sni' ? '单 IP · SNI' : modeName(),
          data.AddressMode === 'sni' ? fmt(data.Rules.length) : p.Enabled ? count(used, capacity) : '—',
          data.AddressMode === 'sni'
            ? '条域名策略 · 无需地址池'
            : p.Enabled
              ? '剩余 ' + (capacity - used) + ' 个地址'
              : '虚拟地址池未启用',
        ) +
        metric(
          'exits',
          'amber',
          '可用出口',
          count(up, data.Exits.length),
          up === data.Exits.length ? '全部出口正常' : data.Exits.length - up + ' 个出口不可用',
        )) +
    '</div>'
  );
}
function chart() {
  if (!data.DNS.Enabled) return details('DNS 解析', [['服务状态', '未启用']]);
  return `<section class="card pad">
  <div class="row"><h2>DNS 查询趋势</h2><select id="range" aria-label="趋势时间范围">${[5, 15, 60].map((n) => `<option value="${n}" ${range === n ? 'selected' : ''}>近 ${n} 分钟</option>`).join('')}</select></div>
  <div class="legend"><span><i></i>查询量</span><span><i class="miss"></i>解析失败</span><span>每 ${range} 秒</span></div>
  <div id="chart" class="chart"></div></section>`;
}
function plot() {
  const el = $('chart'),
    w = el.clientWidth,
    h = el.clientHeight;
  if (!w || !h) return;
  const end = Math.floor(Date.parse(data.Now) / 1000 / range) * range;
  const start = end - 59 * range,
    series = Array.from({ length: 60 }, () => [0, 0]);
  for (const s of data.Stats.Samples || []) {
    const i = Math.floor((s.At - start) / range);
    if (series[i]) {
      series[i][0] += s.Queries;
      series[i][1] += s.Failures;
    }
  }
  const max = Math.max(...series.flat(), 4),
    power = 10 ** Math.floor(Math.log10(max / 4));
  const step = Math.ceil(max / 4 / power) * power;
  const left = Math.max(28, fmt(step * 4).length * 7 + 10),
    bottom = h - 24;
  const x = (i) => left + ((w - left - 8) * i) / 59,
    y = (v) => bottom - ((bottom - 12) * v) / (4 * step);
  let svg = `<svg role="img" aria-label="DNS 查询与失败次数" viewBox="0 0 ${w} ${h}"><defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#537ff9" stop-opacity=".23"/><stop offset="100%" stop-color="#537ff9" stop-opacity=".015"/></linearGradient></defs>`;
  for (let n = 0; n <= 4; n++) {
    const yy = y(n * step);
    svg += `<line x1="${left}" x2="${w - 8}" y1="${yy}" y2="${yy}"/><text x="${left - 9}" y="${yy + 4}" text-anchor="end">${fmt(n * step)}</text>`;
  }
  const ticks = w < 430 ? 3 : 5;
  for (let n = 0; n <= ticks; n++) {
    const i = Math.round((59 * n) / ticks);
    svg += `<text x="${x(i)}" y="${h - 2}" text-anchor="${n === 0 ? 'start' : n === ticks ? 'end' : 'middle'}">${clock(1000 * (start + i * range)).slice(0, 5)}</text>`;
  }
  const first = Math.min(59, Math.max(0, Math.floor((Date.parse(data.Started) / 1000 - start) / range)));
  for (const k of [0, 1]) {
    const d = series
      .slice(first)
      .map((v, i) => (i ? 'L' : 'M') + x(first + i) + ',' + y(v[k]))
      .join('');
    if (!k) svg += `<path fill="url(#area)" d="${d}L${x(59)},${bottom}H${x(first)}Z"/>`;
    svg += `<path d="${d}" fill="none" stroke="${k ? '#f08a42' : '#305eea'}" stroke-width="${k ? 1.5 : 2.2}" stroke-linejoin="round"/>`;
  }
  svg += `<circle cx="${x(59)}" cy="${y(series[59][0])}" r="4"/></svg>`;
  el.innerHTML = svg + '<div class="tip" hidden></div>';
  const tip = el.lastElementChild;
  el.onpointermove = (e) => {
    const i = Math.max(
      0,
      Math.min(59, Math.round(((e.clientX - el.getBoundingClientRect().left - left) * 59) / (w - left - 8))),
    );
    tip.hidden = i < first;
    tip.textContent =
      clock(1000 * (start + i * range)) + ' · 查询 ' + series[i][0] + ' · 失败 ' + series[i][1];
  };
  el.onpointerleave = () => (tip.hidden = true);
}
function details(title, rows) {
  return `<section class="card pad"><h2>${title}</h2><dl>${rows.map(([k, v]) => `<div class="row"><dt>${esc(k)}</dt><dd>${esc(v || '—')}</dd></div>`).join('')}</dl></section>`;
}
const link = (href, text) => `<a class="link" href="#${href}">${text}${icon('arrow')}</a>`;
const tag = (t) => `<span class="tag">${esc(t)}</span>`;
function exitStatus(e) {
  return !e.Error ? pill('正常') : e.Effective ? pill('已回退', 'warning') : pill('不可用', 'bad');
}
function exits(summary) {
  const list = data.Exits.map((e) => {
    const identity = `<div class="identity">${symbol('plug')}<div><strong>${esc(e.Name)}</strong><div class="muted">${esc(e.Interface)} · ${esc(data.Userspace || data.AddressMode === 'sni' ? (e.Interface === 'system' ? '系统选路' : '绑定接口') : e.ActiveSource || '无地址')}</div></div></div>`;
    const title = `<div class="row">${identity}${exitStatus(e)}</div>`;
    if (summary) return `<div class="exit">${title}</div>`;
    if (data.Userspace || data.AddressMode === 'sni')
      return details(title, [
        ['出口选择', e.Interface === 'system' ? '跟随系统路由' : '仅使用指定接口'],
        ['接口索引', e.Index || '系统选择'],
        ['连接失败时', '拒绝转发'],
        ...(e.Error ? [['错误', e.Error]] : []),
      ]);
    return details(title, [
      ['接口索引', e.Index],
      ['下一跳', e.NextHop || (e.Direct ? '直连' : '自动发现')],
      ['路由表', e.Table],
      ['路由标记', '0x' + ((e.ID << data.Server.Shift) >>> 0).toString(16)],
      ['TCP 探测', e.Probe || '未配置'],
      ['备用出口', e.Fallback || '未配置'],
      ['当前出口', e.Effective || '拒绝转发'],
      ...(e.Error ? [['错误', e.Error]] : []),
    ]);
  }).join('');
  return summary
    ? `<section class="card pad"><div class="row"><h2>网络出口</h2>${link('exits', '查看全部')}</div><div class="exit-list">${list}</div></section>`
    : `<div class="exit-grid">${list}</div>`;
}
const grid = (cols, rows, empty) =>
  `<div class="scroll"><table><thead><tr>${cols.map((c) => '<th>' + c + '</th>').join('')}</tr></thead><tbody>${rows || `<tr><td colspan="${cols.length}" class="empty">${icon('maps')}${empty}</td></tr>`}</tbody></table></div>`;
function mappingsTable(summary) {
  const virtual = data.DNS.VIP.Enabled;
  const list = Array.from((virtual ? data.Bindings.Leases : data.Bindings.Seen) || []).reverse();
  const rows = list
    .filter((l) =>
      [
        l.Domain,
        l.VIP,
        l.Real,
        l.Client,
        ...(l.Clients || []),
        ...(l.Names || []),
        ...(l.Choices?.map((x) => x.Egress) || []),
      ]
        .join(' ')
        .toLowerCase()
        .includes(filter.toLowerCase()),
    )
    .slice(0, summary ? 5 : list.length)
    .map((l) => {
      const retired = l.Retired && Date.parse(l.Retired) > 0;
      const secs = (Date.parse(l.Until) - Date.parse(data.Now)) / 1000;
      const name = l.Domain || l.Names?.join(' → ') || '多个域名';
      const labels = (l.Choices || [])
        .map((ch) =>
          tag(
            ch.Egress +
              (ch.Protocol
                ? ' · ' +
                  ({ 6: 'TCP', 17: 'UDP', 1: 'ICMP' }[ch.Protocol] || ch.Protocol) +
                  (ch.Ports?.length ? ' ' + ch.Ports.join(',') : '')
                : ''),
          ),
        )
        .join('');
      return `<tr><td><span class="label">${icon('dns')}${esc(name)}</span></td><td class="mono">${esc(l.VIP || l.Client)}</td><td class="mono">${esc(l.Real)}</td>${virtual ? '<td>' + labels + '</td>' : ''}${virtual && !summary ? '<td class="mono">' + esc(l.Clients.join(', ')) + '</td>' : ''}<td>${retired ? '等待回收' : duration(secs)}</td><td>${retired || secs <= 0 ? pill('到期', 'neutral') : pill('有效')}</td></tr>`;
    })
    .join('');
  return grid(
    [
      '域名',
      virtual ? '虚拟 IP' : '客户端',
      '真实 IP',
      ...(virtual ? ['策略出口'] : []),
      ...(virtual && !summary ? ['客户端'] : []),
      virtual ? '剩余保留时间' : '剩余时间',
      '状态',
    ],
    rows,
    filter ? '未找到匹配项' : virtual ? '暂无虚拟地址映射' : '暂无 DNS 关联记录',
  );
}
function mappings(summary) {
  return `<section class="card"><div class="row table-heading"><h2>${data.DNS.VIP.Enabled ? '虚拟地址映射' : '域名关联'}</h2>${summary ? link('mappings', '查看全部') : '<input id="search" aria-label="搜索映射" type="search" placeholder="搜索域名、IP 或出口" value="' + esc(filter) + '">'}</div><div id="records">${mappingsTable(summary)}</div></section>`;
}
function rules() {
  const rows = (data.Rules || [])
    .map(({ Match: m, Egress: e }, i) => {
      const fields = [
        ['域名', m.Domain],
        ['后缀', m.Suffix],
        ['源地址', m.Source],
        ['目标', m.CIDR],
        ['GeoIP', m.GeoIP],
        ['协议', m.Protocol ? [m.Protocol.toUpperCase()] : null],
        ['端口', m.Ports],
      ];
      const text = fields
        .filter((f) => f[1]?.length)
        .map(([key, v]) => esc(key + ' · ' + v.join(', ')))
        .join('<br>');
      return `<tr><td>${i + 1}</td><td class="wrap">${text || '全部匹配'}</td><td>${tag(e)}</td></tr>`;
    })
    .join('');
  const last = data.Gateway.Enabled ? tag(data.Gateway.Default) : '不转发';
  return `<section class="card"><div class="row table-heading"><h2>策略规则 · 首条匹配生效</h2>${data.AllowReload ? '<button id="reload">' + icon('refresh') + '重载策略</button>' : '<span class="muted">只读</span>'}</div>${grid(['顺序', '匹配条件', '出口'], rows + '<tr><td>默认</td><td>未命中规则的网关流量</td><td>' + last + '</td></tr>')}</section>`;
}
function modeName() {
  return (
    { lan: 'LAN · 同网段地址池', routed: 'Routed · 独立地址池', sni: '单 IP · SNI' }[data.AddressMode] ||
    '虚拟地址池未启用'
  );
}
function settings() {
  if (data.AddressMode === 'sni')
    return details('单 IP · SNI', [
      ['接口与已有地址', data.Server.LAN + ' · ' + data.Server.Address],
      ['允许的客户端', data.Server.Clients.join(', ')],
      ['DNS 端口', data.DNS.Port],
      ['TLS 透传端口', data.SNI.HTTPS],
      ['HTTP 端口', data.SNI.HTTP || '关闭'],
      ['连接条件', '同一客户端近期查询过该域名，且 SNI 或 Host 匹配'],
      ['协议限制', '不支持 QUIC、隐藏目标名的 ECH 或无域名连接'],
    ]);
  if (data.Userspace) {
    const u = data.Userspace;
    return details('macOS 用户态网关 · 实验性', [
      ['地址模式', modeName()],
      ['接入方式', data.Server.LAN === 'virtual' ? '隔离虚拟网卡' : '外部桥接 · ' + data.Server.LAN],
      ['地址池', data.DNS.VIP.Enabled ? data.DNS.VIP.Start + ' – ' + data.DNS.VIP.End : '关闭'],
      ['以太网连接', u.Connected ? '已连接' : '等待连接'],
      ['允许的地址', data.Server.Clients.join(', ')],
      ['虚拟网关与 DNS', data.Server.Address],
      ['活跃连接', fmt(u.Active)],
      ['累计 TCP / UDP', fmt(u.TCP) + ' / ' + fmt(u.UDP)],
      ['拒绝 / 出口连接错误', fmt(u.Denied) + ' / ' + fmt(u.DialErrors)],
      ['系统 DNS、路由与防火墙', '保持不变'],
    ]);
  }
  if (data.ResolverOnly)
    return details('macOS 原生解析服务', [
      ['监听接口', data.Server.LAN],
      ['地址与前缀', data.Server.Address],
      ['DNS 端口', data.DNS.Port],
      ['允许的客户端', data.Server.Clients.join(', ')],
      ['系统 DNS、路由与防火墙', '保持不变'],
      ['网页重载策略', data.AllowReload ? '允许' : '禁用'],
      ['编辑配置', data.AllowEdit ? '允许' : '禁用'],
    ]);
  const s = data.Server,
    p = data.DNS.VIP;
  return (
    '<div class="exit-grid">' +
    details('局域网', [
      ['接口', s.LAN],
      ['监听地址', s.Address],
      ['允许的客户端', s.Clients.join(', ')],
      ['网关模式', data.Gateway.Enabled ? '启用' : '关闭'],
      ['默认出口', data.Gateway.Default],
      ['策略优先级基数', s.Priority],
      ['标记偏移', s.Shift + ' 位'],
    ]) +
    details('虚拟地址池', [
      ['地址模式', modeName()],
      ['起始地址', p.Start],
      ['结束地址', p.End],
      ['TTL 上限', p.TTL + ' 秒'],
      ['额外保留', p.Grace + ' 秒'],
      ['网页重载策略', data.AllowReload ? '允许' : '禁用'],
    ]) +
    '</div>'
  );
}
function dns() {
  const d = data.DNS;
  if (!d.Enabled) return chart();
  return (
    '<div class="split">' +
    chart() +
    details('解析设置', [
      ['监听地址', data.Server.Address.split('/')[0] + ':' + (d.Port || 53)],
      [
        '协议',
        [
          'UDP / TCP',
          d.Encrypted?.DoTPort ? 'DoT · ' + d.Encrypted.DoTPort : '',
          d.Encrypted?.DoHPort ? 'DoH · ' + d.Encrypted.DoHPort : '',
        ]
          .filter(Boolean)
          .join(' / '),
      ],
      ['并发上限', d.Concurrency],
      ['缓存上限', d.Cache || '已禁用'],
      [d.DefaultResolver ? '默认解析器' : '上游服务器', d.DefaultResolver || d.Upstream?.join(' · ')],
    ]) +
    '</div>' +
    dnsPolicies(d) +
    details('启动以来的统计', [
      ['客户端查询', fmt(data.Stats.Total.Queries)],
      ['解析失败（SERVFAIL）', fmt(data.Stats.Total.Failures)],
      ['缓存命中', fmt(data.Stats.Total.Hits)],
      ['缓存未命中', fmt(data.Stats.Total.Misses)],
    ]) +
    '<p>一次客户端查询可能触发多次上游查找，缓存命中率按查找次数计算。</p>'
  );
}
function render() {
  const s = data.Server,
    ip = s.Address.split('/')[0];
  $('host').innerHTML =
    symbol('host') + '<div>' + esc(s.LAN) + '<div class="mono">' + esc(ip) + '</div></div>';
  $('uptime').textContent =
    '已运行 ' +
    duration((Date.parse(data.Now) - Date.parse(data.Started)) / 1000) +
    ' · ' +
    (data.AddressMode === 'sni'
      ? modeName()
      : data.Userspace
        ? '用户态 · ' + (data.Userspace.Connected ? fmt(data.Userspace.Active) + ' 个连接' : '等待客户端')
        : [data.DNS.Enabled ? 'DNS' : '', data.Gateway.Enabled ? 'IPv4 网关' : '']
            .filter(Boolean)
            .join(' + '));
  $('updated').textContent = '更新于 ' + clock(data.Now) + (live ? ' · 每 5 秒刷新' : '');
  $('alert').textContent = data.LastError || '';
  $('alert').hidden = !data.LastError;
  if (view.contains(document.activeElement) && ['search', 'range'].includes(document.activeElement.id)) {
    if (page === 'mappings' && $('records')) {
      $('records').innerHTML = mappingsTable(false);
      labelColumns();
    } else if ($('chart')) plot();
    return;
  }
  const content = {
    overview: () =>
      data.ResolverOnly
        ? metrics() + chart() + dnsPolicies(data.DNS)
        : metrics() +
          '<div class="split">' +
          chart() +
          exits(true) +
          '</div>' +
          (data.AddressMode === 'sni' ? dnsPolicies(data.DNS) : mappings(true)),
    exits: () => exits(false),
    mappings: () => mappings(false),
    rules,
    dns,
    settings,
  };
  const position = view.querySelector('.scroll')?.scrollLeft || 0;
  view.innerHTML = content[page]();
  if (['dns', 'rules', 'exits', 'settings'].includes(page)) {
    const tools = document.createElement('div');
    tools.className = 'row edit-link';
    if (data.AllowEdit) {
      tools.innerHTML =
        '<span class="muted">修改后可预览 YAML 并校验配置</span><button id="open-editor">' +
        icon('config') +
        '编辑配置</button>';
      tools.querySelector('button').onclick = () => openEditor(page);
    } else
      tools.innerHTML =
        '<span class="muted">只读模式 · 如需编辑，请在 YAML 中启用 web.allow_edit 并重启。</span>';
    if (data.ResolverOnly && page === 'dns' && data.AllowReload)
      tools.insertAdjacentHTML('beforeend', '<button id="reload">' + icon('refresh') + '重载策略</button>');
    view.prepend(tools);
  }
  if (view.querySelector('.scroll')) view.querySelector('.scroll').scrollLeft = position;
  labelColumns();
  if ($('chart')) plot();
}
function labelColumns() {
  view.querySelectorAll('table').forEach((table) => {
    const labels = Array.from(table.querySelectorAll('th'), (cell) => cell.textContent);
    table.querySelectorAll('tbody tr').forEach((row) => {
      Array.from(row.cells).forEach((cell, i) => (cell.dataset.label = labels[i]));
    });
  });
}
view.addEventListener('input', (e) => {
  if (e.target.id === 'search') {
    filter = e.target.value;
    $('records').innerHTML = mappingsTable(false);
    labelColumns();
  }
});
view.addEventListener('change', (e) => {
  if (e.target.id === 'range') {
    range = Number(e.target.value);
    e.target.blur();
    render();
  }
});
view.addEventListener('click', (e) => {
  if (e.target.closest('#reload')) $('reload-dialog').showModal();
});
$('apply').onclick = async () => {
  $('apply').disabled = true;
  try {
    await api('reload', {});
    toast('策略已重载');
  } catch (e) {
    if (token) toast('重载失败 · ' + e.message);
  } finally {
    $('apply').disabled = false;
    $('reload-dialog').close();
    await refresh();
  }
};
document.querySelectorAll('.close').forEach((b) => (b.onclick = () => b.closest('dialog').close()));
$('simulate').onclick = () => {
  $('result').textContent = '';
  const [first, mask] = data.Server.Clients[0].split('/');
  if (!$('client').value && mask === '32') $('client').value = first;
  $('trace').showModal();
};
$('protocol').onchange = () => {
  $('port').disabled = $('protocol').value === '1';
};
$('evaluate').oninput = () => {
  $('result').textContent = '';
};
$('evaluate').onsubmit = async (e) => {
  e.preventDefault();
  const res = $('result');
  try {
    const x = await api('trace', {
      Client: $('client').value.trim(),
      Domain: $('domain').value.trim(),
      Destination: $('destination').value.trim(),
      Protocol: Number($('protocol').value),
      Port: $('port').disabled ? 0 : Number($('port').value),
    });
    res.className = 'success';
    if (data.ResolverOnly) {
      res.textContent =
        (x.DNSRule ? '命中第 ' + x.DNSRule + ' 条 DNS 规则' : '默认解析器') + ' → ' + x.Resolver;
      return;
    }
    res.textContent =
      (x.Rule ? '命中第 ' + x.Rule + ' 条规则' : '未命中规则') +
      ' · ' +
      (x.Egress ? '配置出口 ' + x.Egress : '无默认出口') +
      (x.Resolver
        ? '\nDNS · ' + (x.DNSRule ? '第 ' + x.DNSRule + ' 条规则' : '默认解析器') + ' → ' + x.Resolver
        : '');
  } catch (e) {
    res.className = '';
    res.textContent = e.message;
  }
};
