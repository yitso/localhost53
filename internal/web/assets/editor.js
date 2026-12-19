'use strict';

const types = {
  udp: 'UDP',
  tcp: 'TCP',
  dot: 'DoT',
  doh: 'DoH',
  doq: 'DoQ',
  system: '系统 DNS',
  interface: '网卡 DNS',
};
function dnsPolicies(d) {
  const servers =
    d.Resolvers || d.Upstream?.map((addr) => ({ Name: addr, Address: addr, Type: 'udp' })) || [];
  const rows = servers
    .map((r) => {
      const h = data.Resolvers?.[r.Name];
      const endpoint = r.URL || r.Address || r.Interface || '系统默认';
      const health = h ? (h.Error ? pill('失败', 'bad') : pill('可用')) : pill('尚未查询', 'neutral');
      return `<tr><td>${esc(r.Name)}</td><td>${tag(types[r.Type])}</td>
    <td class="wrap">${esc(endpoint)}${h?.Endpoint && h.Endpoint !== endpoint ? '<br>' + esc(h.Endpoint) : ''}</td>
    <td>${esc(r.Egress || r.Interface || '系统路由')}</td><td>${esc(r.Fallback || '—')}</td>
    <td title="${esc(h?.Error)}">${health} ${h && !h.Error ? esc(h.LatencyMS) + ' ms' : ''}${h ? '<br><small>成功 ' + esc(h.Success) + ' · 失败 ' + esc(h.Failures) + '</small>' : ''}</td></tr>`;
    })
    .join('');
  const rules = (d.DNSRules || [])
    .map(
      ({ Match: m, Resolver: r }, i) =>
        `<tr><td>${i + 1}</td><td class="wrap">${esc((m.Domain || []).join(', ') || '—')}</td><td class="wrap">${esc((m.Suffix || []).join(', ') || '—')}</td><td>${esc((m.Source || []).join(', ') || '全部')}</td><td>${tag(r)}</td></tr>`,
    )
    .join('');
  return (
    '<section class="card"><div class="table-heading row"><h2>上游解析器</h2><span class="muted">最近一次查询或探测</span></div>' +
    grid(['名称', '类型', '服务器', 'DNS 出口', '备用', '状态'], rows) +
    '</section>' +
    (d.DefaultResolver
      ? '<section class="card"><div class="table-heading row"><h2>DNS 分流</h2><span>默认 ' +
        tag(d.DefaultResolver) +
        '</span></div>' +
        grid(
          ['顺序', '精确域名', '域名后缀', '客户端网段', '解析器'],
          rules,
          '未设置分流规则，使用默认解析器',
        ) +
        '</section>'
      : '')
  );
}

const tabs = {
  dns: '上游解析器',
  split: 'DNS 分流',
  rules: '流量策略',
  exits: '网络出口',
  settings: '基础设置',
};
const dialog = $('editor');
let draft,
  initial,
  section,
  preview,
  busy = false;
const draftChanged = () => draft && JSON.stringify(draft.Config) !== initial;
function clearDraft() {
  draft = null;
  preview = null;
  initial = '';
  $('fields').replaceChildren();
  $('edit-error').hidden = true;
}
window.clearDraft = clearDraft;
function leave() {
  if (busy) return;
  if (!draftChanged() || confirm('关闭后将丢弃尚未保存的修改。确定关闭？')) {
    dialog.close();
    clearDraft();
  }
}
$('leave').onclick = leave;
dialog.oncancel = (e) => {
  e.preventDefault();
  leave();
};
window.addEventListener('beforeunload', (e) => {
  if (draftChanged()) {
    e.preventDefault();
    e.returnValue = '';
  }
});
async function openEditor(tab) {
  try {
    draft = await api('config');
    initial = JSON.stringify(draft.Config);
    section = tab;
    preview = null;
    renderFields();
    dialog.showModal();
  } catch (e) {
    toast(e.message);
  }
}
function getPath(path) {
  return path.split('.').reduce((obj, key) => obj?.[key], draft.Config);
}
function setPath(path, value) {
  const keys = path.split('.'),
    last = keys.pop();
  let obj = draft.Config;
  for (const key of keys) obj = obj[key] ??= {};
  if (value === undefined) delete obj[last];
  else obj[last] = value;
}
function field(path, title, placeholder = '', type = 'text', choices = null) {
  const v = getPath(path),
    formatted = Array.isArray(v) ? v.join(', ') : (v ?? '');
  const attr = `data-key="${path}" data-kind="${type}"`;
  if (type === 'check')
    return `<label class="check"><input type="checkbox" ${attr} ${v ? 'checked' : ''}>${title}</label>`;
  const opts = choices ? Object.entries(choices) : null;
  if (opts && v && !Object.hasOwn(choices, v)) opts.push([v, v + ' · 待修正']);
  const control = opts
    ? `<select ${attr}>${opts.map(([val, label]) => `<option value="${esc(val)}" ${String(formatted) === val ? 'selected' : ''}>${esc(label)}</option>`).join('')}</select>`
    : `<input ${attr} type="${type === 'number' ? 'number' : 'text'}" value="${esc(formatted)}" placeholder="${esc(placeholder)}" autocomplete="off">`;
  return `<label>${title}${control}</label>`;
}
function names(path, empty = '请选择', except) {
  return Object.fromEntries([
    ['', empty],
    ...(getPath(path) || []).filter((x) => x.name && x.name !== except).map((x) => [x.name, x.name]),
  ]);
}
const choose = (path, label, opts) => field(path, label, '', 'select', opts);
const fieldGrid = (...items) => '<div class="field-grid">' + items.join('') + '</div>';
function block(title, text, body) {
  return `<section class="editor-block"><h3>${esc(title)}</h3><p>${esc(text)}</p>${body}</section>`;
}
function list(path, label, fields) {
  const items = getPath(path) || [];
  return (
    items
      .map((x, i) => {
        const p = path + '.' + i;
        const move = (cmd, text, disabled) =>
          `<button data-op="${cmd}" data-pos="${i}" ${disabled ? 'disabled' : ''}>${text}</button>`;
        return `<section class="editor-block" id="item-${i}"><div class="row"><h3>${label} ${String(i + 1).padStart(2, '0')}</h3><span class="stack">${move('up', '上移', i === 0)}${move('down', '下移', i === items.length - 1)}${move('delete', '删除')}</span></div>${fields(p, x)}</section>`;
      })
      .join('') + `<button data-op="add" id="add-item">＋ 添加${label}</button>`
  );
}
function upstream() {
  const d = draft.Config.dns || {};
  if (d.upstream?.length) {
    return block(
      '传统 DNS 上游',
      '多个地址以逗号分隔。转换后可以添加加密解析器、选择 DNS 出口及设置分流。',
      field('dns.upstream', '上游地址', '192.168.50.1:53', 'list') +
        '<button data-op="convert">转换为命名解析器</button>',
    );
  }
  return (
    block(
      '默认解析器',
      '未命中 DNS 分流时使用。备用解析器仅在查询失败时启用。',
      choose('dns.default_resolver', '默认解析器', names('dns.resolvers')),
    ) +
    list('dns.resolvers', '解析器', (p, r) =>
      fieldGrid(
        field(p + '.name', '名称', 'home-dns'),
        choose(p + '.type', '协议', types),
        ['udp', 'tcp', 'dot', 'doq'].includes(r.type)
          ? field(p + '.address', '服务器 IPv4 与端口', '192.168.50.1:53')
          : '',
        ['dot', 'doq'].includes(r.type) ? field(p + '.server_name', '证书域名', 'dns.example.com') : '',
        r.type === 'doh'
          ? field(p + '.url', 'DoH 地址', 'https://dns.example.com/dns-query') +
              field(p + '.bootstrap', '引导 IPv4 列表', '192.0.2.1, 192.0.2.2', 'list')
          : '',
        r.type === 'interface' ? field(p + '.interface', '读取 DNS 的网卡', 'eth0') : '',
        data.ResolverOnly
          ? ['interface', 'system'].includes(r.type)
            ? ''
            : field(p + '.interface', '绑定网卡（可选）', '留空使用系统路由')
          : choose(
              p + '.egress',
              'DNS 出口',
              names('egress', r.type === 'interface' ? '发现网卡' : '系统路由'),
            ),
        choose(p + '.fallback', '备用解析器', names('dns.resolvers', '失败时停止', r.name)),
        field(p + '.probe', '探测域名（可选）', '每 30 秒查询一次 A 记录'),
      ),
    )
  );
}
function ruleFields(dnsMode) {
  if (dnsMode && getPath('dns.upstream')?.length)
    return block(
      '先转换传统上游',
      '到「上游解析器」转换为命名解析器，就可以添加独立 DNS 分流。',
      '<button data-tab="dns">前往上游解析器</button>',
    );
  const intro = dnsMode
    ? '按顺序匹配原始查询名和客户端。此处的选择独立于业务流量出口。'
    : '首条匹配生效。不同条件组合匹配，留空表示不限。完整空规则只能放在最后。';
  return (
    block(
      dnsMode ? 'DNS 分流条件' : '业务流量条件',
      intro + ' 列表用逗号分隔。',
      !dnsMode && getPath('gateway.enabled')
        ? choose('gateway.default_egress', '默认出口', names('egress'))
        : '',
    ) +
    list(dnsMode ? 'dns.rules' : 'rules', '规则', (p) =>
      fieldGrid(
        field(p + '.match.domain', '精确域名', 'www.example.com', 'list'),
        field(p + '.match.domain_suffix', '域名后缀', 'example.com, example.org', 'list'),
        field(p + '.match.source', '客户端 CIDR', '192.168.50.0/24', 'list'),
        dnsMode
          ? choose(p + '.resolver', '解析器', names('dns.resolvers'))
          : field(p + '.match.cidr', '目标 CIDR', '10.0.0.0/8', 'list') +
              field(p + '.match.geoip', 'GeoIP 国家码', 'CN, US', 'list') +
              field(p + '.match.protocol', 'IP 协议', 'tcp、udp、icmp 或协议号') +
              field(p + '.match.ports', '目标端口', '80, 443', 'ports') +
              choose(p + '.egress', '出口', names('egress')),
      ),
    )
  );
}
function systemFields() {
  if (data.ResolverOnly)
    return block(
      'macOS DNS',
      '监听设置变更需下载配置并重启。程序只绑定已存在的地址。',
      fieldGrid(
        field('server.lan_interface', '监听网卡', 'lo0'),
        field('server.address', 'IPv4 与前缀', '127.0.0.1/32'),
        field('server.allowed_clients', '允许的客户端 CIDR', '127.0.0.1/32', 'list'),
        field('dns.port', 'DNS 端口', '1053', 'number'),
        field('dns.concurrency', '查询并发', '64', 'number'),
        field('dns.cache_size', '缓存上限', '1024', 'number'),
      ),
    );
  return (
    block(
      '局域网',
      '网络参数变更需要重启。这里可预览并导出新配置。',
      fieldGrid(
        field('server.lan_interface', '网卡'),
        field('server.address', '网关 IPv4 与前缀'),
        field('server.allowed_clients', '允许的客户端 CIDR', '192.168.50.0/24', 'list'),
        field('server.mark_shift', '标记偏移', '16', 'number'),
        field('server.rule_priority', '优先级基数', '10530', 'number'),
        field('gateway.enabled', '启用网关模式', '', 'check'),
        choose('gateway.default_egress', '默认出口', names('egress', '不使用')),
      ),
    ) +
    block(
      '解析服务',
      '加密监听需要管理员在 YAML 中预先提供证书和私钥文件路径。',
      fieldGrid(
        field('dns.enabled', '启用 DNS', '', 'check'),
        field('dns.concurrency', '查询并发', '64', 'number'),
        field('dns.cache_size', '缓存上限', '1024', 'number'),
        getPath('dns.encrypted.certificate')
          ? field('dns.encrypted.dot_port', 'DoT 监听端口', '853', 'number') +
              field('dns.encrypted.doh_port', 'DoH 监听端口', '443', 'number')
          : '',
      ),
    ) +
    block(
      '虚拟地址池',
      'LAN 需要预留整段地址并在启动时确认。Routed 需使用与现有网络无重叠的私网段并启用网关。切换为单 IP 请使用 sni.yaml 重启。',
      fieldGrid(
        field('dns.virtual_ip.enabled', '启用虚拟 IP', '', 'check'),
        choose('dns.virtual_ip.mode', '地址模式', {
          '': '关闭时留空',
          lan: '局域网预留地址',
          routed: '独立路由地址池',
        }),
        field('excluded_networks', '排除网段（含宿主机 Fake-IP）', '198.18.0.0/15', 'list'),
        field('dns.virtual_ip.pool_start', '起始地址'),
        field('dns.virtual_ip.pool_end', '结束地址'),
        field('dns.virtual_ip.ttl', 'TTL 上限（秒）', '60', 'number'),
        field('dns.virtual_ip.grace', '额外保留（秒）', '300', 'number'),
      ),
    )
  );
}
function exitFields() {
  return (
    block('已有网络接口', '修改出口需导出配置，待旧租约排空并清理后重启。', '') +
    list('egress', '出口', (p, e) =>
      fieldGrid(
        field(p + '.name', '名称'),
        field(p + '.interface', '网卡'),
        field(p + '.id', '出口 ID', '1', 'number'),
        field(p + '.table', '路由表', '10531', 'number'),
        field(p + '.gateway', '下一跳', '留空自动发现'),
        field(p + '.source', '源地址', '留空自动选择'),
        field(p + '.direct', '隧道直连', '', 'check'),
        field(p + '.probe', 'TCP 探测目标', '192.0.2.1:443'),
        choose(p + '.fallback', '备用出口', names('egress', '失败时停止', e.name)),
      ),
    )
  );
}
function renderFields() {
  const s = $('fields');
  $('edit-error').hidden = true;
  $('edit-tabs').innerHTML = Object.entries(tabs)
    .filter(([id]) => !data.ResolverOnly || !['rules', 'exits'].includes(id))
    .map(
      ([id, name]) =>
        `<button data-tab="${id}" ${id === section ? 'aria-current="page"' : ''}>${name}</button>`,
    )
    .join('');
  if (preview) {
    s.innerHTML = block(
      preview.Restart ? '校验通过 · 需要重启' : '校验通过 · 可在线应用',
      preview.Restart
        ? '包含不可热更新的设置，请下载后由管理员部署。'
        : '确认后将重写 YAML 并应用新策略。原始文件备份至状态目录 web.previous.yaml。注释和原有排版不会保留。',
      '<pre>' + esc(preview.YAML) + '</pre>',
    );
  } else
    s.innerHTML = {
      dns: upstream,
      split: () => ruleFields(true),
      rules: () => ruleFields(false),
      settings: systemFields,
      exits: exitFields,
    }[section]();
  $('edit-actions').innerHTML = preview
    ? '<button data-op="back">继续编辑</button><button data-op="download">下载 YAML</button>' +
      (preview.Restart ? '' : '<button class="primary" data-op="save">确认保存并应用</button>')
    : '<button class="primary" data-op="validate">校验与预览</button>';
  dirty();
}
function dirty() {
  $('edit-state').textContent = draftChanged() ? '有未保存的修改' : '与磁盘配置一致';
}
$('fields').oninput = (e) => {
  const el = e.target,
    p = el.dataset.key;
  if (!p) return;
  const kind = el.dataset.kind;
  let v = el.value.trim();
  if (kind === 'check') v = el.checked;
  else if (!v) v = undefined;
  else if (kind === 'number') v = Number(v);
  else if (kind === 'list' || kind === 'ports')
    v = v
      .split(/[,，\s]+/)
      .filter(Boolean)
      .map((x) => (kind === 'ports' ? Number(x) : x));
  if (p.endsWith('.name')) el.dataset.original ??= getPath(p) || '';
  setPath(p, v);
  if (p.endsWith('.type')) {
    const r = getPath(p.slice(0, -5));
    if (!['udp', 'tcp', 'dot', 'doq'].includes(v)) delete r.address;
    if (!['dot', 'doq'].includes(v)) delete r.server_name;
    if (v !== 'doh') {
      delete r.url;
      delete r.bootstrap;
    }
    if (v !== 'interface' && (!data.ResolverOnly || v === 'system')) delete r.interface;
    renderFields();
  }
  dirty();
};
// Update references only when the user finishes typing. Intermediate prefixes
// can be names of other resolvers and must never take over their references.
$('fields').onchange = (e) => {
  const input = e.target;
  if (!input.dataset.key?.endsWith('.name')) return;
  const old = input.dataset.original;
  const v = getPath(input.dataset.key);
  if (old && v && old !== v) {
    const cfg = draft.Config;
    if (section === 'dns') {
      if (cfg.dns.default_resolver === old) cfg.dns.default_resolver = v;
      for (const r of cfg.dns.resolvers) if (r.fallback === old) r.fallback = v;
      for (const r of cfg.dns.rules || []) if (r.resolver === old) r.resolver = v;
    } else {
      if (cfg.gateway?.default_egress === old) cfg.gateway.default_egress = v;
      for (const r of cfg.egress) if (r.fallback === old) r.fallback = v;
      for (const r of [...(cfg.rules || []), ...(cfg.dns?.resolvers || [])])
        if (r.egress === old) r.egress = v;
    }
  }
  if (v) input.dataset.original = v;
  dirty();
  const controls = [...$('fields').querySelectorAll('select')];
  for (const el of controls) {
    const p = el.dataset.key;
    if (p.endsWith('.type') || p.endsWith('.egress')) continue;
    const opts = names(
      section === 'dns' ? 'dns.resolvers' : 'egress',
      el.options[0].textContent,
      p.endsWith('.fallback') ? getPath(p.slice(0, -9) + '.name') : undefined,
    );
    el.replaceChildren(
      ...Object.entries(opts).map(([val, text]) => new Option(text, val, false, val === (getPath(p) || ''))),
    );
  }
};
dialog.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (!b || busy || !draft) return;
  const { tab, op, pos } = b.dataset;
  if (tab) {
    section = tab;
    preview = null;
    renderFields();
    $('fields').scrollTop = 0;
    return;
  }
  if (!op) return;
  if (op === 'validate' || op === 'save') {
    busy = true;
    dialog.setAttribute('aria-busy', 'true');
    try {
      const result = await api('config/' + op, draft);
      if (op === 'validate') {
        preview = result;
        renderFields();
        $('fields').scrollTop = 0;
      } else {
        clearDraft();
        dialog.close();
        toast('已保存，策略已生效');
        await refresh();
      }
    } catch (err) {
      $('edit-error').textContent = err.message;
      $('edit-error').hidden = false;
    } finally {
      busy = false;
      dialog.removeAttribute('aria-busy');
    }
    return;
  }
  if (op === 'download') {
    const a = document.createElement('a');
    const url = URL.createObjectURL(new Blob([preview.YAML], { type: 'application/yaml' }));
    a.href = url;
    a.download = 'localhost53.yaml';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return;
  }
  if (op === 'back') preview = null;
  else if (op === 'convert') {
    const d = draft.Config.dns;
    if (!d.upstream?.length) {
      renderFields();
      return;
    }
    d.resolvers = d.upstream.map((address, i) => ({
      name: 'dns-' + (i + 1),
      type: 'udp',
      address,
      ...(i + 1 < d.upstream.length ? { fallback: 'dns-' + (i + 2) } : {}),
    }));
    d.default_resolver = 'dns-1';
    delete d.upstream;
  } else {
    const path = { dns: 'dns.resolvers', split: 'dns.rules', rules: 'rules', exits: 'egress' }[section];
    const items = getPath(path) || [],
      i = Number(pos);
    if (op === 'add')
      items.push(section === 'dns' ? { type: 'udp' } : section === 'exits' ? {} : { match: {} });
    if (op === 'delete') {
      if (!confirm('确定从草稿中删除这一项？')) return;
      items.splice(i, 1);
    }
    if (op === 'up' || op === 'down') {
      const j = i + (op === 'up' ? -1 : 1);
      [items[i], items[j]] = [items[j], items[i]];
    }
    setPath(path, items);
  }
  renderFields();
  if (op === 'add') $('fields').lastElementChild.previousElementSibling?.scrollIntoView({ block: 'nearest' });
});
