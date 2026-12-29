'use strict';

/* global hub */

const STATUS_TEXT = {
  stopped: '未连接',
  starting: '启动中',
  auth: '登录中',
  running: '已连接',
  stopping: '停止中',
  error: '异常',
};

const PRESETS = [
  { id: 'zaozhen', name: '早诊早治', server: '111.203.193.193', port: 8443 },
  { id: 'yiyuan', name: '一院多区', server: '219.143.209.243', port: 8443 },
  { id: 'lvzhi', name: '履职', server: '111.203.193.199', port: 8443 },
  { id: 'zhaowei', name: '兆维', server: '219.143.209.227', port: 10000 },
];

let S = null;
let activeTab = 'home';
let moreSettingsOpen = false;
let proxyChanging = false;
const pendingConnections = new Set();
let selectedId = null;
let logsText = '';
let localRules = null;
let rulesDirty = false;
let aiHintDraft = '';
let overviewDirtyFor = null;
const authQueue = [];
let activeAuth = null;
let authSubmitting = false;

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2).toLowerCase(), value);
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else if (value !== undefined && value !== null) node.setAttribute(key, value);
  }
  for (const child of [].concat(children)) {
    if (child === null || child === undefined) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}

const NS = 'http://www.w3.org/2000/svg';
function svg(d, { width = 15, height = 15, fill = 'none', stroke = 'currentColor', viewBox = '0 0 24 24' } = {}) {
  const icon = document.createElementNS(NS, 'svg');
  for (const [k, v] of Object.entries({ viewBox, width, height, fill, stroke, 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })) icon.setAttribute(k, v);
  const path = document.createElementNS(NS, 'path');
  path.setAttribute('d', d);
  icon.append(path);
  return icon;
}

const ICONS = {
  play: 'M7 4.5v15l13-7.5z',
  stop: 'M6.5 5.5h11v13h-11z',
  edit: 'M12 20h9M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4L16.5 3.5z',
  trash: 'M3 6h18M8 6V4h8v2M6 6l1 15h10l1-15',
  refresh: 'M21 12a9 9 0 11-3-6.7M21 3v6h-6',
  copy: 'M9 9h11v11H9zM5 15V4h11',
  folder: 'M3 7h6l2 2h10v10H3z',
};

function iconBtn(name, title, onClick, extraClass = '') {
  const btn = el('button', { class: `icon-btn ${extraClass}`, title, type: 'button' });
  btn.append(svg(ICONS[name]));
  if (onClick) btn.addEventListener('click', onClick);
  return btn;
}

function toast(level, message) {
  const box = el('div', { class: `toast ${level || 'info'}`, text: message });
  $('#toasts').append(box);
  setTimeout(() => box.remove(), 5200);
}

function cleanError(err) {
  const msg = (err && err.message) || String(err);
  return msg.replace(/^Error invoking remote method '[^']+': (?:Error: )?/, '');
}

function showAuthError(message) {
  const box = $('#auth-error');
  box.hidden = !message;
  box.textContent = message || '';
}

function showNextAuthChallenge() {
  if (activeAuth || !authQueue.length) return;
  activeAuth = authQueue.shift();
  const authLabel = activeAuth.kind === 'radius' ? '令牌验证' : '动态口令验证';
  $('#auth-title').textContent = `${authLabel} · ${activeAuth.instanceName || 'VPN'}`;
  const attempt = activeAuth.maxAttempts > 1 ? `（第 ${activeAuth.attempt || 1}/${activeAuth.maxAttempts} 次）` : '';
  $('#auth-message').textContent = (activeAuth.message || '网关要求动态口令，请输入 OTP App 当前显示的验证码。') + attempt;
  showAuthError(activeAuth.error || '');
  $('#auth-code').value = '';
  $('#auth-submit').disabled = false;
  const dialog = $('#auth-dialog');
  if (!dialog.open) dialog.showModal();
  setTimeout(() => $('#auth-code').focus(), 0);
}

async function submitActiveAuth() {
  if (!activeAuth || authSubmitting) return;
  const code = $('#auth-code').value.trim();
  if (!code) {
    showAuthError('请输入动态口令。');
    return;
  }
  const current = activeAuth;
  authSubmitting = true;
  $('#auth-submit').disabled = true;
  try {
    const result = await window.hub.submitAuthCode({ id: current.id, code });
    if (activeAuth !== current) return;
    if (!result || !result.ok) {
      $('#auth-submit').disabled = false;
      showAuthError((result && result.error) || '提交失败，请重试。');
      $('#auth-code').select();
      return;
    }
    $('#auth-dialog').close();
    activeAuth = null;
    showNextAuthChallenge();
  } catch (err) {
    if (activeAuth !== current) return;
    $('#auth-submit').disabled = false;
    showAuthError(cleanError(err));
  } finally {
    authSubmitting = false;
  }
}

async function cancelActiveAuth() {
  const current = activeAuth;
  activeAuth = null;
  $('#auth-dialog').close();
  if (current) {
    try { await window.hub.cancelAuthCode({ id: current.id }); } catch { /* ignore */ }
  }
  showNextAuthChallenge();
}

async function api(name, ...args) {
  try {
    return await window.hub[name](...args);
  } catch (err) {
    toast('error', cleanError(err));
    throw err;
  }
}

function fmtTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function duration(startedAt) {
  if (!startedAt) return '-';
  const ms = Date.now() - new Date(startedAt).getTime();
  if (!Number.isFinite(ms) || ms < 0) return '-';
  const m = Math.floor(ms / 60000);
  if (m < 60) return `${m} 分钟`;
  return `${Math.floor(m / 60)} 小时 ${m % 60} 分`;
}

function instanceById(id) {
  return S ? S.instances.find((i) => i.id === id) : null;
}

function runtimeOf(id) {
  return (S && S.runtime && S.runtime[id]) || { status: 'stopped' };
}

function retryHint(rt) {
  if (!rt || !rt.retryAt) return '';
  const sec = Math.max(1, Math.round((new Date(rt.retryAt).getTime() - Date.now()) / 1000));
  return `（约 ${sec} 秒后自动重试）`;
}

function firstChar(name) {
  const trimmed = String(name || '').trim();
  return trimmed ? trimmed[0] : 'V';
}

/* ---------------- boot ---------------- */

async function boot() {
  if (!window.hub) {
    document.body.textContent = '预加载脚本未生效，无法启动应用。';
    return;
  }
  S = await window.hub.getState();
  if (!selectedId || !instanceById(selectedId)) selectedId = S.instances[0]?.id || null;
  render();
  window.hub.onState((state) => {
    S = state;
    if (!instanceById(selectedId)) selectedId = S.instances[0]?.id || null;
    render();
    if (activeTab === 'logs' && selectedId) refreshLogs();
  });
  window.hub.onToast(({ level, message }) => toast(level, message));
  window.hub.onLog(({ id, line }) => {
    if (activeTab !== 'logs' || id !== selectedId) return;
    appendLogLine(line);
  });
  window.hub.onAuthChallenge((payload) => {
    if (!payload || !payload.id) return;
    authQueue.push(payload);
    showNextAuthChallenge();
  });
  window.hub.onAuthChallengeDismiss?.((payload) => {
    const id = payload && payload.id;
    if (!id) return;
    const index = authQueue.findIndex((item) => item.id === id);
    if (index >= 0) authQueue.splice(index, 1);
    if (activeAuth && activeAuth.id === id) {
      activeAuth = null;
      authSubmitting = false;
      $('#auth-dialog').close();
      showNextAuthChallenge();
    }
  });
  await window.hub.rendererReady();
  setInterval(() => {
    if (activeTab === 'overview' && S) renderContent();
  }, 30000);
}

/* ---------------- render shell ---------------- */

function render() {
  const home = activeTab === 'home';
  $('#home').hidden = !home;
  $('#workspace').hidden = home;
  const more = $('#more-settings');
  more.setAttribute('aria-expanded', String(moreSettingsOpen));
  more.textContent = moreSettingsOpen ? '收起设置' : '更多设置';
  $('#settings-nav').hidden = !moreSettingsOpen;
  const page = home ? 'home' : ['overview', 'logs'].includes(activeTab) ? 'overview' : activeTab === 'routing' ? 'routing' : 'settings';
  for (const button of $$('#settings-nav [data-page]')) {
    if (page === button.dataset.page) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  const overlaps = S.pac?.overlaps || [];
  const badge = $('#tab-overlap-badge');
  badge.hidden = !overlaps.length;
  badge.textContent = overlaps.length ? String(overlaps.length) : '';
  if (home) {
    overviewDirtyFor = null;
    renderHome();
    return;
  }
  $('#sidebar').hidden = !['overview', 'logs'].includes(activeTab);
  renderRail();
  renderHead();
  renderTabs();
  renderContent();
  renderStatusbar();
}

function proxyIsActive() {
  return Boolean(S?.proxy?.active ?? S?.proxy?.ours);
}

async function toggleSystemProxy() {
  if (!S || proxyChanging) return;
  const enable = !proxyIsActive();
  proxyChanging = true;
  $('#proxy-toggle').disabled = true;
  try {
    const state = await api('setProxyEnabled', enable);
    S = state;
    if (proxyIsActive() === enable) {
      toast('success', enable ? '已启用系统代理' : '已恢复原系统代理设置');
    } else {
      toast('error', '系统代理状态未更新，请在设置中检查');
    }
  } catch { /* api already reported the error */ }
  finally {
    proxyChanging = false;
    render();
  }
}

function renderHome() {
  const toggle = $('#proxy-toggle');
  toggle.setAttribute('aria-checked', String(proxyIsActive()));
  toggle.disabled = proxyChanging;
  const list = $('#home-instances');
  const empty = $('#home-empty');
  list.hidden = !S.instances.length;
  empty.hidden = Boolean(S.instances.length);
  if (!S.instances.length && !empty.childElementCount) empty.append(viewOnboarding());

  const focusedId = list.contains(document.activeElement) ? document.activeElement.dataset.instanceId : null;
  const fragment = document.createDocumentFragment();
  for (const inst of S.instances) {
    const rt = runtimeOf(inst.id);
    const name = inst.name || '未命名';
    const connected = rt.status === 'running';
    const busy = pendingConnections.has(inst.id) || ['starting', 'auth', 'stopping'].includes(rt.status);
    const action = connected ? '断开' : '连接';
    const status = !inst.enabled && !connected && !busy ? '已停用' : STATUS_TEXT[rt.status] || '未连接';
    const button = el('button', {
      type: 'button',
      class: `btn${connected || !inst.enabled || busy ? '' : ' primary'}`,
      'aria-label': action + name,
      dataset: { instanceId: inst.id },
      text: action,
      onclick: async () => {
        pendingConnections.add(inst.id);
        button.disabled = true;
        try { await api(connected ? 'stopInstance' : 'startInstance', inst.id); }
        catch { /* api already reported the error */ }
        finally {
          pendingConnections.delete(inst.id);
          if (activeTab === 'home') renderHome();
        }
      },
    });
    button.disabled = busy || (!inst.enabled && !connected);
    if (busy) button.textContent = '处理中';
    fragment.append(el('li', { class: 'home-instance' }, [
      el('div', { class: 'home-instance-main' }, [
        el('strong', { text: name }),
        el('span', { class: `home-instance-status ${rt.status}` }, [
          el('span', { class: `status-dot ${rt.status}`, 'aria-hidden': 'true' }),
          status,
        ]),
        rt.status === 'error' && rt.error ? el('span', { class: 'home-instance-error', text: rt.error + retryHint(rt) }) : null,
      ]),
      button,
    ]));
  }
  list.replaceChildren(fragment);
  if (focusedId) $$('#home-instances button').find((button) => button.dataset.instanceId === focusedId)?.focus({ preventScroll: true });
}

function renderRail() {
  const list = $('#rail-instances');
  list.replaceChildren();
  if (!S.instances.length) {
    list.append(el('div', { class: 'sidebar-empty', text: '还没有网关。点右上角「+ 添加」，或从常用网关快速开始。' }));
  }
  for (const inst of S.instances) {
    const rt = runtimeOf(inst.id);
    const active = ['running', 'starting', 'auth'].includes(rt.status);
    const row = el('div', {
      class: `side-inst${inst.id === selectedId && ['overview', 'logs'].includes(activeTab) ? ' selected' : ''}`,
      title: `${inst.name || '未命名'} · ${STATUS_TEXT[rt.status] || ''}`,
      onclick: () => {
        const keepLogs = activeTab === 'logs';
        selectedId = inst.id;
        if (keepLogs) logsText = '';
        activeTab = keepLogs ? 'logs' : 'overview';
        render();
        if (keepLogs) refreshLogs();
      },
    });
    row.append(el('span', { class: 'avatar', text: firstChar(inst.name) }));
    row.append(el('div', { class: 'side-main' }, [
      el('div', { class: 'side-name', text: inst.name || '未命名' }),
      el('div', { class: 'side-sub', text: `${inst.server}:${inst.serverPort}` }),
    ]));
    row.append(el('span', { class: `status-dot ${rt.status || 'stopped'}` }));
    const power = el('button', {
      class: 'side-power',
      type: 'button',
      title: active ? '断开' : '连接',
    });
    power.append(svg(active ? ICONS.stop : ICONS.play, { width: 12, height: 12, fill: 'currentColor', stroke: 'none' }));
    power.addEventListener('click', async (event) => {
      event.stopPropagation();
      if (active) await api('stopInstance', inst.id);
      else await api('startInstance', inst.id);
    });
    row.append(power);
    list.append(row);
  }
}

function renderHead() {
  const head = $('#main-head');
  head.replaceChildren();
  if (activeTab === 'settings') {
    head.append(el('div', { class: 'head-main' }, [
      el('div', { class: 'head-title', text: '设置' }),
      el('div', { class: 'head-sub plain', text: '启动、代理与设备选项（对所有网关生效）' }),
    ]));
    return;
  }
  if (activeTab === 'routing') {
    head.append(el('div', { class: 'head-main' }, [
      el('div', { class: 'head-title', text: '分流与优先级' }),
      el('div', { class: 'head-sub plain', text: '所有网关的优先级、网段冲突与手动路由' }),
    ]));
    return;
  }
  const inst = instanceById(selectedId);
  if (!inst) {
    head.append(el('div', { class: 'head-main' }, [
      el('div', { class: 'head-title', text: '未连接任何网关' }),
      el('div', { class: 'head-sub plain', text: '从左侧添加一个网关开始' }),
    ]));
    return;
  }
  const rt = runtimeOf(inst.id);
  const active = ['running', 'starting', 'auth'].includes(rt.status);
  head.append(el('div', { class: 'head-main' }, [
    el('div', { class: 'head-title', text: inst.name || '未命名' }),
    el('div', { class: 'head-sub' }, [
      `${inst.server}:${inst.serverPort}`,
      el('span', { class: 'head-state' }, [
        el('span', { class: `status-dot ${rt.status}` }),
        STATUS_TEXT[rt.status] || '未连接',
      ]),
    ]),
  ]));
  const actions = el('div', { class: 'head-actions' });
  actions.append(el('button', { class: 'btn', onclick: () => openInstanceDialog(inst.id) }, ['编辑']));
  if (active) {
    actions.append(el('button', {
      class: 'btn',
      onclick: async () => { await api('stopInstance', inst.id); toast('success', '已断开'); },
    }, ['断开']));
  } else {
    actions.append(el('button', {
      class: 'btn primary',
      onclick: async () => { await api('startInstance', inst.id); toast('success', '正在连接'); },
    }, ['连接']));
  }
  head.append(actions);
}

function renderTabs() {
  const perGateway = ['overview', 'logs'].includes(activeTab);
  $('#tabs').hidden = !perGateway;
  for (const tab of $$('#tabs [data-tab]')) {
    tab.classList.toggle('active', tab.dataset.tab === activeTab);
    if (tab.dataset.tab === activeTab) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
}

function renderStatusbar() {
  const pac = S.pac || {};
  const rules = pac.rules || {};
  const parts = [`PAC 127.0.0.1:${pac.port || '-'}`];
  if (rules.ranges || rules.domains) parts.push(`${rules.ranges} 网段 / ${rules.domains} 域名`);
  else parts.push('等待资源');
  parts.push(`${pac.bytes || 0} B`);
  $('#status-left').textContent = parts.join(' · ');
  const online = Object.values(S.runtime || {}).filter((r) => r.status === 'running').length;
  const right = $('#status-right');
  right.replaceChildren(
    el('span', { text: `在线 ${online}/${S.instances.length}` }),
    el('span', { text: proxyIsActive() ? '系统代理：已启用' : '系统代理：未启用' }),
    el('span', { text: `v${S.appVersion || ''}` }),
  );
}

function renderContent() {
  if (activeTab !== 'overview') overviewDirtyFor = null;
  else if (overviewDirtyFor) {
    if (overviewDirtyFor === selectedId && $('#overview-forward-list')) return;
    overviewDirtyFor = null;
  }
  const content = $('#content');
  const scrollTop = content.scrollTop;
  content.replaceChildren();
  if (activeTab === 'settings') content.append(viewSettings());
  else if (activeTab === 'routing') content.append(viewRouting());
  else if (!S.instances.length) content.append(viewOnboarding());
  else if (activeTab === 'overview') content.append(viewOverview());
  else if (activeTab === 'logs') {
    content.append(viewLogs());
    setTimeout(initLogsView, 0);
  }
  content.scrollTop = scrollTop;
}

/* ---------------- onboarding ---------------- */

function viewOnboarding() {
  const wrap = el('div', { class: 'onboard' });
  wrap.append(el('h2', { text: '连接你的第一个网络' }));
  wrap.append(el('p', { text: '选择单位网关，填账号和密码即可。连接后浏览器自动分流，无需手动配置代理。' }));
  const list = el('div', { class: 'preset-list' });
  for (const preset of PRESETS) {
    list.append(el('button', {
      class: 'preset-row',
      onclick: () => openInstanceDialog(null, preset),
    }, [
      el('span', { class: 'nm', text: preset.name }),
      el('span', { class: 'sv', text: `${preset.server}:${preset.port}` }),
      el('span', { class: 'go', text: '连接 →' }),
    ]));
  }
  wrap.append(list);
  wrap.append(el('div', { class: 'btn-row' }, [
    el('button', { class: 'btn primary', onclick: () => openInstanceDialog(null) }, ['手动添加网关']),
    el('button', {
      class: 'btn',
      onclick: async () => { const r = await api('importProfile'); if (r && r.added) toast('success', `已导入 ${r.added} 个网关`); },
    }, ['导入配置包']),
  ]));
  wrap.append(el('div', { class: 'info-box', style: 'margin-top:22px' }, [
    '设备特征码（HID）无需手动配置：优先从本机官方 EasyConnect 客户端读取；没有官方客户端时，按官方算法用本机硬件信息自动计算。',
    el('br'),
    '若网关拒绝特征码，请先在本机用官方客户端成功登录一次该网关，再点连接。',
  ]));
  return wrap;
}

/* ---------------- overview ---------------- */

function specCell(k, v, mono = false) {
  return el('div', { class: 'spec-cell' }, [
    el('div', { class: 'k', text: k }),
    el('div', { class: `v${mono ? ' mono' : ''}`, text: v }),
  ]);
}

function viewOverview() {
  const wrap = el('div');
  const inst = instanceById(selectedId);
  if (!inst) return wrap;
  const rt = runtimeOf(inst.id);

  const spec = el('div', { class: 'spec' }, [
    specCell('账号', inst.username || '-'),
    specCell('认证方式', rt.lastAuth || '-'),
    specCell('本机 SOCKS5', `127.0.0.1:${inst.socksPort}`, true),
    specCell('本机 HTTP', `127.0.0.1:${inst.httpPort}`, true),
    specCell('优先级', String(inst.priority)),
    specCell('资源网段', rt.resources ? `${rt.resources.ranges} 个` : '尚未同步'),
    specCell('资源更新', rt.resources ? fmtTime(rt.resources.fetchedAt) : '-'),
    specCell('会话', rt.hasSession ? '已建立' : '-'),
    specCell('已运行', rt.status === 'running' ? duration(rt.startedAt) : '-'),
    specCell('进程 PID', rt.pid ? String(rt.pid) : '-'),
  ]);

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: '连接' }),
      el('div', { class: 'section-sub', text: inst.protocol === 'atrust' ? 'aTrust' : 'EasyConnect' }),
      el('div', { class: 'section-actions' }, [
        el('button', {
          class: 'btn small',
          onclick: async () => { await api('refreshResources', inst.id); toast('success', '资源已刷新'); },
        }, [svg(ICONS.refresh, { width: 13, height: 13 }), '刷新资源']),
        el('button', { class: 'btn small', onclick: () => api('openLogs') }, [svg(ICONS.folder, { width: 13, height: 13 }), '日志目录']),
      ]),
    ]),
    spec,
    rt.error ? el('div', { class: 'error-box' }, [
      el('div', { text: rt.error + retryHint(rt) }),
      el('div', { style: 'margin-top:8px' }, [
        el('button', {
          class: 'btn small',
          onclick: async () => {
            const payload = await api('aiDiagnostics', `实例「${inst.name}」连接异常：${rt.error}`);
            await copyText(payload.fullText);
            toast('success', '已复制诊断提示词，粘贴给任意 AI 即可分析');
          },
        }, ['复制诊断给 AI']),
      ]),
    ]) : null,
    inst.notes ? el('div', { class: 'section-note', text: inst.notes }) : null,
  ]));

  if ((inst.extraRoutes || []).length) {
    wrap.append(el('section', { class: 'section' }, [
      el('div', { class: 'section-head' }, [el('div', { class: 'section-title', text: '补充网段' })]),
      el('div', { class: 'btn-row' }, inst.extraRoutes.map((r) => el('span', { class: 'badge-chip blue', text: r }))),
    ]));
  }

  wrap.append(viewOverviewForwards(inst));

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [el('div', { class: 'section-title', text: '使用' })]),
    el('div', { class: 'section-note' }, [
      '浏览器 / Web 系统不需要任何设置：连接后系统代理会自动指向本应用，按资源自动分流。',
      el('br'),
      `数据库 / 非浏览器工具：代理设为 SOCKS5 127.0.0.1:${inst.socksPort}，或添加端口转发后连本机端口。`,
      el('br'),
      '多个网关网段重叠时，在「分流与优先级」里调优先级或用「手动路由」指定。',
    ]),
  ]));
  return wrap;
}

function viewOverviewForwards(inst) {
  const list = el('div', { class: 'forward-edit-list', id: 'overview-forward-list' });
  for (const forward of inst.forwards || []) list.append(createForwardRow(forward));
  const empty = el('div', { class: 'section-note forward-empty', text: '暂无端口转发：添加规则后点「保存并生效」。' });
  const syncEmpty = () => { empty.style.display = list.children.length ? 'none' : ''; };
  const markDirty = () => { overviewDirtyFor = inst.id; syncEmpty(); };
  list.addEventListener('input', markDirty);
  list.addEventListener('change', markDirty);
  new MutationObserver(markDirty).observe(list, { childList: true });
  syncEmpty();

  const addRow = () => {
    const row = createForwardRow();
    list.append(row);
    overviewDirtyFor = inst.id;
    syncEmpty();
    row.children[1].focus();
  };
  const save = async () => {
    const forwards = collectForwardsFrom(list);
    const invalid = validateForwards(forwards, inst.id);
    if (invalid) return toast('error', invalid);
    if (JSON.stringify(forwards) === JSON.stringify(inst.forwards || [])) {
      overviewDirtyFor = null;
      return toast('info', '端口转发没有变化');
    }
    const wasRunning = runtimeOf(inst.id).status === 'running';
    await api('saveInstance', { id: inst.id, forwards });
    overviewDirtyFor = null;
    if (wasRunning) {
      toast('success', '已保存，正在重新连接以生效');
      api('restartInstance', inst.id).catch(() => {});
    } else {
      toast('success', '已保存，连接后生效');
    }
    render();
  };

  return el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: '端口转发' }),
      el('div', { class: 'section-sub', text: '仅监听 127.0.0.1；运行中的网关保存后会自动重连' }),
      el('div', { class: 'section-actions' }, [
        el('button', { class: 'btn small', onclick: addRow }, ['+ 添加转发']),
        el('button', { class: 'btn small primary', onclick: save }, ['保存并生效']),
      ]),
    ]),
    list,
    empty,
  ]);
}

/* ---------------- routing ---------------- */

function viewRouting() {
  const wrap = el('div');

  const rows = S.instances.map((inst) => {
    const rt = runtimeOf(inst.id);
    return el('tr', {}, [
      el('td', {}, [
        el('span', { class: `status-dot ${rt.status}`, style: 'position:static;display:inline-block;margin-right:7px;border:none' }),
        el('span', { text: inst.name }),
      ]),
      el('td', {}, [
        el('input', {
          class: 'input prio-input',
          type: 'number', min: '0', max: '100',
          dataset: { priorityFor: inst.id },
          value: String(inst.priority),
        }),
      ]),
      el('td', { text: STATUS_TEXT[rt.status] || rt.status }),
      el('td', { text: rt.resources ? String(rt.resources.ranges) : '0' }),
      el('td', { text: rt.resources ? String(rt.resources.domains) : '0' }),
      el('td', { text: String((inst.extraRoutes || []).length) }),
      el('td', {}, [
        el('button', { class: 'btn small', onclick: async () => { await api('refreshResources', inst.id); toast('success', '资源已刷新'); } }, ['刷新']),
      ]),
    ]);
  });

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: '优先级与资源' }),
      el('div', { class: 'section-sub', text: '范围更具体优先；同范围时数值大的赢' }),
      el('div', { class: 'section-actions' }, [
        el('button', {
          class: 'btn small',
          onclick: async () => {
            for (const input of $$('[data-priority-for]')) {
              const inst = instanceById(input.dataset.priorityFor);
              if (!inst) continue;
              const value = Number(input.value);
              if (value === inst.priority) continue;
              await api('saveInstance', { id: inst.id, priority: value });
            }
            toast('success', '优先级已保存');
          },
        }, ['保存']),
        el('button', { class: 'btn small', onclick: async () => { await api('refreshResources', null); toast('success', '已刷新运行中的实例'); } }, ['刷新全部']),
      ]),
    ]),
    el('table', { class: 'tbl' }, [
      el('thead', {}, [el('tr', {}, [
        el('th', { text: '实例' }), el('th', { text: '优先级' }), el('th', { text: '状态' }),
        el('th', { text: '网段' }), el('th', { text: '域名' }), el('th', { text: '补充' }), el('th', { text: '' }),
      ])]),
      el('tbody', {}, rows),
    ]),
  ]));

  const overlaps = S.pac?.overlaps || [];
  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: '网段冲突' }),
      el('div', { class: 'section-sub', text: '重叠时当前实际生效的一方' }),
    ]),
    overlaps.length ? el('table', { class: 'tbl' }, [
      el('thead', {}, [el('tr', {}, [
        el('th', { text: '双方' }), el('th', { text: '生效' }), el('th', { text: '重叠' }), el('th', { text: '示例' }),
      ])]),
      el('tbody', {}, overlaps.map((o) => el('tr', {}, [
        el('td', { text: o.pair }),
        el('td', {}, [el('span', { class: 'badge-chip green', text: o.winner })]),
        el('td', { text: o.overlapText }),
        el('td', { class: 'mono', text: (o.examples || []).join('；') }),
      ]))),
    ]) : el('div', { class: 'overlap-empty', text: '未检测到跨实例的网段冲突。' }),
  ]));

  wrap.append(viewManualRules());
  wrap.append(viewRouteTester());
  return wrap;
}

function viewManualRules() {
  if (!localRules || (!rulesDirty && JSON.stringify(localRules) !== JSON.stringify(S.manualRules))) {
    localRules = JSON.parse(JSON.stringify(S.manualRules || []));
    rulesDirty = false;
  }
  const targetOptions = (selected) => {
    const opts = [el('option', { value: 'DIRECT', text: '直连（不走 VPN）' })];
    for (const inst of S.instances) opts.push(el('option', { value: inst.id, text: inst.name }));
    for (const opt of opts) if (opt.value === selected) opt.selected = true;
    return opts;
  };
  const targetText = (rule) => {
    if (rule.targetId === 'DIRECT') return '直连';
    const name = instanceById(rule.targetId)?.name || '已删除实例';
    return `${name} · ${rule.proxyType === 'socks5' ? 'SOCKS5' : 'HTTP'}`;
  };
  const listBox = el('div');
  const renderList = () => {
    listBox.replaceChildren();
    if (!localRules.length) {
      listBox.append(el('div', { class: 'overlap-empty', text: '还没有手动规则。手动规则优先级最高。' }));
      return;
    }
    listBox.append(el('table', { class: 'tbl' }, [
      el('thead', {}, [el('tr', {}, [
        el('th', { text: '类型' }), el('th', { text: '匹配值' }), el('th', { text: '走向' }), el('th', { text: '备注' }), el('th', { text: '' }),
      ])]),
      el('tbody', {}, localRules.map((rule, index) => el('tr', {}, [
        el('td', { text: rule.kind === 'domain' ? '域名' : '网段' }),
        el('td', { class: 'mono', text: rule.value }),
        el('td', { text: targetText(rule) }),
        el('td', { text: rule.note || '' }),
        el('td', {}, [iconBtn('trash', '删除', () => { localRules.splice(index, 1); rulesDirty = true; renderList(); }, 'danger')]),
      ]))),
    ]));
  };

  const kindSel = el('select', { class: 'input' }, [
    el('option', { value: 'cidr', text: '网段' }),
    el('option', { value: 'domain', text: '域名' }),
  ]);
  const valueInput = el('input', { class: 'input', placeholder: '10.40.10.0/24 或 app.example.com' });
  const targetSel = el('select', { class: 'input' }, targetOptions('DIRECT'));
  const proxyTypeSel = el('select', { class: 'input' }, [
    el('option', { value: 'http', text: 'HTTP' }),
    el('option', { value: 'socks5', text: 'SOCKS5' }),
  ]);
  const syncProxyTypeState = () => { proxyTypeSel.disabled = targetSel.value === 'DIRECT'; };
  targetSel.addEventListener('change', syncProxyTypeState);
  syncProxyTypeState();
  const noteInput = el('input', { class: 'input', placeholder: '备注' });
  const addRow = el('div', { class: 'rule-row' }, [
    kindSel, valueInput, targetSel, proxyTypeSel, noteInput,
    el('button', {
      class: 'btn small primary',
      onclick: () => {
        const value = valueInput.value.trim();
        if (!value) return toast('error', '请填写匹配值');
        localRules.push({
          id: `new-${Date.now()}`, kind: kindSel.value, value, targetId: targetSel.value,
          proxyType: targetSel.value === 'DIRECT' ? 'http' : proxyTypeSel.value, note: noteInput.value.trim(),
        });
        valueInput.value = '';
        noteInput.value = '';
        rulesDirty = true;
        renderList();
      },
    }, ['添加']),
  ]);

  renderList();
  return el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: '手动路由' }),
      el('div', { class: 'section-sub', text: '优先级最高，可强制网段/域名走某个实例的 HTTP/SOCKS5 代理或直连' }),
      el('div', { class: 'section-actions' }, [
        el('button', {
          class: 'btn small primary',
          onclick: async () => {
            const saved = await api('saveManualRules', localRules.map(({ id, kind, value, targetId, proxyType, note }) => ({ id, kind, value, targetId, proxyType, note })));
            localRules = JSON.parse(JSON.stringify(saved));
            rulesDirty = false;
            toast('success', '手动规则已保存');
            renderContent();
          },
        }, ['保存规则']),
      ]),
    ]),
    listBox,
    el('div', { style: 'margin-top:12px' }, [addRow]),
  ]);
}

function viewRouteTester() {
  const input = el('input', { class: 'input', placeholder: '输入 IP 或域名，例如 10.40.10.20' });
  const result = el('div', { class: 'route-result' });
  const run = async () => {
    const host = input.value.trim();
    if (!host) return;
    const hit = await api('testRoute', host);
    result.replaceChildren(el('div', { class: 'info-box' }, [
      el('div', {}, [
        el('span', { text: `${host} → ` }),
        el('span', { class: 'hit', text: hit.action === 'DIRECT' ? '直连' : `经 ${hit.targetName || '代理'}` }),
      ]),
      el('div', { class: 'hint', text: `原因：${hit.reason || '-'}${hit.proxy ? ` · ${hit.proxy}` : ''}` }),
    ]));
  };
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  const pac = S.pac || {};
  const rules = pac.rules || {};
  return el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: '路由测试与 PAC' }),
      el('div', { class: 'section-actions' }, [
        el('button', {
          class: 'btn small',
          onclick: async () => { $('#pac-preview').textContent = await api('getPacPreview'); $('#pac-dialog').showModal(); },
        }, ['预览 PAC']),
        el('button', {
          class: 'btn small',
          onclick: async () => { await copyText(pac.url || ''); toast('success', 'PAC 地址已复制'); },
        }, ['复制地址']),
      ]),
    ]),
    el('div', { class: 'btn-row', style: 'flex-wrap:nowrap' }, [input, el('button', { class: 'btn primary', onclick: run }, ['测试'])]),
    result,
    el('div', { class: 'section-note' }, [
      `PAC 服务：127.0.0.1:${pac.port || '-'} · ${rules.ranges || 0} 网段 / ${rules.domains || 0} 域名 / ${(rules.manualIp || 0) + (rules.manualDomain || 0)} 手动 · 本机直连 ${rules.localDirect || 0} 段`,
    ]),
  ]);
}

/* ---------------- logs ---------------- */

function viewLogs() {
  if (!S.instances.length) return el('div', { class: 'empty', text: '还没有网关。' });
  const pre = el('pre', { class: 'log-wrap', id: 'log-pre' });
  return el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: '运行日志' }),
      el('div', { class: 'section-sub', text: '当前网关的最近输出' }),
      el('div', { class: 'section-actions' }, [
        el('button', { class: 'btn small', onclick: () => { refreshLogs().then(() => { const node = $('#log-pre'); if (node) node.scrollTop = node.scrollHeight; }); } }, ['刷新']),
        el('button', { class: 'btn small', onclick: () => { logsText = ''; pre.textContent = ''; } }, ['清屏']),
        el('button', { class: 'btn small', onclick: () => api('openLogs') }, ['日志目录']),
      ]),
    ]),
    pre,
    el('div', { class: 'section-note', text: '日志中的会话令牌会自动打码；日常不建议开启调试日志。' }),
  ]);
}

function initLogsView() {
  const pre = $('#log-pre');
  if (!pre) return;
  pre.textContent = logsText || '（暂无日志）';
  refreshLogs().then(() => {
    const node = $('#log-pre');
    if (node) {
      node.textContent = logsText || '（暂无日志）';
      node.scrollTop = node.scrollHeight;
    }
  });
}

async function refreshLogs() {
  if (!selectedId) return;
  try {
    logsText = await window.hub.getLogs(selectedId, 300);
    const pre = $('#log-pre');
    if (pre) pre.textContent = logsText || '（暂无日志）';
  } catch { /* ignore */ }
}

function appendLogLine(line) {
  const pre = $('#log-pre');
  if (!pre) return;
  logsText = (logsText ? `${logsText}\n${line}` : line).split('\n').slice(-500).join('\n');
  const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
  pre.textContent = logsText;
  if (atBottom) pre.scrollTop = pre.scrollHeight;
}

/* ---------------- settings ---------------- */

function switchRow(title, desc, checked, onChange) {
  return el('div', { class: 'set-row' }, [
    el('div', { class: 'txt' }, [el('div', { class: 't', text: title }), el('div', { class: 'd', text: desc })]),
    el('label', { class: 'switch' }, [
      el('input', { type: 'checkbox', ...(checked ? { checked: 'checked' } : {}), onchange: onChange }),
      el('span', { class: 'track' }),
    ]),
  ]);
}

function viewAiSection() {
  const mcpInfo = S.mcp || {};
  const mcpPort = (S.settings && S.settings.mcpPort) || 18666;
  const base = `http://127.0.0.1:${mcpPort}/mcp`;
  const section = el('section', { class: 'section', id: 'ai-section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: 'AI 诊断与调试' }),
      el('div', { class: 'section-sub', text: '推荐把脱敏诊断包交给 AI；也可用 MCP 交给 Agent' }),
    ]),
  ]);

  const copyDiag = async () => {
    const payload = await api('aiDiagnostics', aiHintDraft);
    await copyText(payload.fullText);
    toast('success', '已复制诊断提示词，粘贴给任意 AI 即可');
  };

  const group = el('div', { class: 'set-group' }, [
    el('div', { class: 'set-row' }, [
      el('div', { class: 'txt' }, [
        el('div', { class: 't', text: '推荐 · 复制给 AI 诊断' }),
        el('div', { class: 'd', text: '生成脱敏诊断包（状态、配置、最近日志）并附带排障提示词；不含密码、会话令牌、设备特征码，任意 AI 对话都能用。' }),
      ]),
      el('div', { class: 'ctl' }, [
        el('button', { class: 'btn small primary', onclick: copyDiag }, ['复制诊断提示词']),
        el('button', {
          class: 'btn small',
          onclick: async () => {
            const result = await api('aiSaveDiagnostics', aiHintDraft);
            if (result.path) toast('success', '诊断包已保存');
          },
        }, ['保存 .md']),
        el('button', {
          class: 'btn small',
          onclick: async () => {
            const payload = await api('aiDiagnostics', aiHintDraft);
            $('#diag-preview').textContent = payload.fullText;
            $('#diag-dialog').showModal();
          },
        }, ['预览']),
      ]),
    ]),
    el('div', { class: 'set-row', style: 'flex-direction:column; align-items:stretch; gap:6px' }, [
      el('div', { class: 't', text: '问题描述（可选，会写进给 AI 的提示词）' }),
      el('textarea', {
        class: 'input',
        id: 'ai-hint',
        rows: '2',
        placeholder: '例如：兆维显示已连接，但 GitLab 打不开，浏览器提示连接超时',
        oninput: (event) => { aiHintDraft = event.target.value; },
      }, [aiHintDraft]),
    ]),
    el('div', { class: 'set-row' }, [
      el('div', { class: 'txt' }, [
        el('div', { class: 't', text: '高级 · MCP 调试接口' }),
        el('div', { class: 'd', text: '在本机 127.0.0.1 上提供 MCP 服务，Agent 可直接查状态、日志和路由；默认只读，需要令牌。' }),
      ]),
      el('label', { class: 'switch' }, [
        el('input', {
          type: 'checkbox',
          ...(mcpInfo.enabled ? { checked: 'checked' } : {}),
          onchange: async (event) => {
            const info = await api('mcpSetEnabled', event.target.checked);
            if (info.lastError) toast('error', info.lastError);
            else toast('success', event.target.checked ? 'MCP 已启用' : 'MCP 已停用');
          },
        }),
        el('span', { class: 'track' }),
      ]),
    ]),
  ]);
  section.append(group);

  if (mcpInfo.enabled) {
    section.append(el('div', { class: 'set-group', style: 'margin-top:8px' }, [
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: 'MCP 地址' }),
          el('div', { class: 'd mono', text: base }),
        ]),
        el('div', { class: 'ctl' }, [
          el('button', { class: 'btn small', onclick: async () => { await copyText(base); toast('success', '地址已复制'); } }, ['复制地址']),
          el('button', {
            class: 'btn small',
            onclick: async () => {
              const token = await api('mcpGetToken');
              const config = { mcpServers: { 'vpn-hub': { url: base, headers: { Authorization: `Bearer ${token}` } } } };
              await copyText(JSON.stringify(config, null, 2));
              toast('success', 'Agent 配置已复制（含令牌）');
            },
          }, ['复制 Agent 配置']),
        ]),
      ]),
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: '访问令牌' }),
          el('div', { class: 'd mono', text: mcpInfo.tokenTail ? `••••••••${mcpInfo.tokenTail}` : '未生成' }),
          el('div', { class: 'd', text: `运行状态：${mcpInfo.running ? '监听中' : '未运行'} · 请求 ${mcpInfo.requests || 0} 次${mcpInfo.lastError ? ` · ${mcpInfo.lastError}` : ''}` }),
        ]),
        el('div', { class: 'ctl' }, [
          el('button', { class: 'btn small', onclick: async () => { await copyText(await api('mcpGetToken')); toast('success', '令牌已复制'); } }, ['复制令牌']),
          el('button', {
            class: 'btn small',
            onclick: async () => {
              if (!window.confirm('重置后旧配置会失效，确定？')) return;
              await api('mcpRotateToken');
              toast('success', '已重置令牌');
            },
          }, ['重置']),
        ]),
      ]),
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: '监听端口' }),
          el('div', { class: 'd', text: '修改后自动重启 MCP 服务。' }),
        ]),
        el('div', { class: 'ctl' }, [
          el('input', { class: 'input', id: 'mcp-port', style: 'width:96px', value: String(mcpPort) }),
          el('button', {
            class: 'btn small',
            onclick: async () => {
              const info = await api('mcpSetPort', Number($('#mcp-port').value));
              if (info.lastError) toast('error', info.lastError);
              else toast('success', '已保存');
            },
          }, ['保存']),
        ]),
      ]),
      switchRow('允许 Agent 执行连接/断开', '开启后 Agent 可以启动/停止实例或刷新资源；默认关闭，只读。', mcpInfo.allowWrites, async (event) => {
        await api('mcpSetAllowWrites', event.target.checked);
        toast('success', '已保存');
      }),
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 'd' }, [
            '仅监听 127.0.0.1，需要 Authorization: Bearer 令牌；日志与状态中的密码、会话令牌、设备特征码均已隐藏。',
            el('br'),
            '把「复制 Agent 配置」的内容粘贴到支持 MCP 的 Agent（Qoder / Claude Code / Cursor 等）即可调试。',
          ]),
        ]),
      ]),
    ]));
  }
  return section;
}

function viewSettings() {
  const s = S.settings || {};
  const proxy = S.proxy || {};
  const device = S.deviceProfile || {};
  const wrap = el('div');

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [el('div', { class: 'section-title', text: '系统代理' })]),
    el('div', { class: 'set-group' }, [
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: proxy.ours ? (proxy.active === false ? '已接管，但系统代理开关未启用' : '已接管系统代理') : '系统代理未接管' }),
          el('div', { class: 'd mono', text: proxy.autoConfigUrl || '未设置 PAC 地址' }),
          el('div', { class: 'd mono', text: `未命中流量 → ${S.pac?.rules?.fallback || 'DIRECT'}` }),
        ]),
        el('div', { class: 'ctl' }, [
          el('button', {
            class: 'btn small',
            onclick: toggleSystemProxy,
          }, [proxyIsActive() ? '恢复原设置' : proxy.ours ? '启用系统代理' : '立即接管']),
        ]),
      ]),
      switchRow('跟随实例自动接管', '有实例连接时写入 PAC，全部断开后恢复原设置。', s.autoSystemProxy, async (e) => {
        await api('saveSettings', { autoSystemProxy: e.target.checked });
        toast('success', '已保存');
      }),
      switchRow('保护代理设置', '被其他程序改动时自动改回（与其它 VPN 客户端冲突时可关闭）。', s.protectProxy, async (e) => {
        await api('saveSettings', { protectProxy: e.target.checked });
        toast('success', '已保存');
      }),
      switchRow('退出时恢复原设置', '退出应用时还原接管前的系统代理。', s.restoreOnExit, async (e) => {
        await api('saveSettings', { restoreOnExit: e.target.checked });
        toast('success', '已保存');
      }),
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: '上游代理（Clash 等）' }),
          el('div', { class: 'd', text: '未命中 VPN 资源的流量转给它，例如 Clash/mihomo 填 127.0.0.1:7897；留空则直连。填写后请在对方中关闭「系统代理」，否则两边会互相抢占。' }),
        ]),
        el('div', { class: 'ctl' }, [
          el('input', { class: 'input', id: 'set-upstream', style: 'width:180px', value: s.upstreamProxy || '', placeholder: '127.0.0.1:7897' }),
          el('button', {
            class: 'btn small',
            onclick: async () => {
              await api('saveSettings', { upstreamProxy: $('#set-upstream').value.trim() });
              toast('success', '已保存，分流规则已更新');
            },
          }, ['保存']),
        ]),
      ]),
    ]),
  ]));

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [el('div', { class: 'section-title', text: '启动与常驻' })]),
    el('div', { class: 'set-group' }, [
      switchRow('开机自启动', S.platform === 'darwin' ? '登录 macOS 后自动启动（窗口隐藏运行，点 Dock 图标恢复）。' : '登录 Windows 后自动在托盘运行。', s.launchAtLogin, async (e) => {
        await api('saveSettings', { launchAtLogin: e.target.checked });
        toast('success', '已保存');
      }),
      switchRow('启动后自动连接', '自动连接所有标记为自动连接的网关。', s.autoConnect, async (e) => {
        await api('saveSettings', { autoConnect: e.target.checked });
        toast('success', '已保存');
      }),
      switchRow(
        S.platform === 'darwin' ? '关闭窗口后驻留后台' : '关闭窗口最小化到托盘',
        S.platform === 'darwin' ? '关闭窗口隐藏到 Dock，不断开连接；点 Dock 图标恢复。' : '关闭窗口不断开连接。',
        s.closeToTray,
        async (e) => {
          await api('saveSettings', { closeToTray: e.target.checked });
          toast('success', '已保存');
        },
      ),
      switchRow('调试日志', '记录详细日志，仅排查问题时开启。', s.debugLogs, async (e) => {
        await api('saveSettings', { debugLogs: e.target.checked });
        toast('success', '已保存，重连后生效');
      }),
    ]),
  ]));

  wrap.append(viewAiSection());

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [
      el('div', { class: 'section-title', text: '设备特征码' }),
      el('div', { class: 'section-sub', text: '网关要求时自动获取，无需手动配置' }),
    ]),
    el('div', { class: 'set-group' }, [
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: device.present ? '已获取本机特征码' : '尚未获取' }),
          el('div', { class: 'd', text: device.present ? `更新时间 ${fmtTime(device.updatedAt)}` : '连接时从官方客户端读取，无客户端时按官方算法计算' }),
        ]),
        el('div', { class: 'ctl' }, [
          el('button', {
            class: 'btn small',
            onclick: async () => {
              const r = await api('extractHardid');
              toast('success', `已获取（${r.sourceFile || '本机'}）`);
            },
          }, ['重新获取']),
          device.present ? el('button', {
            class: 'btn small ghost',
            onclick: async () => {
              if (!window.confirm('清除后，需要网关要求时才能重新获取。确定清除？')) return;
              await api('clearHardid');
              toast('success', '已清除');
            },
          }, ['清除']) : null,
        ]),
      ]),
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 'd' }, [
            '优先使用官方客户端已生成的特征码；换电脑会在新电脑上重新获取或计算；不能复制他人电脑的特征码。',
          ]),
        ]),
      ]),
    ]),
  ]));

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [el('div', { class: 'section-title', text: '与其他 VPN 共存' })]),
    el('div', { class: 'set-group' }, [
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: '检测到的 VPN 类网卡' }),
          el('div', { class: 'd', text: (S.adapters && S.adapters.length) ? S.adapters.join(' · ') : '未检测到' }),
        ]),
      ]),
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: '绑定物理网卡' }),
          el('div', { class: 'd', text: '其他 VPN 虚拟网卡抢占路由时使用；留空自动。' }),
        ]),
        el('div', { class: 'ctl' }, [
          el('input', { class: 'input', id: 'set-bind-interface', style: 'width:180px', value: s.bindInterface || '', placeholder: S.platform === 'darwin' ? '例如：en0' : '例如：WLAN' }),
          el('button', {
            class: 'btn small',
            onclick: async () => { await api('saveSettings', { bindInterface: $('#set-bind-interface').value.trim() }); toast('success', '已保存，重连后生效'); },
          }, ['保存']),
        ]),
      ]),
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 'd' }, [
            '本应用只改系统代理 PAC，不装驱动、不改路由和 DNS，不会破坏已安装的零信任客户端；',
            '若对方是全局 TUN 接管，则可能优先于 PAC，需要只启用其中一个。',
          ]),
        ]),
      ]),
    ]),
  ]));

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [el('div', { class: 'section-title', text: '配置与数据' })]),
    el('div', { class: 'set-group' }, [
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: '配置包' }),
          el('div', { class: 'd', text: '导出不含密码和特征码，同事导入后填自己的账号即可。' }),
        ]),
        el('div', { class: 'ctl' }, [
          el('button', {
            class: 'btn small',
            onclick: async () => { const r = await api('exportProfile'); if (r && r.path) toast('success', '已导出'); },
          }, ['导出']),
          el('button', {
            class: 'btn small',
            onclick: async () => { const r = await api('importProfile'); if (r && r.added) toast('success', `已导入 ${r.added} 个网关`); },
          }, ['导入']),
        ]),
      ]),
      el('div', { class: 'set-row' }, [
        el('div', { class: 'txt' }, [
          el('div', { class: 't', text: '数据目录' }),
          el('div', { class: 'd mono', text: S.dataDir || '-' }),
        ]),
        el('div', { class: 'ctl' }, [
          el('button', { class: 'btn small', onclick: () => api('openLogs') }, ['打开日志目录']),
        ]),
      ]),
    ]),
  ]));

  wrap.append(el('section', { class: 'section' }, [
    el('div', { class: 'section-head' }, [el('div', { class: 'section-title', text: '关于' })]),
    el('div', { class: 'section-note' }, [
      `VPN Hub ${S.appVersion || ''} · linkhive ${S.binaryVersion || '(未检测)'}`,
      el('br'),
      '基于开源的 LinkHive（AGPL-3.0）。仅用于本人拥有合法授权的网络与账号；使用第三方客户端可能违反单位网络管理规定。',
      el('br'),
      (S.platform === 'darwin' ? 'macOS 版本凭据保存在本机数据目录（尚未接入系统钥匙串）；所有代理仅监听 127.0.0.1。' : '密码与设备特征码使用 Windows DPAPI 加密保存；所有代理仅监听 127.0.0.1。'),
    ]),
  ]));

  return wrap;
}

/* ---------------- instance dialog ---------------- */

function openInstanceDialog(id, preset = null) {
  const inst = id ? instanceById(id) : null;
  $('#instance-dialog-title').textContent = inst ? `编辑 · ${inst.name}` : '添加网关';
  $('#f-id').value = inst?.id || '';
  $('#f-name').value = preset ? preset.name : (inst?.name || '');
  $('#f-server').value = preset ? `${preset.server}:${preset.port}` : (inst?.server || '');
  $('#f-username').value = inst?.username || '';
  $('#f-password').value = '';
  $('#f-password').placeholder = inst ? (inst.hasPassword ? '已保存，留空不修改' : '输入密码（可留空）') : '输入密码';
  $('#f-protocol').value = inst?.protocol || 'easyconnect';
  $('#f-server-port').value = inst && !preset ? inst.serverPort : '';
  $('#f-socks-port').value = inst ? inst.socksPort : '';
  $('#f-http-port').value = inst ? inst.httpPort : '';
  $('#f-priority').value = inst ? inst.priority : '';
  $('#f-extra-routes').value = (inst?.extraRoutes || []).join('\n');
  $('#f-twfid').value = '';
  $('#f-twfid').placeholder = inst?.hasManualTwfid ? '已保存，留空不修改' : '可选';
  $('#f-totp').value = '';
  $('#f-totp').placeholder = inst?.hasTotp ? '已保存，留空不修改' : '可选';
  $('#f-bind-interface').value = inst?.bindInterface || '';
  $('#f-login-domain').value = inst?.loginDomain || 'Radius';
  $('#f-auth-type').value = inst?.authType || '';
  $('#f-notes').value = inst?.notes || '';
  $('#f-enabled').checked = inst ? inst.enabled : true;
  $('#f-autostart').checked = inst ? inst.autoStart : true;
  $('#f-preset').value = preset ? preset.id : '';
  $('#btn-delete-instance').hidden = !inst;
  $('#btn-save-instance').textContent = inst ? '保存' : '保存并连接';
  $('#adv-details').open = Boolean(inst && (inst.hasManualTwfid || inst.bindInterface || inst.notes || (inst.forwards || []).length));
  renderForwardRows(inst?.forwards || []);
  updateProtocolFields();
  $('#instance-dialog').showModal();
  setTimeout(() => (inst ? $('#f-name') : $('#f-username')).focus(), 50);
}

function updateProtocolFields() {
  const isATrust = $('#f-protocol').value === 'atrust';
  $('#f-atrust-login-domain-wrap').style.display = isATrust ? '' : 'none';
  $('#f-atrust-auth-type-wrap').style.display = isATrust ? '' : 'none';
}

function renderForwardRows(forwards) {
  const box = $('#forward-list');
  box.replaceChildren();
  for (const forward of forwards || []) addForwardRow(forward);
}

function createForwardRow(forward = { type: 'tcp', localPort: '', remote: '' }) {
  const typeSel = el('select', { class: 'input' }, [el('option', { value: 'tcp', text: 'TCP' }), el('option', { value: 'udp', text: 'UDP' })]);
  typeSel.value = forward.type || 'tcp';
  const localInput = el('input', { class: 'input forward-local', type: 'number', min: '1', max: '65535', placeholder: '本机端口', value: forward.localPort || '' });
  const remoteInput = el('input', { class: 'input forward-remote', placeholder: '内网IP:端口', value: forward.remote || '' });
  const row = el('div', { class: 'forward-row' }, [typeSel, localInput, remoteInput, iconBtn('trash', '删除', () => row.remove(), 'danger')]);
  return row;
}

function addForwardRow(forward) {
  $('#forward-list').append(createForwardRow(forward));
}

function collectForwardsFrom(root) {
  const out = [];
  for (const row of $$('.forward-row', root)) {
    const type = row.children[0].value;
    const localPort = Number(row.children[1].value);
    const remote = row.children[2].value.trim();
    if (!row.children[1].value && !remote) continue;
    out.push({ type, localPort, remote });
  }
  return out;
}

function collectForwards() {
  return collectForwardsFrom($('#forward-list'));
}

function validateForwards(forwards, instanceId = null) {
  const self = instanceId ? instanceById(instanceId) : null;
  const tcpOwners = new Map();
  const udpOwners = new Map();
  for (const other of S?.instances || []) {
    if (other.id === instanceId || !other.enabled) continue;
    const name = other.name || '未命名';
    tcpOwners.set(other.socksPort, `「${name}」的 SOCKS 端口`);
    tcpOwners.set(other.httpPort, `「${name}」的 HTTP 端口`);
    for (const f of other.forwards || []) {
      const owner = `「${name}」的端口转发（${f.type === 'udp' ? 'UDP' : 'TCP'}）`;
      if (f.type === 'udp') udpOwners.set(Number(f.localPort), owner);
      else tcpOwners.set(Number(f.localPort), owner);
    }
  }
  const seen = new Set();
  for (const forward of forwards) {
    if (!Number.isInteger(forward.localPort) || forward.localPort < 1 || forward.localPort > 65535) {
      return `本机端口不合法：${forward.localPort || '空'}`;
    }
    if (!/^[^\s:]+:\d{1,5}$/.test(forward.remote) && !/^\[[^\]]+\]:\d{1,5}$/.test(forward.remote)) {
      return `内网目标需为 IP:端口 或 [IPv6]:端口：${forward.remote || '空'}`;
    }
    const type = forward.type === 'udp' ? 'udp' : 'tcp';
    const key = `${type}:${forward.localPort}`;
    if (seen.has(key)) return `本机端口重复：${type.toUpperCase()} ${forward.localPort}`;
    seen.add(key);
    if (type === 'tcp' && self && (forward.localPort === self.socksPort || forward.localPort === self.httpPort)) {
      const label = forward.localPort === self.socksPort ? 'SOCKS' : 'HTTP';
      return `端口转发 TCP ${forward.localPort} 与本实例的 ${label} 端口冲突`;
    }
    const owner = (type === 'udp' ? udpOwners : tcpOwners).get(forward.localPort);
    if (owner) return `端口转发 ${type.toUpperCase()} ${forward.localPort} 与${owner}冲突`;
  }
  return '';
}

async function saveInstanceFromForm(event) {
  event.preventDefault();
  const id = $('#f-id').value || undefined;
  const forwards = collectForwards();
  const forwardError = validateForwards(forwards, $('#f-id').value || null);
  if (forwardError) return toast('error', forwardError);
  const payload = {
    id,
    name: $('#f-name').value.trim(),
    server: $('#f-server').value.trim(),
    username: $('#f-username').value.trim(),
    protocol: $('#f-protocol').value,
    enabled: $('#f-enabled').checked,
    autoStart: $('#f-autostart').checked,
    extraRoutes: $('#f-extra-routes').value,
    forwards,
    bindInterface: $('#f-bind-interface').value.trim(),
    loginDomain: $('#f-login-domain').value.trim(),
    authType: $('#f-auth-type').value.trim(),
    notes: $('#f-notes').value.trim(),
  };
  const numberField = (sel, key) => {
    const value = $(sel).value.trim();
    if (value) payload[key] = Number(value);
  };
  numberField('#f-server-port', 'serverPort');
  numberField('#f-socks-port', 'socksPort');
  numberField('#f-http-port', 'httpPort');
  numberField('#f-priority', 'priority');
  const password = $('#f-password').value;
  if (password) payload.password = password;
  else if (!id) payload.password = '';
  if ($('#f-totp').value.trim()) payload.totpSecret = $('#f-totp').value.trim();
  if ($('#f-twfid').value.trim()) payload.manualTwfid = $('#f-twfid').value.trim();

  const result = await api('saveInstance', payload);
  $('#instance-dialog').close();
  selectedId = result.id;
  if (activeTab !== 'home') activeTab = 'overview';
  if (!id) {
    toast('success', '已添加，正在连接');
    api('startInstance', result.id).catch(() => {});
  } else {
    toast('success', '已保存');
  }
  render();
}

/* ---------------- misc ---------------- */

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.append(area);
    area.select();
    document.execCommand('copy');
    area.remove();
  }
}

function wireEvents() {
  const presetSel = $('#f-preset');
  presetSel.append(el('option', { value: '', text: '自定义 / 手动填写' }));
  for (const preset of PRESETS) presetSel.append(el('option', { value: preset.id, text: `${preset.name} · ${preset.server}:${preset.port}` }));
  presetSel.addEventListener('change', () => {
    const preset = PRESETS.find((p) => p.id === presetSel.value);
    if (!preset) return;
    $('#f-name').value = preset.name;
    $('#f-server').value = `${preset.server}:${preset.port}`;
    $('#f-username').focus();
  });

  $('#rail-add').addEventListener('click', () => openInstanceDialog(null));
  $('#rail-start-all').addEventListener('click', async () => {
    const results = await api('startAll');
    const failed = Array.isArray(results) ? results.filter((r) => r.error).length : 0;
    toast(failed ? 'error' : 'success', failed ? `${failed} 个网关连接失败，详情见日志` : '已开始连接全部网关');
  });
  $('#rail-stop-all').addEventListener('click', async () => {
    await api('stopAll');
    toast('success', '已断开全部网关');
  });
  $('#more-settings').addEventListener('click', () => {
    if (!S) return;
    moreSettingsOpen = !moreSettingsOpen;
    if (!moreSettingsOpen) activeTab = 'home';
    render();
  });
  $('#proxy-toggle').addEventListener('click', toggleSystemProxy);

  for (const tab of $$('#settings-nav [data-page]')) {
    tab.addEventListener('click', () => {
      activeTab = tab.dataset.page;
      render();
    });
  }
  for (const tab of $$('#tabs [data-tab]')) {
    tab.addEventListener('click', () => {
      activeTab = tab.dataset.tab;
      render();
    });
  }
  for (const btn of $$('[data-close-dialog]')) {
    btn.addEventListener('click', () => document.getElementById(btn.dataset.closeDialog).close());
  }
  $('#f-protocol').addEventListener('change', updateProtocolFields);
  $('#btn-add-forward').addEventListener('click', () => addForwardRow());
  $('#instance-form').addEventListener('submit', saveInstanceFromForm);
  $('#auth-form').addEventListener('submit', (event) => {
    event.preventDefault();
    submitActiveAuth();
  });
  $('#auth-cancel').addEventListener('click', () => cancelActiveAuth());
  $('#auth-dialog').addEventListener('cancel', (event) => {
    event.preventDefault();
    cancelActiveAuth();
  });
  $('#btn-delete-instance').addEventListener('click', async () => {
    const id = $('#f-id').value;
    const inst = instanceById(id);
    if (!inst) return;
    if (!window.confirm(`确定删除网关「${inst.name}」？`)) return;
    await api('deleteInstance', id);
    $('#instance-dialog').close();
    selectedId = S.instances[0]?.id || null;
    toast('success', '已删除');
    render();
  });
}

wireEvents();
boot().catch((err) => {
  document.body.textContent = `启动失败：${cleanError(err)}`;
});
