'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { app, BrowserWindow, Tray, Menu, ipcMain, dialog, shell, safeStorage, nativeImage, net, powerMonitor } = require('electron');

const { ConfigStore, validateInstance, normalizeInstance, DEFAULT_SETTINGS } = require('./config');
const { InstanceManager } = require('./instance-manager');
const { PacServer } = require('./pac-server');
const { SysProxy, initialWatchState, watchDecision } = require('./sysproxy');
const { buildRules, generatePac, computeOverlaps, resolveHost, pacRuleCount, parseCidr, normalizeUpstream } = require('./routing');
const { extractHardid, parseHardidFile } = require('./hardid');
const { readJson, shortError, redactText } = require('./util');
const { buildDiagnostics, redactSensitive } = require('./diagnostics');
const { McpServer } = require('./mcp');

const STATUS_TEXT = {
  stopped: '未连接',
  starting: '启动中',
  auth: '登录中',
  running: '已连接',
  stopping: '停止中',
  error: '异常',
};

let mainWindow = null;
let tray = null;
let quitting = false;
let quitReady = false;
let config = null;
let manager = null;
let pacServer = null;
let sysProxy = null;
let lastPac = '';
let lastRules = null;
let lastOverlaps = [];
let rebuildTimer = null;
let stateTimer = null;
let proxyWatchTimer = null;
let proxyWatch = initialWatchState();
let proxyManual = null; // null = follow settings, 'on'/'off' = user override
let trayBalloonShown = false;
let mcp = null;
let resourceRefreshTimer = null;
let refreshRetryTimer = null;
let refreshRetryCount = 0;
let networkPollTimer = null;
let lastOnline = true;
let resourceRefreshing = false;

const RESOURCE_REFRESH_INTERVAL_MS = 15 * 60 * 1000;
const NETWORK_POLL_MS = 20 * 1000;

const pendingAuthCodes = new Map();
let rendererReady = false;

const dataDir = process.env.VPN_HUB_DATA_DIR
  ? path.resolve(process.env.VPN_HUB_DATA_DIR)
  : app.getPath('userData');

function binaryPath() {
  if (app.isPackaged) return path.join(process.resourcesPath, 'bin', 'linkhive.exe');
  return path.join(app.getAppPath(), 'resources', 'bin', 'linkhive.exe');
}

function iconPath() {
  if (app.isPackaged) return path.join(process.resourcesPath, 'icon.png');
  return path.join(app.getAppPath(), 'src', 'renderer', 'assets', 'icon.png');
}

function ownProxyPrefixes() {
  return pacServer && pacServer.port ? [`http://127.0.0.1:${pacServer.port}/`] : [];
}

function parseServerInput(raw, rawPort) {
  let server = String(raw || '').trim();
  let port = Number(rawPort) || 0;
  server = server.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '').split('/')[0].split('?')[0];
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(server);
  if (v6) {
    server = v6[1];
    if (v6[2] && !port) port = Number(v6[2]);
  } else {
    const idx = server.lastIndexOf(':');
    const tail = idx > 0 ? server.slice(idx + 1) : '';
    if (idx > 0 && /^\d{1,5}$/.test(tail)) {
      server = server.slice(0, idx);
      if (!port) port = Number(tail);
    }
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) port = 443;
  return { server: server.trim(), port };
}

function assignAutoPorts(instances, excludeId, desiredSocks, desiredHttp, reserved = []) {
  const used = new Set();
  for (const inst of instances) {
    if (inst.id === excludeId) continue;
    used.add(inst.socksPort);
    used.add(inst.httpPort);
    for (const f of inst.forwards || []) {
      const port = Number(f && f.localPort);
      if (Number.isInteger(port)) used.add(port);
    }
  }
  const blocked = new Set(reserved.map(Number).filter(Number.isInteger));
  const pick = (base, taken) => {
    for (let port = base; port < base + 120; port++) {
      if (!used.has(port) && !taken.has(port) && !blocked.has(port)) return port;
    }
    return base;
  };
  const taken = new Set();
  const socks = desiredSocks && !used.has(desiredSocks) && !blocked.has(desiredSocks) ? desiredSocks : pick(1080, taken);
  taken.add(socks);
  const http = desiredHttp && desiredHttp !== socks && !used.has(desiredHttp) && !blocked.has(desiredHttp) ? desiredHttp : pick(8888, taken);
  return { socks, http };
}

const crypt = {
  encrypt(value) {
    try {
      if (safeStorage.isEncryptionAvailable()) {
        return `v1:${safeStorage.encryptString(String(value)).toString('base64')}`;
      }
    } catch { /* fall through */ }
    return `plain:${Buffer.from(String(value), 'utf8').toString('base64')}`;
  },
  decrypt(stored) {
    if (!stored) return '';
    try {
      if (stored.startsWith('v1:')) return safeStorage.decryptString(Buffer.from(stored.slice(3), 'base64'));
      if (stored.startsWith('plain:')) return Buffer.from(stored.slice(6), 'base64').toString('utf8');
    } catch (err) {
      console.error('[crypt] decrypt failed:', err.message);
    }
    return '';
  },
};

function localSubnets() {
  const out = [];
  const nets = os.networkInterfaces();
  for (const [name, addresses] of Object.entries(nets)) {
    for (const addr of addresses || []) {
      if (addr.family !== 'IPv4' || addr.internal) continue;
      const parsed = parseCidr(addr.cidr || `${addr.address}/32`);
      if (!parsed) continue;
      if (parsed.start >>> 24 === 127) continue;
      out.push({ name, cidr: addr.cidr || `${addr.address}/32`, range: [parsed.start, parsed.end] });
    }
  }
  return out;
}

function vpnLikeAdapters() {
  const keywords = /(vpn|tun|tap|sangfor|深信服|zerotrust|zero trust|anyconnect|easier|wireguard|openvpn)/i;
  return localSubnets().filter((item) => keywords.test(item.name)).map((item) => `${item.name} ${item.cidr}`);
}

function buildResourceLookup() {
  const map = new Map();
  const resources = manager.getResources();
  for (const inst of config.instances) {
    const cached = resources.get(inst.id);
    const ranges = [];
    const domains = [];
    if (cached) {
      for (const [start, end] of cached.ranges || []) ranges.push([start, end]);
      for (const domain of cached.domains || []) domains.push(domain);
    }
    for (const extra of inst.extraRoutes || []) {
      const parsed = parseCidr(extra);
      if (parsed) ranges.push([parsed.start, parsed.end]);
    }
    if (ranges.length || domains.length) map.set(inst.id, { ranges, domains });
  }
  return map;
}

function rebuildPac({ updateProxy = true } = {}) {
  if (!pacServer || !config) return;
  const instances = config.instances.map((inst) => ({
    ...inst,
    __running: manager.runtimeOf(inst.id).status === 'running',
  }));
  const rules = buildRules({
    instances,
    resources: buildResourceLookup(),
    manualRules: config.manualRules,
    localSubnets: localSubnets().map((s) => s.cidr),
    extraDirect: config.settings.extraDirect || [],
    upstream: config.settings.upstreamProxy,
  });
  const count = pacRuleCount(rules);
  if (count.ranges === 0 && count.domains === 0 && count.manualIp === 0 && count.manualDomain === 0 && count.fallback === 'DIRECT') {
    lastPac = 'function FindProxyForURL(url, host) { return "DIRECT"; }\n';
  } else {
    lastPac = generatePac(rules);
  }
  pacServer.setPac(lastPac);
  lastRules = rules;
  lastOverlaps = computeOverlaps(rules);
  if (updateProxy && sysProxy.readBackup()) {
    sysProxy.updateUrl(pacServer.url).catch(() => {});
  }
  sendState();
}

function scheduleRebuild(options) {
  if (rebuildTimer) clearTimeout(rebuildTimer);
  rebuildTimer = setTimeout(() => {
    rebuildTimer = null;
    rebuildPac(options);
  }, 200);
}

async function tryEnableProxy() {
  if (proxyManual === 'off') return;
  if (!config.settings.autoSystemProxy && proxyManual !== 'on') return;
  const running = config.instances.some((inst) => manager.runtimeOf(inst.id).status === 'running');
  if (!running) return;
  const backup = sysProxy.readBackup();
  if (backup) {
    if (backup.ours !== pacServer.url) await sysProxy.updateUrl(pacServer.url);
    return;
  }
  try {
    const result = await sysProxy.enable(pacServer.url);
    if (result.foreign) {
      notifyRenderer('info', `已接管系统代理（原 PAC：${result.previous}），退出时会恢复。`);
    }
  } catch (err) {
    notifyRenderer('error', `设置系统代理失败：${err.message}`);
  }
}

async function restoreProxyIfIdle() {
  if (proxyManual === 'on') return;
  if (config.settings.autoSystemProxy && !sysProxy.readBackup()) return;
  const running = config.instances.some((inst) => manager.runtimeOf(inst.id).status === 'running');
  if (!running && config.settings.autoSystemProxy) {
    try { await sysProxy.restore({ ownPrefixes: ownProxyPrefixes() }); } catch { /* ignore */ }
  }
}

function statusSnapshot() {
  const runtime = manager.allStates();
  const proxy = sysProxy.lastState || { autoConfigUrl: '', ours: false, backupExists: Boolean(sysProxy.readBackup()) };
  const pac = {
    port: pacServer.port,
    url: pacServer.url,
    rules: lastRules ? pacRuleCount(lastRules) : { ranges: 0, domains: 0, manualIp: 0, manualDomain: 0, localDirect: 0 },
    bytes: Buffer.byteLength(lastPac || '', 'utf8'),
    overlaps: lastOverlaps,
  };
  const settings = config.publicState({
    runtime,
    proxy,
    pac,
    adapters: vpnLikeAdapters(),
    binaryVersion: manager.binaryVersion,
    dataDir,
    appVersion: app.getVersion(),
    statusText: STATUS_TEXT,
    mcp: mcp
      ? { ...mcp.info(), enabled: Boolean(config.settings.mcpEnabled) }
      : { enabled: false, running: false, port: 0, url: '', requests: 0, lastError: '', allowWrites: false, tokenTail: '' },
  });
  return settings;
}

async function stateSnapshot() {
  sysProxy.lastState = await sysProxy.state();
  return statusSnapshot();
}

function sendState() {
  if (stateTimer) return;
  stateTimer = setTimeout(async () => {
    stateTimer = null;
    if (!mainWindow || mainWindow.isDestroyed()) return;
    try {
      const state = await stateSnapshot();
      mainWindow.webContents.send('hub:state', state);
      updateTrayMenu(state);
    } catch { /* ignore */ }
  }, 120);
}

function notifyRenderer(level, message) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('hub:toast', { level, message });
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 780,
    minWidth: 960,
    minHeight: 640,
    show: false,
    backgroundColor: '#f4f4f0',
    title: 'VPN Hub - 多 VPN 聚合助手',
    icon: iconPath(),
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });
  mainWindow.setMenuBarVisibility(false);
  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  mainWindow.webContents.on('did-start-loading', () => {
    rendererReady = false;
    for (const item of pendingAuthCodes.values()) item.delivered = false;
  });
  const startHidden = process.argv.includes('--hidden') || (config.settings.startMinimized && config.settings.launchAtLogin && process.argv.includes('--autostart'));
  mainWindow.once('ready-to-show', () => {
    if (!startHidden) mainWindow.show();
  });
  mainWindow.on('close', (event) => {
    if (quitting) return;
    if (config.settings.closeToTray) {
      event.preventDefault();
      mainWindow.hide();
      if (!trayBalloonShown && tray) {
        trayBalloonShown = true;
        try { tray.displayBalloon({ title: 'VPN Hub 仍在后台运行', content: '关闭窗口不会断开连接，可从托盘重新打开。' }); } catch { /* ignore */ }
      }
    }
  });
  mainWindow.on('closed', () => {
    mainWindow = null;
    rendererReady = false;
    cancelAuthChallenges(null, '应用窗口已关闭，请重新打开后重试');
  });
}

function trayStatusLabel(state) {
  const running = Object.values(state.runtime || {}).filter((r) => r.status === 'running').length;
  const errors = Object.values(state.runtime || {}).filter((r) => r.status === 'error').length;
  if (errors) return `${running} 个已连接 · ${errors} 个异常`;
  if (running) return `${running} 个已连接`;
  return '未连接';
}

function updateTrayMenu(state) {
  if (!tray) return;
  const items = [
    { label: `VPN Hub · ${trayStatusLabel(state)}`, enabled: false },
    { type: 'separator' },
  ];
  for (const inst of state.instances) {
    const rt = state.runtime[inst.id] || {};
    const isRunning = rt.status === 'running' || rt.status === 'starting' || rt.status === 'auth';
    items.push({
      label: `${inst.name || '未命名'}（${STATUS_TEXT[rt.status] || '未知'}）`,
      type: 'checkbox',
      checked: isRunning,
      click: async () => {
        try {
          if (isRunning) await manager.stop(inst.id);
          else await manager.start(inst.id);
        } catch (err) {
          notifyRenderer('error', err.message);
        }
      },
    });
  }
  items.push(
    { type: 'separator' },
    { label: '全部启动', click: () => manager.startAll().then(() => scheduleRebuild()) },
    { label: '全部停止', click: () => manager.stopAll().then(() => scheduleRebuild()) },
    { type: 'separator' },
    { label: '打开主界面', click: () => showWindow() },
    { label: '恢复系统代理', click: () => sysProxy.restore({ ownPrefixes: ownProxyPrefixes() }).then(() => { sendState(); notifyRenderer('info', '已恢复系统代理设置'); }) },
    { label: '退出', click: () => { app.quit(); } },
  );
  tray.setContextMenu(Menu.buildFromTemplate(items));
  tray.setToolTip(`VPN Hub · ${trayStatusLabel(state)}`);
}

function showWindow() {
  if (!mainWindow) createWindow();
  if (!mainWindow) return;
  mainWindow.show();
  mainWindow.focus();
}

function dismissAuthChallenge(id) {
  if (!rendererReady || !mainWindow || mainWindow.isDestroyed()) return;
  try {
    mainWindow.webContents.send('hub:auth-challenge-dismiss', { id });
  } catch { /* ignore */ }
}

function deliverAuthChallenges() {
  if (!rendererReady || !mainWindow || mainWindow.isDestroyed()) return;
  for (const item of pendingAuthCodes.values()) {
    if (item.delivered) continue;
    try {
      mainWindow.webContents.send('hub:auth-challenge', item.payload);
      item.delivered = true;
    } catch {
      item.delivered = false;
    }
  }
}

function cancelAuthChallenges(instanceId, message = '已取消动态口令输入') {
  for (const item of [...pendingAuthCodes.values()]) {
    if (instanceId && item.instanceId !== instanceId) continue;
    item.reject(Object.assign(new Error(message), { code: 'AUTH_CANCELLED' }));
  }
}

function promptAuthCode(instance, challenge) {
  return new Promise((resolve, reject) => {
    showWindow();
    if (!mainWindow || mainWindow.isDestroyed()) {
      reject(Object.assign(new Error('应用窗口已关闭，无法输入动态口令'), { code: 'AUTH_CANCELLED' }));
      return;
    }
    const id = crypto.randomUUID();
    const payload = {
      id,
      instanceId: instance.id,
      instanceName: instance.name || instance.server || 'VPN',
      kind: challenge.kind || 'otp',
      message: challenge.message || '请输入动态口令。',
      error: challenge.error || '',
      attempt: challenge.attempt || 1,
      maxAttempts: challenge.maxAttempts || 3,
    };
    const timer = setTimeout(() => {
      pendingAuthCodes.delete(id);
      dismissAuthChallenge(id);
      reject(Object.assign(new Error('动态口令输入超时，请重新连接'), { code: 'AUTH_TIMEOUT' }));
    }, 5 * 60 * 1000);
    pendingAuthCodes.set(id, {
      instanceId: instance.id,
      payload,
      delivered: false,
      resolve: (code) => {
        clearTimeout(timer);
        pendingAuthCodes.delete(id);
        resolve(code);
      },
      reject: (err) => {
        clearTimeout(timer);
        pendingAuthCodes.delete(id);
        dismissAuthChallenge(id);
        reject(err);
      },
    });
    deliverAuthChallenges();
  });
}

async function handleInstanceError(promise) {
  try {
    return await promise;
  } catch (err) {
    notifyRenderer('error', err.message);
    throw err;
  }
}

/* ---------------- AI diagnostics ---------------- */

function collectSecretValues() {
  const values = [];
  for (const inst of config.instances) {
    values.push(
      config.getSecret(inst.id, 'passwordEnc'),
      config.getSecret(inst.id, 'totpSecretEnc'),
      config.getSecret(inst.id, 'twfidEnc'),
      manager.runtimeOf(inst.id).twfid,
    );
  }
  const device = config.getDeviceProfile();
  if (device) values.push(device.hid, device.mac, device.host, device.decodedHost);
  return values.filter(Boolean);
}

async function diagnosticsPayload(hint = '') {
  const state = await stateSnapshot();
  const logs = {};
  for (const inst of config.instances) logs[inst.id] = manager.getLogTail(inst.id, 90);
  return buildDiagnostics({
    state,
    logs,
    secrets: collectSecretValues(),
    hint,
    env: {
      homeDir: os.homedir(),
      isPackaged: app.isPackaged,
      electron: process.versions.electron,
      platform: process.platform,
      release: os.release(),
      arch: process.arch,
    },
  });
}

/* ---------------- MCP debug server ---------------- */

function mcpFindInstance(value) {
  const query = String(value || '').trim();
  if (!query) return null;
  const lower = query.toLowerCase();
  return config.instances.find((inst) => inst.id === query || String(inst.name || '').toLowerCase() === lower) || null;
}

function mcpToolDefs() {
  const tools = [
    {
      name: 'vpn_state',
      title: 'Get VPN state',
      description: 'Current status of every VPN instance, system proxy takeover and PAC summary. Secrets are redacted.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true },
    },
    {
      name: 'vpn_diagnostics',
      title: 'Get diagnostic bundle',
      description: 'Complete redacted diagnostic bundle: state, settings, recent logs and a troubleshooting prompt.',
      inputSchema: {
        type: 'object',
        properties: { hint: { type: 'string', description: 'Optional description of the problem in the user words' } },
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true },
    },
    {
      name: 'vpn_logs',
      title: 'Get recent logs',
      description: 'Recent redacted logs. Omit instance to get logs of all instances.',
      inputSchema: {
        type: 'object',
        properties: {
          instance: { type: 'string', description: 'Instance name or id' },
          lines: { type: 'integer', minimum: 10, maximum: 500, description: 'Number of lines per instance (default 120)' },
        },
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true },
    },
    {
      name: 'vpn_test_route',
      title: 'Test routing',
      description: 'Show which VPN instance (or DIRECT) an IP or domain would use, and why.',
      inputSchema: {
        type: 'object',
        properties: { host: { type: 'string', description: 'IP address or domain' } },
        required: ['host'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true },
    },
    {
      name: 'vpn_pac',
      title: 'Get PAC info',
      description: 'PAC URL, rule counts and overlaps. Set content=true to get the PAC script.',
      inputSchema: {
        type: 'object',
        properties: { content: { type: 'boolean', description: 'Include the PAC script text' } },
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true },
    },
  ];
  if (config.settings.mcpAllowWrites) {
    tools.push(
      {
        name: 'vpn_start',
        title: 'Connect an instance',
        description: 'Start (connect) a VPN instance.',
        inputSchema: {
          type: 'object',
          properties: { instance: { type: 'string', description: 'Instance name or id' } },
          required: ['instance'],
          additionalProperties: false,
        },
        annotations: { readOnlyHint: false },
      },
      {
        name: 'vpn_stop',
        title: 'Disconnect an instance',
        description: 'Stop (disconnect) a VPN instance.',
        inputSchema: {
          type: 'object',
          properties: { instance: { type: 'string', description: 'Instance name or id' } },
          required: ['instance'],
          additionalProperties: false,
        },
        annotations: { readOnlyHint: false },
      },
      {
        name: 'vpn_refresh_resources',
        title: 'Refresh resources',
        description: 'Refresh resource lists of all running instances.',
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
        annotations: { readOnlyHint: false },
      },
    );
  }
  return tools;
}

async function callMcpTool(name, args = {}) {
  if (name === 'vpn_state') {
    const state = await stateSnapshot();
    state.dataDir = redactSensitive(state.dataDir, { homeDir: os.homedir() });
    return state;
  }
  if (name === 'vpn_diagnostics') {
    return (await diagnosticsPayload(args.hint || '')).fullText;
  }
  if (name === 'vpn_logs') {
    const lines = Math.min(500, Math.max(10, Number(args.lines) || 120));
    const logs = {};
    if (args.instance) {
      const inst = mcpFindInstance(args.instance);
      if (!inst) throw new Error(`instance not found: ${args.instance}`);
      logs[inst.name] = manager.getLogTail(inst.id, lines);
    } else {
      for (const inst of config.instances) logs[inst.name] = manager.getLogTail(inst.id, lines);
    }
    return redactSensitive(JSON.stringify(logs, null, 2), { secrets: collectSecretValues(), homeDir: os.homedir() });
  }
  if (name === 'vpn_test_route') {
    const host = String(args.host || '').trim();
    if (!host) throw new Error('host is required');
    if (!lastRules) rebuildPac({ updateProxy: false });
    return resolveHost(host, lastRules);
  }
  if (name === 'vpn_pac') {
    if (args.content) return lastPac;
    return {
      url: pacServer.url,
      port: pacServer.port,
      rules: lastRules ? pacRuleCount(lastRules) : null,
      bytes: Buffer.byteLength(lastPac || '', 'utf8'),
      overlaps: lastOverlaps,
    };
  }
  if (['vpn_start', 'vpn_stop', 'vpn_refresh_resources'].includes(name)) {
    if (!config.settings.mcpAllowWrites) throw new Error('写操作未启用：请在 VPN Hub 设置中允许 Agent 执行连接/断开');
    if (name === 'vpn_refresh_resources') {
      for (const inst of config.instances) {
        if (manager.runtimeOf(inst.id).status !== 'running') continue;
        await manager.refreshResources(inst.id).catch(() => {});
      }
      scheduleRebuild();
      return { ok: true };
    }
    const inst = mcpFindInstance(args.instance);
    if (!inst) throw new Error(`instance not found: ${args.instance}`);
    if (name === 'vpn_start') await manager.start(inst.id);
    else await manager.stop(inst.id);
    if (name === 'vpn_start') await tryEnableProxy();
    scheduleRebuild();
    return { ok: true, instance: inst.name, state: manager.getState(inst.id) };
  }
  throw new Error(`unknown tool: ${name}`);
}

function ensureMcpToken() {
  if (!config.settings.mcpToken) {
    config.updateSettings({ mcpToken: crypto.randomBytes(24).toString('hex') });
  }
  return config.settings.mcpToken;
}

async function applyMcp() {
  if (!mcp) return;
  if (mcp.running) mcp.stop();
  if (!config.settings.mcpEnabled) {
    sendState();
    return;
  }
  ensureMcpToken();
  try {
    await mcp.start(config.settings.mcpPort);
  } catch (err) {
    mcp.lastError = `MCP 启动失败：${err.message}`;
  }
  sendState();
}

function registerIpc() {
  ipcMain.handle('hub:getState', async () => stateSnapshot());

  ipcMain.handle('hub:rendererReady', async () => {
    rendererReady = true;
    deliverAuthChallenges();
    return true;
  });

  ipcMain.handle('hub:submitAuthCode', async (_event, payload) => {
    const item = pendingAuthCodes.get(payload && payload.id);
    if (!item) return { ok: false, error: '该验证请求已失效，请重新连接。' };
    const code = String((payload && payload.code) || '').trim();
    if (!code) return { ok: false, error: '请输入动态口令。' };
    if (code.length > 128) return { ok: false, error: '动态口令过长。' };
    item.resolve(code);
    return { ok: true };
  });

  ipcMain.handle('hub:cancelAuthCode', async (_event, payload) => {
    const item = pendingAuthCodes.get(payload && payload.id);
    if (item) item.reject(Object.assign(new Error('已取消动态口令输入'), { code: 'AUTH_CANCELLED' }));
    return { ok: true };
  });

  ipcMain.handle('hub:saveInstance', async (_event, payload) => {
    if (!payload || typeof payload !== 'object') throw new Error('参数不合法');
    const instanceId = payload.id || null;
    const secretFields = ['password', 'totpSecret', 'manualTwfid'];
    const secrets = {};
    for (const field of secretFields) {
      if (Object.prototype.hasOwnProperty.call(payload, field)) {
        secrets[field] = payload[field];
        delete payload[field];
      }
    }
    if (payload.server !== undefined) {
      const parsed = parseServerInput(payload.server, payload.serverPort);
      payload.server = parsed.server;
      payload.serverPort = parsed.port;
    }
    const numeric = ['socksPort', 'httpPort', 'priority'];
    for (const field of numeric) {
      if (payload[field] === undefined || payload[field] === '') continue;
      const value = Number(payload[field]);
      if (Number.isFinite(value) && (value !== 0 || field === 'priority')) payload[field] = value;
      else delete payload[field];
    }
    if (typeof payload.extraRoutes === 'string') {
      payload.extraRoutes = payload.extraRoutes.split(/\r?\n|,|;|\s+/).map((s) => s.trim()).filter(Boolean);
    }
    if (!instanceId) {
      if (!payload.name || !String(payload.name).trim()) payload.name = payload.server || 'VPN';
      const ports = assignAutoPorts(config.instances, null, payload.socksPort, payload.httpPort, (payload.forwards || []).map((f) => Number(f && f.localPort)));
      payload.socksPort = payload.socksPort || ports.socks;
      payload.httpPort = payload.httpPort || ports.http;
      if (payload.priority === undefined) payload.priority = 50;
    }
    const merged = instanceId ? { ...config.findInstance(instanceId), ...payload } : payload;
    const candidate = normalizeInstance(merged);
    candidate.id = instanceId || candidate.id;
    const others = config.instances.filter((i) => i.id !== candidate.id);
    const { errors } = validateInstance(candidate, others, Boolean(config.getDeviceProfile()));
    if (errors.length) throw new Error(errors.join('；'));
    const saved = config.saveInstance(payload);
    for (const [field, value] of Object.entries(secrets)) {
      const target = field === 'password' ? 'passwordEnc' : field === 'totpSecret' ? 'totpSecretEnc' : 'twfidEnc';
      if (value !== undefined) config.setSecret(saved.id, target, value);
    }
    scheduleRebuild();
    return { id: saved.id };
  });

  ipcMain.handle('hub:deleteInstance', async (_event, id) => {
    cancelAuthChallenges(id);
    await manager.stop(id);
    config.deleteInstance(id);
    try { fs.rmSync(path.join(dataDir, 'resources', `${id}.json`), { force: true }); } catch { /* ignore */ }
    scheduleRebuild();
    return true;
  });

  ipcMain.handle('hub:startInstance', async (_event, id) => {
    const state = await handleInstanceError(manager.start(id));
    await tryEnableProxy();
    scheduleRebuild();
    return state;
  });

  ipcMain.handle('hub:stopInstance', async (_event, id) => {
    cancelAuthChallenges(id);
    await manager.stop(id);
    scheduleRebuild();
    await restoreProxyIfIdle();
    return true;
  });

  ipcMain.handle('hub:restartInstance', async (_event, id) => {
    cancelAuthChallenges(id);
    await manager.restart(id);
    scheduleRebuild();
    return true;
  });

  ipcMain.handle('hub:startAll', async () => {
    const results = await manager.startAll();
    await tryEnableProxy();
    scheduleRebuild();
    return results;
  });

  ipcMain.handle('hub:getInterfaces', async () => localSubnets());

  ipcMain.handle('ai:diagnostics', async (_event, hint) => {
    const payload = await diagnosticsPayload(typeof hint === 'string' ? hint : '');
    return { fullText: payload.fullText, filename: payload.filename };
  });

  ipcMain.handle('ai:saveDiagnostics', async (_event, hint) => {
    const payload = await diagnosticsPayload(typeof hint === 'string' ? hint : '');
    const result = await dialog.showSaveDialog(mainWindow, {
      title: '保存 AI 诊断包',
      defaultPath: payload.filename,
      filters: [{ name: 'Markdown', extensions: ['md'] }],
    });
    if (result.canceled || !result.filePath) return { canceled: true };
    fs.writeFileSync(result.filePath, payload.fullText, 'utf8');
    return { path: result.filePath };
  });

  ipcMain.handle('mcp:getInfo', async () => ({ ...mcp.info(), enabled: Boolean(config.settings.mcpEnabled), port: config.settings.mcpPort }));

  ipcMain.handle('mcp:getToken', async () => ensureMcpToken());

  ipcMain.handle('mcp:setEnabled', async (_event, enabled) => {
    if (enabled) ensureMcpToken();
    config.updateSettings({ mcpEnabled: Boolean(enabled) });
    await applyMcp();
    return { ...mcp.info(), enabled: Boolean(config.settings.mcpEnabled), port: config.settings.mcpPort };
  });

  ipcMain.handle('mcp:setAllowWrites', async (_event, allow) => {
    config.updateSettings({ mcpAllowWrites: Boolean(allow) });
    sendState();
    return { ...mcp.info(), enabled: Boolean(config.settings.mcpEnabled), port: config.settings.mcpPort };
  });

  ipcMain.handle('mcp:setPort', async (_event, port) => {
    const value = Number(port);
    if (!Number.isInteger(value) || value < 1024 || value > 65535) throw new Error('MCP 端口必须是 1024-65535');
    config.updateSettings({ mcpPort: value });
    await applyMcp();
    return { ...mcp.info(), enabled: Boolean(config.settings.mcpEnabled), port: config.settings.mcpPort };
  });

  ipcMain.handle('mcp:rotateToken', async () => {
    config.updateSettings({ mcpToken: crypto.randomBytes(24).toString('hex') });
    sendState();
    return { ...mcp.info(), enabled: Boolean(config.settings.mcpEnabled), port: config.settings.mcpPort };
  });

  ipcMain.handle('hub:stopAll', async () => {
    cancelAuthChallenges(null);
    await manager.stopAll();
    scheduleRebuild();
    await restoreProxyIfIdle();
    return true;
  });

  ipcMain.handle('hub:refreshResources', async (_event, id) => {
    if (id) await manager.refreshResources(id);
    else {
      for (const inst of config.instances) {
        if (manager.runtimeOf(inst.id).status !== 'running') continue;
        try { await manager.refreshResources(inst.id); } catch { /* per-instance errors surface in logs */ }
      }
    }
    scheduleRebuild();
    return true;
  });

  ipcMain.handle('hub:getLogs', async (_event, { id, count }) => manager.getLogTail(id, count || 300));

  ipcMain.handle('hub:testRoute', async (_event, host) => {
    if (!lastRules) rebuildPac({ updateProxy: false });
    return resolveHost(host, lastRules);
  });

  ipcMain.handle('hub:getPacPreview', async () => lastPac);

  ipcMain.handle('hub:extractHardid', async () => {
    const profile = extractHardid();
    if (!profile) {
      throw new Error('未能获取设备特征码：官方客户端缓存/日志不可用，本机计算也失败。请检查 Windows 管理接口是否可用。');
    }
    config.setDeviceProfile(profile);
    sendState();
    return { present: true, updatedAt: profile.updatedAt, source: profile.source, sourceFile: profile.sourceFile };
  });

  ipcMain.handle('hub:importHardid', async () => {
    const result = await dialog.showOpenDialog(mainWindow, {
      title: '选择设备特征码文件（JSON）',
      filters: [{ name: 'JSON', extensions: ['json'] }],
      properties: ['openFile'],
    });
    if (result.canceled || !result.filePaths[0]) return { canceled: true };
    const profile = parseHardidFile(result.filePaths[0]);
    config.setDeviceProfile(profile);
    sendState();
    return { present: true, updatedAt: profile.updatedAt, source: profile.source };
  });

  ipcMain.handle('hub:clearHardid', async () => {
    config.setDeviceProfile(null);
    sendState();
    return true;
  });

  ipcMain.handle('hub:saveSettings', async (_event, patch) => {
    for (const key of Object.keys(patch || {})) {
      if (!(key in DEFAULT_SETTINGS)) delete patch[key];
    }
    if (patch && typeof patch.upstreamProxy === 'string') {
      const raw = patch.upstreamProxy.trim();
      if (raw && !normalizeUpstream(raw)) throw new Error('上游代理格式不正确，填 127.0.0.1:7897 或 7897');
      patch.upstreamProxy = raw;
    }
    config.updateSettings(patch);
    if ('launchAtLogin' in (patch || {})) applyLoginItem();
    if ('autoSystemProxy' in (patch || {})) proxyManual = null;
    if (['mcpEnabled', 'mcpPort', 'mcpAllowWrites'].some((key) => key in (patch || {}))) await applyMcp();
    scheduleRebuild();
    await tryEnableProxy();
    sendState();
    return config.settings;
  });

  ipcMain.handle('hub:saveManualRules', async (_event, rules) => {
    for (const rule of rules || []) {
      if (rule.kind === 'cidr' && !parseCidr(rule.value)) throw new Error(`网段格式不正确：${rule.value}`);
      if (rule.kind === 'domain' && !/^[A-Za-z0-9.-]+$/.test(rule.value)) throw new Error(`域名格式不正确：${rule.value}`);
      if (rule.proxyType && !['http', 'socks5'].includes(rule.proxyType)) throw new Error(`代理协议不正确：${rule.proxyType}`);
    }
    config.saveManualRules(rules);
    scheduleRebuild();
    return config.manualRules;
  });

  ipcMain.handle('hub:setProxyEnabled', async (_event, enabled) => {
    if (enabled) {
      const result = await sysProxy.enable(pacServer.url);
      proxyManual = 'on';
      if (result.foreign) {
        notifyRenderer('info', `已接管系统代理（原 PAC：${result.previous}），退出时会恢复。`);
      }
    } else {
      proxyManual = 'off';
      await sysProxy.restore({ ownPrefixes: ownProxyPrefixes() });
    }
    sendState();
    return stateSnapshot();
  });

  ipcMain.handle('hub:proxyRestore', async () => {
    proxyManual = 'off';
    const result = await sysProxy.restore({ ownPrefixes: ownProxyPrefixes() });
    sendState();
    return result;
  });

  ipcMain.handle('hub:exportProfile', async () => {
    const result = await dialog.showSaveDialog(mainWindow, {
      title: '导出配置包（不含密码）',
      defaultPath: `vpn-hub-profile-${new Date().toISOString().slice(0, 10)}.json`,
      filters: [{ name: 'JSON', extensions: ['json'] }],
    });
    if (result.canceled || !result.filePath) return { canceled: true };
    fs.writeFileSync(result.filePath, JSON.stringify(config.exportProfile(), null, 2));
    return { path: result.filePath };
  });

  ipcMain.handle('hub:importProfile', async () => {
    const result = await dialog.showOpenDialog(mainWindow, {
      title: '导入配置包',
      filters: [{ name: 'JSON', extensions: ['json'] }],
      properties: ['openFile'],
    });
    if (result.canceled || !result.filePaths[0]) return { canceled: true };
    const profile = readJson(result.filePaths[0]);
    const added = config.importProfile(profile);
    scheduleRebuild();
    return { added };
  });

  ipcMain.handle('hub:openLogs', async () => {
    await shell.openPath(path.join(dataDir, 'logs'));
    return true;
  });

  ipcMain.handle('hub:openExternal', async (_event, url) => {
    if (typeof url === 'string' && /^https?:\/\//.test(url)) await shell.openExternal(url);
    return true;
  });

  ipcMain.handle('hub:quit', async () => {
    cancelAuthChallenges(null, '应用正在退出');
    app.quit();
    return true;
  });

  ipcMain.handle('hub:showWindow', async () => {
    showWindow();
    return true;
  });
}

function applyLoginItem() {
  if (!app.isPackaged && !process.env.VPN_HUB_ENABLE_LOGIN_ITEM) return;
  try {
    app.setLoginItemSettings({
      openAtLogin: Boolean(config.settings.launchAtLogin),
      args: ['--hidden', '--autostart'],
    });
  } catch { /* ignore */ }
}

function startProxyWatchdog() {
  if (proxyWatchTimer) clearInterval(proxyWatchTimer);
  proxyWatch = initialWatchState();
  proxyWatchTimer = setInterval(async () => {
    if (quitting) return;
    try {
      const check = await sysProxy.watchdogCheck();
      const decision = watchDecision(proxyWatch, check, { protect: Boolean(config.settings.protectProxy) });
      proxyWatch = decision.state;
      if (decision.action === 'notify-foreign') {
        const why = check.staticProxy && !check.current
          ? `其他程序（如 Clash）改用静态系统代理 ${check.staticProxy}`
          : `系统代理被其他程序改为 ${check.current || '空'}`;
        notifyRenderer('info', `检测到${why}。若已把它填成「上游代理」，请在对方里关闭「系统代理」开关，否则 PAC 分流会被旁路；也可点「重新接管」。`);
        sendState();
      } else if (decision.action === 'pause') {
        notifyRenderer('info', `系统代理设置被反复修改，已暂停自动改回 ${Math.round(decision.cooldownMs / 60000)} 分钟，之后会自动重试。`);
      } else if (decision.action === 'fix') {
        await sysProxy.updateUrl(pacServer.url);
        notifyRenderer('info', '系统代理设置被外部修改，已重新接管。');
        sendState();
      }
    } catch { /* ignore */ }
  }, 15000);
}

async function autoRefreshResources(reason = '') {
  if (!manager || quitting || resourceRefreshing) return;
  resourceRefreshing = true;
  let failed = 0;
  try {
    for (const inst of config.instances) {
      const rt = manager.runtimeOf(inst.id);
      if (rt.status !== 'running' || inst.protocol !== 'easyconnect' || !rt.twfid) continue;
      try {
        await manager.refreshResources(inst.id, { silent: true });
      } catch (err) {
        if (err && err.code === 'SESSION_INVALID') {
          manager.log(inst, '会话已失效，自动重连');
          manager.restart(inst.id).catch(() => {});
        } else {
          failed += 1;
          manager.log(inst, `资源自动刷新失败${reason ? `（${reason}）` : ''}：${shortError(err)}`);
        }
      }
    }
  } finally {
    resourceRefreshing = false;
  }
  if (quitting) return;
  if (!failed) {
    refreshRetryCount = 0;
    if (refreshRetryTimer) {
      clearTimeout(refreshRetryTimer);
      refreshRetryTimer = null;
    }
    return;
  }
  if (refreshRetryCount < 2) {
    refreshRetryCount += 1;
    if (refreshRetryTimer) clearTimeout(refreshRetryTimer);
    refreshRetryTimer = setTimeout(() => {
      refreshRetryTimer = null;
      autoRefreshResources('重试').catch(() => {});
    }, 30000);
  } else {
    refreshRetryCount = 0;
  }
}

function startResourceAutoRefresh() {
  if (resourceRefreshTimer) clearInterval(resourceRefreshTimer);
  resourceRefreshTimer = setInterval(() => {
    if (quitting) return;
    autoRefreshResources('定时').catch(() => {});
  }, RESOURCE_REFRESH_INTERVAL_MS);
}

function onNetworkRestored(reason) {
  if (!manager || quitting) return;
  const retried = manager.retryNow(reason);
  autoRefreshResources(reason).catch(() => {});
  if (retried) sendState();
}

function startNetworkWatch() {
  if (networkPollTimer) clearInterval(networkPollTimer);
  try { lastOnline = net.isOnline(); } catch { lastOnline = true; }
  networkPollTimer = setInterval(() => {
    if (quitting) return;
    let online = true;
    try { online = net.isOnline(); } catch { online = true; }
    if (online && !lastOnline) onNetworkRestored('网络已恢复');
    lastOnline = online;
  }, NETWORK_POLL_MS);
  try {
    powerMonitor.on('resume', () => onNetworkRestored('系统从休眠恢复'));
  } catch { /* ignore */ }
}

function cleanupLeftoverInstances() {
  const marker = path.join(dataDir, 'generated').replace(/'/g, "''");
  const script = [
    "$ErrorActionPreference='SilentlyContinue'",
    "Get-CimInstance Win32_Process -Filter \"Name='linkhive.exe'\" |",
    `Where-Object { $_.CommandLine -like '*${marker}*' } |`,
    'ForEach-Object { Stop-Process -Id $_.ProcessId -Force }',
  ].join(' ');
  const { execFile } = require('node:child_process');
  execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', script], { windowsHide: true }, () => {});
}

process.on('unhandledRejection', (err) => {
  console.error('[unhandled]', err && err.stack ? err.stack : err);
});

function sanitizeExistingLogs() {
  try {
    const logsDir = path.join(dataDir, 'logs');
    if (!fs.existsSync(logsDir)) return;
    const secrets = collectSecretValues();
    for (const name of fs.readdirSync(logsDir)) {
      if (!name.endsWith('.log')) continue;
      const file = path.join(logsDir, name);
      try {
        const text = fs.readFileSync(file, 'utf8');
        const clean = redactText(text, secrets);
        if (clean !== text) {
          fs.writeFileSync(file, clean, 'utf8');
          console.log('[log-sanitize]', name);
        }
      } catch { /* ignore per-file */ }
    }
  } catch { /* ignore */ }
}

async function bootstrap() {
  config = new ConfigStore({ dir: dataDir, crypt });
  config.load();
  cleanupLeftoverInstances();
  if (!config.instances.length && !fs.existsSync(config.file)) {
    config.save();
  }
  pacServer = new PacServer();
  await pacServer.start(config.settings.pacPort);
  console.log('[boot] pac server', pacServer.port);
  sysProxy = new SysProxy(dataDir);
  manager = new InstanceManager({
    dataDir,
    binaryPath: binaryPath(),
    config,
    getSettings: () => config.settings,
    requestAuthCode: (instance, challenge) => promptAuthCode(instance, challenge),
  });
  sanitizeExistingLogs();
  manager.on('state', () => {
    if (quitting) return;
    sendState();
    scheduleRebuild();
    if (config.settings.autoSystemProxy) tryEnableProxy().catch(() => {});
    const anyActive = Object.values(manager.allStates()).some((s) => ['starting', 'auth', 'running', 'stopping'].includes(s.status));
    if (!anyActive) restoreProxyIfIdle().catch(() => {});
  });
  manager.on('resources', () => scheduleRebuild());
  manager.on('log', ({ id, line }) => {
    if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('hub:log', { id, line });
  });
  manager.binaryInfo().catch(() => {});

  const state = await sysProxy.state();
  sysProxy.lastState = state;
  if (state.backupExists && !state.ours) {
    // A foreign PAC owns the setting now; drop the stale backup without overwriting it.
    try { await sysProxy.restore({ ownPrefixes: ownProxyPrefixes() }); } catch { /* ignore */ }
  } else if (state.backupExists) {
    // The last run did not exit cleanly; restore the original settings first.
    try { await sysProxy.restore({ ownPrefixes: ownProxyPrefixes() }); } catch { /* ignore */ }
  } else if (state.autoConfigUrl && /^http:\/\/127\.0\.0\.1:\d+\/routes\.pac/.test(state.autoConfigUrl)) {
    notifyRenderer('info', '检测到上一次运行残留的本地 PAC 设置，接管或退出时会统一处理。');
  }

  mcp = new McpServer({
    name: 'vpn-hub',
    version: app.getVersion(),
    getSecurity: () => ({ token: config.settings.mcpToken, allowWrites: Boolean(config.settings.mcpAllowWrites) }),
    listTools: mcpToolDefs,
    callTool: callMcpTool,
  });

  rebuildPac({ updateProxy: false });
  registerIpc();
  console.log('[boot] ipc ready');
  createTray();
  console.log('[boot] tray ready');
  createWindow();
  console.log('[boot] window created');
  startProxyWatchdog();
  startResourceAutoRefresh();
  startNetworkWatch();
  applyMcp().catch(() => {});

  if (config.settings.autoConnect) {
    setTimeout(() => {
      manager.startAll({ onlyAutoStart: true }).then(() => { tryEnableProxy(); scheduleRebuild(); }).catch(() => {});
    }, 1200);
  }
}

function createTray() {
  try {
    const image = nativeImage.createFromPath(iconPath());
    tray = new Tray(image.isEmpty() ? nativeImage.createEmpty() : image.resize({ width: 16, height: 16 }));
    tray.on('click', () => showWindow());
    tray.on('double-click', () => showWindow());
    updateTrayMenu(statusSnapshot());
  } catch (err) {
    console.error('[tray] failed:', err.message);
  }
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => showWindow());
  app.setAppUserModelId('cn.zhaojiale.vpnhub');
  app.whenReady().then(async () => {
    await bootstrap();
    applyLoginItem();
  });
  app.on('window-all-closed', () => { /* keep running in tray */ });
  app.on('activate', () => showWindow());
  app.on('before-quit', (event) => {
    if (quitReady) return;
    event.preventDefault();
    quitting = true;
    if (proxyWatchTimer) clearInterval(proxyWatchTimer);
    if (resourceRefreshTimer) clearInterval(resourceRefreshTimer);
    if (refreshRetryTimer) clearTimeout(refreshRetryTimer);
    if (networkPollTimer) clearInterval(networkPollTimer);
    cancelAuthChallenges(null, '应用正在退出');
    (async () => {
      try {
        await manager.stopAll({ forQuit: true });
        if (config.settings.restoreOnExit) {
          const result = await sysProxy.restore({ ownPrefixes: ownProxyPrefixes() });
          if (result.skipped) {
            // Another tool owns the proxy now; leave it untouched.
          }
        }
      } catch { /* ignore */ }
      if (mcp) mcp.stop();
      pacServer.stop();
      quitReady = true;
      app.quit();
    })();
  });
}
