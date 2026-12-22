'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const { writeJsonAtomic, readJson, ensureDir } = require('./util');
const { parseCidr } = require('./routing');

const CONFIG_VERSION = 2;

const DEFAULT_SETTINGS = {
  pacPort: 18091,
  upstreamProxy: '',
  autoSystemProxy: true,
  protectProxy: true,
  restoreOnExit: true,
  launchAtLogin: true,
  autoConnect: true,
  startMinimized: true,
  closeToTray: true,
  debugLogs: false,
  bindInterface: '',
  extraDirect: [],
  mcpEnabled: false,
  mcpPort: 18666,
  mcpAllowWrites: false,
  mcpToken: '',
};

function newId() {
  return crypto.randomUUID();
}

function defaultInstance(overrides = {}) {
  return {
    id: newId(),
    name: '',
    enabled: true,
    autoStart: true,
    protocol: 'easyconnect',
    server: '',
    serverPort: 443,
    username: '',
    passwordEnc: '',
    totpSecretEnc: '',
    twfidEnc: '',
    socksPort: 1080,
    httpPort: 8888,
    priority: 50,
    extraRoutes: [],
    forwards: [],
    bindInterface: '',
    loginDomain: 'Radius',
    authType: '',
    clientDataFile: '',
    notes: '',
    ...overrides,
  };
}

function normalizeState(raw) {
  const state = raw && typeof raw === 'object' ? raw : {};
  const settings = { ...DEFAULT_SETTINGS, ...(state.settings || {}) };
  settings.upstreamProxy = typeof settings.upstreamProxy === 'string' ? settings.upstreamProxy.trim() : '';
  const instances = Array.isArray(state.instances)
    ? state.instances.map((item) => normalizeInstance(item))
    : [];
  const manualRules = Array.isArray(state.manualRules)
    ? state.manualRules.filter((r) => r && typeof r.value === 'string' && typeof r.targetId === 'string')
      .map((r) => ({
        id: r.id || newId(),
        kind: r.kind === 'domain' ? 'domain' : 'cidr',
        value: r.value.trim(),
        targetId: r.targetId,
        proxyType: r.proxyType === 'socks5' ? 'socks5' : 'http',
        note: typeof r.note === 'string' ? r.note : '',
      }))
    : [];
  return { version: CONFIG_VERSION, settings, instances, manualRules };
}

function normalizeInstance(raw) {
  const base = defaultInstance();
  const inst = { ...base, ...(raw || {}) };
  inst.id = typeof inst.id === 'string' && inst.id ? inst.id : newId();
  inst.name = typeof inst.name === 'string' ? inst.name.trim().slice(0, 40) : '';
  inst.enabled = Boolean(inst.enabled);
  inst.autoStart = Boolean(inst.autoStart);
  inst.protocol = inst.protocol === 'atrust' ? 'atrust' : 'easyconnect';
  inst.server = typeof inst.server === 'string' ? inst.server.trim() : '';
  inst.serverPort = Number.isInteger(Number(inst.serverPort)) ? Number(inst.serverPort) : 443;
  inst.username = typeof inst.username === 'string' ? inst.username.trim() : '';
  inst.socksPort = Number.isInteger(Number(inst.socksPort)) ? Number(inst.socksPort) : 1080;
  inst.httpPort = Number.isInteger(Number(inst.httpPort)) ? Number(inst.httpPort) : 8888;
  inst.priority = Number.isInteger(Number(inst.priority)) ? Math.min(100, Math.max(0, Number(inst.priority))) : 50;
  inst.extraRoutes = Array.isArray(inst.extraRoutes) ? inst.extraRoutes.filter((v) => typeof v === 'string') : [];
  inst.forwards = Array.isArray(inst.forwards)
    ? inst.forwards.filter((f) => f && Number.isInteger(Number(f.localPort)) && typeof f.remote === 'string')
      .map((f) => ({
        type: f.type === 'udp' ? 'udp' : 'tcp',
        localPort: Number(f.localPort),
        remote: f.remote.trim(),
      }))
    : [];
  inst.bindInterface = typeof inst.bindInterface === 'string' ? inst.bindInterface : '';
  inst.loginDomain = typeof inst.loginDomain === 'string' ? inst.loginDomain : 'Radius';
  inst.authType = typeof inst.authType === 'string' ? inst.authType : '';
  inst.clientDataFile = typeof inst.clientDataFile === 'string' ? inst.clientDataFile : '';
  inst.notes = typeof inst.notes === 'string' ? inst.notes.slice(0, 500) : '';
  return inst;
}

function forwardProto(forward) {
  return forward && forward.type === 'udp' ? 'udp' : 'tcp';
}

function protoLabel(proto) {
  return proto === 'udp' ? 'UDP' : 'TCP';
}

function validateInstance(inst, allInstances = [], deviceProfilePresent = false) {
  const errors = [];
  const warnings = [];
  if (!inst.name) errors.push('名称不能为空');
  if (!inst.server) errors.push('服务器地址不能为空');
  else if (/[:/]/.test(inst.server)) errors.push('服务器只填主机名或 IP，端口请单独填写');
  if (!Number.isInteger(inst.serverPort) || inst.serverPort < 1 || inst.serverPort > 65535) {
    errors.push('服务器端口必须是 1-65535');
  }
  if (inst.protocol === 'easyconnect' && !inst.username && !inst.twfidEnc) errors.push('EasyConnect 需要用户名');
  for (const field of ['socksPort', 'httpPort']) {
    const port = inst[field];
    if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push(`${field === 'socksPort' ? 'SOCKS' : 'HTTP'} 端口不合法`);
  }
  if (inst.socksPort === inst.httpPort) errors.push('SOCKS 端口和 HTTP 端口不能相同');
  const tcpOwners = new Map();
  const udpOwners = new Map();
  for (const other of allInstances) {
    if (!other || !other.enabled || other.id === inst.id) continue;
    const otherName = other.name || '未命名';
    tcpOwners.set(other.socksPort, `「${otherName}」的 SOCKS 端口`);
    tcpOwners.set(other.httpPort, `「${otherName}」的 HTTP 端口`);
    for (const f of other.forwards || []) {
      const owner = `「${otherName}」的端口转发（${protoLabel(forwardProto(f))}）`;
      if (forwardProto(f) === 'udp') udpOwners.set(Number(f.localPort), owner);
      else tcpOwners.set(Number(f.localPort), owner);
    }
  }
  const ownProxy = new Map();
  if (Number.isInteger(inst.socksPort)) ownProxy.set(inst.socksPort, 'SOCKS 端口');
  if (Number.isInteger(inst.httpPort)) ownProxy.set(inst.httpPort, 'HTTP 端口');
  const seenForward = new Set();
  for (const forward of inst.forwards || []) {
    const port = Number(forward.localPort);
    const proto = forwardProto(forward);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      errors.push(`端口转发 ${forward.localPort} 不合法`);
    } else {
      const key = `${proto}:${port}`;
      if (seenForward.has(key)) {
        errors.push(`端口转发重复：${protoLabel(proto)} ${port}`);
      } else {
        seenForward.add(key);
        if (proto === 'tcp' && ownProxy.has(port)) {
          errors.push(`端口转发 TCP ${port} 与本实例的 ${ownProxy.get(port)}冲突`);
        } else if (inst.enabled) {
          const owner = (proto === 'udp' ? udpOwners : tcpOwners).get(port);
          if (owner) errors.push(`端口转发 ${protoLabel(proto)} ${port} 与${owner}冲突`);
        }
      }
    }
    if (!/^[^\s:]+:\d{1,5}$/.test(forward.remote) && !/^\[[^\]]+\]:\d{1,5}$/.test(forward.remote)) {
      errors.push(`端口转发目标需为 host:port：${forward.remote}`);
    }
  }
  for (const field of ['socksPort', 'httpPort']) {
    const owner = tcpOwners.get(inst[field]);
    if (owner && inst.enabled) errors.push(`端口 ${inst[field]} 与${owner}冲突`);
  }
  for (const cidr of inst.extraRoutes) {
    if (!parseCidr(cidr)) errors.push(`补充网段格式不正确：${cidr}`);
  }
  if (inst.protocol === 'easyconnect' && !deviceProfilePresent) {
    warnings.push('尚未配置设备特征码：若网关要求 HID 认证，连接时会自动读取官方客户端或按官方算法本机计算。');
  }
  return { errors, warnings };
}

class ConfigStore {
  constructor({ dir, crypt }) {
    this.dir = dir;
    this.file = path.join(dir, 'config.json');
    this.crypt = crypt || {
      encrypt: (s) => `plain:${Buffer.from(String(s), 'utf8').toString('base64')}`,
      decrypt: (s) => {
        if (!s) return '';
        if (s.startsWith('plain:')) return Buffer.from(s.slice(6), 'base64').toString('utf8');
        return '';
      },
    };
    this.state = normalizeState(null);
  }

  load() {
    ensureDir(this.dir);
    const raw = readJson(this.file);
    this.state = normalizeState(raw);
    return this.state;
  }

  save() {
    writeJsonAtomic(this.file, this.state);
  }

  get settings() {
    return this.state.settings;
  }

  get instances() {
    return this.state.instances;
  }

  findInstance(id) {
    return this.state.instances.find((i) => i.id === id) || null;
  }

  get manualRules() {
    return this.state.manualRules;
  }

  saveInstance(payload) {
    const existing = payload.id ? this.findInstance(payload.id) : null;
    const merged = existing ? { ...existing, ...payload } : defaultInstance(payload);
    merged.id = existing ? existing.id : newId();
    if (!merged.clientDataFile) merged.clientDataFile = path.join(this.dir, 'atrust', `${merged.id}.json`);
    if (existing) {
      Object.assign(existing, merged);
    } else {
      this.state.instances.push(merged);
    }
    this.save();
    return existing || merged;
  }

  deleteInstance(id) {
    this.state.instances = this.state.instances.filter((i) => i.id !== id);
    this.state.manualRules = this.state.manualRules.filter((r) => r.targetId !== id);
    this.save();
  }

  setSecret(instanceId, field, value) {
    const inst = this.findInstance(instanceId);
    if (!inst) throw new Error('实例不存在');
    inst[field] = value ? this.crypt.encrypt(value) : '';
    this.save();
  }

  getSecret(instanceId, field) {
    const inst = this.findInstance(instanceId);
    if (!inst) return '';
    return this.crypt.decrypt(inst[field] || '');
  }

  setDeviceProfile(profile) {
    this.state.settings.deviceProfile = profile
      ? {
        enc: this.crypt.encrypt(JSON.stringify(profile)),
        updatedAt: new Date().toISOString(),
        source: profile.source || 'unknown',
      }
      : null;
    this.save();
  }

  getDeviceProfile() {
    const stored = this.state.settings.deviceProfile;
    if (!stored || !stored.enc) return null;
    try {
      const parsed = JSON.parse(this.crypt.decrypt(stored.enc));
      if (!parsed || !parsed.hid) return null;
      return { ...parsed, updatedAt: stored.updatedAt, source: stored.source };
    } catch {
      return null;
    }
  }

  updateSettings(patch) {
    const allowed = new Set(Object.keys(DEFAULT_SETTINGS));
    for (const [key, value] of Object.entries(patch || {})) {
      if (!allowed.has(key)) continue;
      this.state.settings[key] = value;
    }
    this.save();
    return this.state.settings;
  }

  saveManualRules(rules) {
    this.state.manualRules = normalizeState({ manualRules: rules }).manualRules;
    this.save();
    return this.state.manualRules;
  }

  publicState(extra = {}) {
    const settings = { ...this.state.settings };
    const profile = settings.deviceProfile;
    delete settings.deviceProfile;
    delete settings.mcpToken;
    return {
      version: this.state.version,
      settings,
      deviceProfile: profile
        ? { present: true, updatedAt: profile.updatedAt, source: profile.source }
        : { present: false },
      instances: this.state.instances.map((inst) => this.publicInstance(inst)),
      manualRules: this.state.manualRules,
      ...extra,
    };
  }

  publicInstance(inst) {
    const { passwordEnc, totpSecretEnc, twfidEnc, ...rest } = inst;
    return {
      ...rest,
      hasPassword: Boolean(passwordEnc),
      hasTotp: Boolean(totpSecretEnc),
      hasManualTwfid: Boolean(twfidEnc),
    };
  }

  exportProfile() {
    return {
      kind: 'vpn-hub-profile',
      version: CONFIG_VERSION,
      exportedAt: new Date().toISOString(),
      instances: this.state.instances.map((inst) => {
        const { passwordEnc, totpSecretEnc, twfidEnc, ...rest } = inst;
        return rest;
      }),
      manualRules: this.state.manualRules.map((rule) => ({
        ...rule,
        targetName: rule.targetId === 'DIRECT' ? 'DIRECT' : (this.findInstance(rule.targetId)?.name || ''),
      })),
      settings: {
        pacPort: this.state.settings.pacPort,
        extraDirect: this.state.settings.extraDirect,
      },
      note: '不含密码、设备特征码和会话；导入后需在本机重新填写密码/提取特征码。',
    };
  }

  importProfile(profile) {
    if (!profile || profile.kind !== 'vpn-hub-profile' || !Array.isArray(profile.instances)) {
      throw new Error('不是有效的配置包文件');
    }
    let added = 0;
    for (const raw of profile.instances) {
      const inst = normalizeInstance(raw);
      inst.id = newId();
      if (inst.clientDataFile) inst.clientDataFile = path.join(this.dir, 'atrust', `${inst.id}.json`);
      if (this.state.instances.some((i) => i.name === inst.name && i.server === inst.server)) continue;
      this.state.instances.push(inst);
      added++;
    }
    if (Array.isArray(profile.manualRules)) {
      const knownNames = new Map(this.state.instances.map((i) => [i.name, i.id]));
      for (const rule of profile.manualRules) {
        if (!rule || typeof rule.value !== 'string') continue;
        const target = rule.targetId === 'DIRECT' ? 'DIRECT' : knownNames.get(rule.targetName || '');
        if (!target) continue;
        this.state.manualRules.push({
          id: newId(), kind: rule.kind === 'domain' ? 'domain' : 'cidr', value: rule.value.trim(), targetId: target,
          proxyType: rule.proxyType === 'socks5' ? 'socks5' : 'http', note: rule.note || '',
        });
      }
    }
    this.save();
    return added;
  }
}

module.exports = {
  CONFIG_VERSION,
  DEFAULT_SETTINGS,
  ConfigStore,
  defaultInstance,
  normalizeState,
  normalizeInstance,
  validateInstance,
  newId,
};
