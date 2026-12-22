'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileP, readJson, writeJsonAtomic, ensureDir } = require('./util');
const { notifyProxyChanged } = require('./wininet');

const REG_PATH = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
const NAMES = ['AutoConfigURL', 'ProxyEnable', 'ProxyServer', 'ProxyOverride'];

async function regQuery(name) {
  try {
    const { stdout } = await execFileP('reg.exe', ['query', REG_PATH, '/v', name]);
    const line = stdout.split(/\r?\n/).find((l) => l.trim().startsWith(name));
    if (!line) return null;
    const match = /REG_(?:SZ|EXPAND_SZ|DWORD)\s+(.*)$/.exec(line.trim());
    if (!match) return null;
    const raw = match[1].trim();
    if (/^0x[0-9a-f]+$/i.test(raw)) return String(Number.parseInt(raw, 16));
    return raw;
  } catch {
    return null;
  }
}

async function readCurrent() {
  const out = {};
  for (const name of NAMES) out[name] = await regQuery(name);
  return out;
}

async function regSet(name, value, type = 'REG_SZ') {
  await execFileP('reg.exe', ['add', REG_PATH, '/v', name, '/t', type, '/d', String(value), '/f']);
}

async function regDelete(name) {
  try {
    await execFileP('reg.exe', ['delete', REG_PATH, '/v', name, '/f']);
  } catch { /* missing value */ }
}

// Matches what the Windows Proxy page does for "使用设置脚本": AutoConfigURL plus the switch on.
function enablePlan(url, current = {}) {
  const ops = [{ name: 'AutoConfigURL', value: url, type: 'REG_SZ' }];
  if (String(current.ProxyEnable) !== '1') ops.push({ name: 'ProxyEnable', value: '1', type: 'REG_DWORD' });
  return ops;
}

async function applyOps(ops) {
  for (const op of ops) {
    if (op.value === null || op.value === undefined || op.value === '') await regDelete(op.name);
    else await regSet(op.name, op.value, op.type);
  }
}

class SysProxy {
  constructor(dir) {
    this.file = path.join(dir, 'proxy-backup.json');
    ensureDir(dir);
  }

  readBackup() {
    return readJson(this.file);
  }

  async current() {
    return readCurrent();
  }

  async state() {
    const current = await readCurrent();
    const backup = this.readBackup();
    const ours = Boolean(current.AutoConfigURL && backup && (backup.oursHistory || []).some((u) => u === current.AutoConfigURL));
    return {
      autoConfigUrl: current.AutoConfigURL || '',
      proxyEnable: current.ProxyEnable,
      proxyServer: current.ProxyServer || '',
      ours,
      active: ours && String(current.ProxyEnable) === '1',
      backupExists: Boolean(backup),
      original: backup ? backup.original : null,
      protectedUrl: backup ? backup.ours : '',
    };
  }

  async enable(url) {
    const current = await readCurrent();
    let backup = this.readBackup();
    if (!backup) {
      backup = {
        createdAt: new Date().toISOString(),
        original: current,
        ours: url,
        oursHistory: [url],
      };
      writeJsonAtomic(this.file, backup);
    } else {
      backup.ours = url;
      backup.oursHistory = [...new Set([...(backup.oursHistory || []), url])].slice(-20);
      writeJsonAtomic(this.file, backup);
    }
    await applyOps(enablePlan(url, current));
    notifyProxyChanged();
    return {
      previous: current.AutoConfigURL || '',
      foreign: Boolean(current.AutoConfigURL && !current.AutoConfigURL.startsWith('http://127.0.0.1:')),
    };
  }

  async updateUrl(url) {
    const backup = this.readBackup();
    if (!backup) return false;
    backup.ours = url;
    backup.oursHistory = [...new Set([...(backup.oursHistory || []), url])].slice(-20);
    writeJsonAtomic(this.file, backup);
    await applyOps(enablePlan(url, await readCurrent()));
    notifyProxyChanged();
    return true;
  }

  async restore({ ownPrefixes = [] } = {}) {
    const isOwnUrl = (url) => Boolean(url) && ownPrefixes.some((prefix) => url.startsWith(prefix));
    const backup = this.readBackup();
    const current = await readCurrent();
    const currentUrl = current.AutoConfigURL || '';
    if (!backup) {
      if (isOwnUrl(currentUrl)) {
        await regDelete('AutoConfigURL');
        notifyProxyChanged();
        return { restored: true, deleted: true };
      }
      return { restored: false, reason: '没有备份' };
    }
    const isOurs = !currentUrl || (backup.oursHistory || []).includes(currentUrl) || backup.ours === currentUrl || isOwnUrl(currentUrl);
    if (!isOurs) {
      try { fs.unlinkSync(this.file); } catch { /* ignore */ }
      return { restored: false, skipped: true, foreign: currentUrl };
    }
    const original = backup.original || {};
    for (const name of NAMES) {
      const value = original[name];
      const staleOwnPac = name === 'AutoConfigURL' && isOwnUrl(value);
      if (staleOwnPac || value === null || value === undefined || value === '') {
        await regDelete(name);
      } else if (name === 'ProxyEnable') {
        await regSet(name, value, 'REG_DWORD');
      } else {
        await regSet(name, value);
      }
    }
    notifyProxyChanged();
    try { fs.unlinkSync(this.file); } catch { /* ignore */ }
    return { restored: true, original };
  }

  async watchdogCheck() {
    const backup = this.readBackup();
    if (!backup) return { active: false };
    const current = await readCurrent();
    const currentUrl = current.AutoConfigURL || '';
    if (currentUrl === backup.ours) return { active: true, changed: false };
    return {
      active: true,
      changed: true,
      current: currentUrl,
      foreign: Boolean(currentUrl && !(backup.oursHistory || []).includes(currentUrl)),
      ours: backup.ours,
      staticProxy: String(current.ProxyEnable) === '1' ? current.ProxyServer || '' : '',
    };
  }
}

const WATCH_FIX_LIMIT = 5;
const WATCH_WINDOW_MS = 10 * 60 * 1000;
const WATCH_COOLDOWN_BASE_MS = 5 * 60 * 1000;
const WATCH_COOLDOWN_MAX_MS = 30 * 60 * 1000;

function initialWatchState() {
  return { changed: 0, fixes: 0, firstFixAt: 0, foreignNotified: false, pausedUntil: 0, pauseRound: 0 };
}

function watchDecision(state, check, { protect = true, now = Date.now() } = {}) {
  let cur = state || initialWatchState();
  if (!check || !check.active) return { action: 'none', state: initialWatchState() };
  if (cur.pausedUntil) {
    if (now < cur.pausedUntil) return { action: 'none', state: cur };
    if (!check.changed) return { action: 'none', state: initialWatchState() };
    cur = { ...initialWatchState(), pauseRound: cur.pauseRound };
  }
  if (!check.changed) return { action: 'none', state: initialWatchState() };
  cur = { ...cur, changed: (cur.changed || 0) + 1 };
  if ((check.foreign || check.staticProxy) && !cur.foreignNotified) {
    return { action: 'notify-foreign', state: { ...cur, foreignNotified: true } };
  }
  if (!protect || cur.changed < 2) return { action: 'none', state: cur };
  if (cur.fixes >= WATCH_FIX_LIMIT && now - cur.firstFixAt < WATCH_WINDOW_MS) {
    const round = (cur.pauseRound || 0) + 1;
    const cooldown = Math.min(WATCH_COOLDOWN_MAX_MS, WATCH_COOLDOWN_BASE_MS * round);
    return {
      action: 'pause',
      cooldownMs: cooldown,
      state: { ...initialWatchState(), pauseRound: round, pausedUntil: now + cooldown },
    };
  }
  let fixes = cur.fixes || 0;
  let firstFixAt = cur.firstFixAt || 0;
  if (!firstFixAt || now - firstFixAt >= WATCH_WINDOW_MS) {
    fixes = 0;
    firstFixAt = now;
  }
  return { action: 'fix', state: { ...cur, changed: 0, fixes: fixes + 1, firstFixAt } };
}

module.exports = { SysProxy, readCurrent, regQuery, REG_PATH, enablePlan, initialWatchState, watchDecision };
