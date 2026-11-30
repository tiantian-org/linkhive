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
    return {
      autoConfigUrl: current.AutoConfigURL || '',
      proxyEnable: current.ProxyEnable,
      proxyServer: current.ProxyServer || '',
      ours: Boolean(current.AutoConfigURL && backup && (backup.oursHistory || []).some((u) => u === current.AutoConfigURL)),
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
    await regSet('AutoConfigURL', url);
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
    await regSet('AutoConfigURL', url);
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
    };
  }
}

module.exports = { SysProxy, readCurrent, regQuery, REG_PATH };
