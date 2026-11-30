'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const HID_RE = /pTypeInfo=GETHARDID[^\r\n]*?pNote=([0-9a-fA-F]{16,64})\|([0-9A-Fa-f:.-]{11,17})\|([A-Za-z0-9+/=]{8,128})/;
const RC4_KEY = Buffer.from('hardidrc4key', 'ascii');

function md5Upper(input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(input, 'latin1');
  return crypto.createHash('md5').update(data).digest('hex').toUpperCase();
}

function rc4(key, data) {
  const s = Array.from({ length: 256 }, (_, i) => i);
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % key.length]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
  }
  const out = Buffer.alloc(data.length);
  let i = 0;
  j = 0;
  for (let p = 0; p < data.length; p++) {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
    out[p] = data[p] ^ s[(s[i] + s[j]) & 0xff];
  }
  return out;
}

function xmlTag(xml, name) {
  const match = new RegExp(`<${name}>\\s*([0-9A-Fa-f]+)\\s*</${name}>`).exec(xml || '');
  return match ? match[1] : '';
}

function hardidXmlCandidates() {
  const candidates = [];
  if (process.env.ProgramData) candidates.push(path.join(process.env.ProgramData, 'Sangfor', 'SSL', 'hardid.xml'));
  if (process.env.ALLUSERSPROFILE) candidates.push(path.join(process.env.ALLUSERSPROFILE, 'Sangfor', 'SSL', 'hardid.xml'));
  if (process.env.APPDATA) candidates.push(path.join(process.env.APPDATA, 'Sangfor', 'SSL', 'hardid.xml'));
  return [...new Set(candidates)];
}

function readCachedHardid(files = hardidXmlCandidates()) {
  for (const file of files) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
    const encrypted = xmlTag(text, 'HardID_V2');
    const expectedHash = xmlTag(text, 'Hash_V2');
    if (!/^[0-9A-Fa-f]{64}$/.test(encrypted) || !/^[0-9A-Fa-f]{32}$/.test(expectedHash)) continue;
    const hid = rc4(RC4_KEY, Buffer.from(encrypted, 'hex')).toString('latin1');
    if (!/^[0-9A-Fa-f]{16,64}$/.test(hid)) continue;
    if (md5Upper(hid) !== expectedHash.toUpperCase()) continue;
    return { hid, sourceFile: path.basename(file) };
  }
  return null;
}

function readTail(file, maxBytes = 4 * 1024 * 1024) {
  const stat = fs.statSync(file);
  const start = Math.max(0, stat.size - maxBytes);
  const fd = fs.openSync(file, 'r');
  const buf = Buffer.alloc(stat.size - start);
  fs.readSync(fd, buf, 0, buf.length, start);
  fs.closeSync(fd);
  return buf.toString('utf8');
}

function logCandidates() {
  const roots = [];
  if (process.env.APPDATA) roots.push(path.join(process.env.APPDATA, 'Sangfor', 'SSL', 'Log'));
  if (process.env.ProgramData) roots.push(path.join(process.env.ProgramData, 'Sangfor', 'SSL', 'Log'));
  const files = [];
  for (const root of roots) {
    let entries = [];
    try { entries = fs.readdirSync(root); } catch { continue; }
    for (const name of entries) {
      if (!/\.(log|exebak\.log)$/i.test(name)) continue;
      if (!/SangforCSClient|EasyConnect/i.test(name)) continue;
      files.push(path.join(root, name));
    }
  }
  return files.sort((a, b) => {
    try { return fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs; } catch { return 0; }
  });
}

function decodeHost(base64Host) {
  try {
    const decoded = Buffer.from(base64Host, 'base64').toString('utf8');
    if (/^[\x20-\x7e]{1,64}$/.test(decoded)) return decoded;
  } catch { /* ignore */ }
  return '';
}

function extractFromLogs() {
  for (const file of logCandidates()) {
    let text;
    try { text = readTail(file); } catch { continue; }
    let match = null;
    let idx = text.lastIndexOf('pTypeInfo=GETHARDID');
    while (idx !== -1) {
      const line = text.slice(idx, idx + 600);
      match = HID_RE.exec(line);
      if (match) break;
      idx = text.lastIndexOf('pTypeInfo=GETHARDID', idx - 1);
    }
    if (!match) continue;
    return {
      hid: match[1],
      mac: match[2],
      host: match[3],
      decodedHost: decodeHost(match[3]),
      source: 'official-client-log',
      sourceFile: path.basename(file),
    };
  }
  return null;
}

function powerShell(script, timeout = 5000) {
  if (process.platform !== 'win32') return '';
  const exe = process.env.SystemRoot
    ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    : 'powershell.exe';
  try {
    return execFileSync(exe, ['-NoProfile', '-NonInteractive', '-Command', script], {
      timeout,
      windowsHide: true,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return '';
  }
}

function readDiskSerial() {
  const out = powerShell(
    "$d=Get-CimInstance Win32_DiskDrive | Sort-Object Index | Where-Object { $_.SerialNumber } | Select-Object -First 1; if($d){$d.SerialNumber}",
  );
  return out.replace(/[\r\n]+/g, '').trim();
}

function readVolumeId() {
  const serial = powerShell(
    'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Sort-Object DeviceID | Where-Object { $_.VolumeSerialNumber } | Select-Object -First 1 -ExpandProperty VolumeSerialNumber',
  );
  return formatVolumeSerial(serial);
}

// 与官方一致：GetVolumeInformationA 的 DWORD 按 2/0/1/3 字节序、混合大小写格式化
function formatVolumeSerial(serialHex) {
  if (!/^[0-9A-Fa-f]{8}$/.test(serialHex || '')) return '';
  const dw = parseInt(serialHex, 16) >>> 0;
  const bytes = [dw & 0xff, (dw >>> 8) & 0xff, (dw >>> 16) & 0xff, (dw >>> 24) & 0xff];
  const hex = (v) => v.toString(16).padStart(2, '0');
  return hex(bytes[2]) + hex(bytes[0]).toUpperCase() + hex(bytes[1]) + hex(bytes[3]);
}

function normalizeMac(text) {
  const hex = String(text || '').replace(/[^0-9A-Fa-f]/g, '').toUpperCase();
  if (hex.length !== 12 || /^0{12}$/.test(hex)) return null;
  return {
    mac: hex.match(/.{2}/g).join('-').toLowerCase(),
    raw: Buffer.from(hex, 'hex'),
  };
}

function readDefaultRouteMac() {
  const viaRoute = powerShell(
    "$ErrorActionPreference='SilentlyContinue';" +
    "$r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object { [int]$_.RouteMetric + [int]$_.ifMetric } | Select-Object -First 1;" +
    'if($r){$a=Get-NetAdapter -InterfaceIndex $r.ifIndex; if($a -and $a.MacAddress){$a.MacAddress; exit}};' +
    '$c=Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True AND DefaultIPGateway IS NOT NULL" | Sort-Object { [int]$_.IPConnectionMetric } | Select-Object -First 1;' +
    'if($c -and $c.MACAddress){$c.MACAddress}',
  );
  const normalized = normalizeMac(viaRoute);
  if (normalized) return normalized;
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries || []) {
      if (entry.internal || !entry.mac) continue;
      const fallback = normalizeMac(entry.mac);
      if (fallback) return fallback;
    }
  }
  return null;
}

function currentNetInfo() {
  const hostname = os.hostname();
  return {
    macInfo: readDefaultRouteMac(),
    host: Buffer.from(hostname, 'utf8').toString('base64'),
    decodedHost: hostname,
  };
}

function computeHardid(netInfo = {}) {
  const diskSerial = readDiskSerial();
  if (diskSerial) return { hid: md5Upper(diskSerial), source: 'computed-disk' };
  if (netInfo.macInfo) return { hid: md5Upper(netInfo.macInfo.raw), source: 'computed-mac' };
  const volumeId = readVolumeId();
  if (volumeId) return { hid: md5Upper(volumeId), source: 'computed-volume' };
  const hostname = os.hostname();
  if (hostname) return { hid: md5Upper(hostname), source: 'computed-host' };
  return null;
}

function extractHardid() {
  const cached = readCachedHardid();
  const logged = extractFromLogs();
  if (cached) {
    if (logged) {
      return {
        ...logged,
        hid: cached.hid,
        source: 'official-client-cache',
        sourceFile: cached.sourceFile,
        updatedAt: new Date().toISOString(),
      };
    }
    const net = currentNetInfo();
    return {
      hid: cached.hid,
      mac: net.macInfo ? net.macInfo.mac : '',
      host: net.host,
      decodedHost: net.decodedHost,
      source: 'official-client-cache',
      sourceFile: cached.sourceFile,
      updatedAt: new Date().toISOString(),
    };
  }
  if (logged) return { ...logged, updatedAt: new Date().toISOString() };
  const net = currentNetInfo();
  const computed = computeHardid(net);
  if (!computed) return null;
  return {
    hid: computed.hid,
    mac: net.macInfo ? net.macInfo.mac : '',
    host: net.host,
    decodedHost: net.decodedHost,
    source: computed.source,
    sourceFile: '',
    updatedAt: new Date().toISOString(),
  };
}

function parseHardidFile(file) {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  const hid = String(raw.hid || raw.hardid || '').trim();
  const mac = String(raw.mac || raw.macaddress || '').trim();
  const host = String(raw.host || raw.hostname || '').trim();
  if (!/^[0-9a-fA-F]{16,64}$/.test(hid)) throw new Error('文件中 hid 字段不合法');
  if (!/^[0-9A-Fa-f:.-]{11,17}$/.test(mac)) throw new Error('文件中 mac 字段不合法');
  if (!/^[A-Za-z0-9+/=]{8,128}$/.test(host)) throw new Error('文件中 host 字段不合法');
  return {
    hid,
    mac,
    host,
    decodedHost: decodeHost(host),
    source: 'imported-file',
    sourceFile: path.basename(file),
    updatedAt: new Date().toISOString(),
  };
}

module.exports = {
  extractHardid,
  parseHardidFile,
  decodeHost,
  computeHardid,
  currentNetInfo,
  readCachedHardid,
  formatVolumeSerial,
  rc4,
};
