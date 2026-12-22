'use strict';

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { execFile } = require('node:child_process');

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function readJson(file, fallback = null) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeTextAtomic(file, text) {
  ensureDir(path.dirname(file));
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, text, 'utf8');
  fs.renameSync(tmp, file);
}

function writeJsonAtomic(file, value) {
  writeTextAtomic(file, JSON.stringify(value, null, 2));
}

function execFileP(file, args, options = {}) {
  return new Promise((resolve, reject) => {
    execFile(file, args, {
      windowsHide: true,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      ...options,
    }, (err, stdout, stderr) => {
      if (err) {
        err.stdout = stdout;
        err.stderr = stderr;
        reject(err);
      } else {
        resolve({ stdout, stderr });
      }
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isPortFree(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.unref();
    server.once('error', () => resolve(false));
    server.once('listening', () => server.close(() => resolve(true)));
    server.listen(port, host);
  });
}

function isPortListening(port, host = '127.0.0.1', timeoutMs = 800) {
  return new Promise((resolve) => {
    const socket = net.connect({ port, host });
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(value);
    };
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
    socket.setTimeout(timeoutMs, () => finish(false));
  });
}

async function waitForPort(port, host = '127.0.0.1', timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await isPortListening(port, host)) return true;
    await sleep(400);
  }
  return false;
}

function redactSensitive(text, { secrets = [], homeDir = '', mask = '***' } = {}) {
  let out = String(text ?? '');
  for (const secret of secrets ?? []) {
    if (secret && String(secret).length >= 6) out = out.split(String(secret)).join(mask);
  }
  out = out
    .replace(/pNote=\S+/gi, `pNote=${mask}`)
    .replace(/\b(TWFID|twfid)\b(\s*[=:]\s*)["']?[0-9a-fA-F]{8,}["']?/gi, `$1$2${mask}`)
    .replace(/\b(Server session ID|session[_-]?id)\b(\s*[=:]\s*)["']?[0-9A-Za-z._~+/=-]{8,}["']?/gi, `$1$2${mask}`)
    .replace(/\b(hid|hardid)\b(\s*[=:]\s*)["']?[0-9a-fA-F]{16,}["']?/gi, `$1$2${mask}`)
    .replace(/\b([0-9A-F]{2}:){5}[0-9A-F]{2}\b/gi, '**:**:**:**:**:**')
    .replace(/\b(access[_-]?token|refresh[_-]?token|csrf[_-]?token|token)\b(\s*[=:]\s*)["']?[A-Za-z0-9._~+/=-]{8,}["']?/gi, `$1$2${mask}`)
    .replace(/(password|passwd|pwd|cookie|authorization)(["']?\s*[:=]\s*)["']?[^\s"',;}]+/gi, `$1$2${mask}`);
  if (homeDir) out = out.split(homeDir).join('<用户目录>');
  return out;
}

function redactText(text, secrets) {
  return redactSensitive(text, { secrets, mask: '***' });
}

function tailLines(file, count = 200, maxBytes = 512 * 1024) {
  try {
    const stat = fs.statSync(file);
    const start = Math.max(0, stat.size - maxBytes);
    const fd = fs.openSync(file, 'r');
    const buf = Buffer.alloc(stat.size - start);
    fs.readSync(fd, buf, 0, buf.length, start);
    fs.closeSync(fd);
    return buf.toString('utf8').split(/\r?\n/).slice(-count).join('\n');
  } catch {
    return '';
  }
}

function appendRotating(file, text, maxBytes = 2 * 1024 * 1024, keep = 2) {
  try {
    ensureDir(path.dirname(file));
    let stat = null;
    try { stat = fs.statSync(file); } catch { /* missing */ }
    if (stat && stat.size > maxBytes) {
      for (let i = keep - 1; i >= 1; i--) {
        const from = `${file}.${i}`;
        const to = `${file}.${i + 1}`;
        if (fs.existsSync(from)) fs.renameSync(from, to);
      }
      fs.renameSync(file, `${file}.1`);
    }
    fs.appendFileSync(file, text);
  } catch {
    /* logging must never break the app */
  }
}

function shortError(err) {
  if (!err) return '';
  const msg = err.message || String(err);
  return msg.length > 500 ? `${msg.slice(0, 500)}…` : msg;
}

module.exports = {
  ensureDir,
  readJson,
  writeTextAtomic,
  writeJsonAtomic,
  execFileP,
  sleep,
  isPortFree,
  isPortListening,
  waitForPort,
  redactSensitive,
  redactText,
  tailLines,
  appendRotating,
  shortError,
};
