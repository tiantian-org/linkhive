'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

function findCurl() {
  const system32 = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'curl.exe');
  if (fs.existsSync(system32)) return system32;
  return 'curl.exe';
}

const CURL = findCurl();

function runCurl(args, { input = null, env = process.env, timeoutMs = 40000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(CURL, args, { windowsHide: true, env });
    const out = [];
    const err = [];
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill();
      reject(new Error(`请求超时（${Math.round(timeoutMs / 1000)} 秒）`));
    }, timeoutMs);
    child.stdout.on('data', (d) => out.push(d));
    child.stderr.on('data', (d) => err.push(d));
    child.on('error', (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`无法运行 curl：${e.message}`));
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
    if (input != null) child.stdin.end(input);
    else child.stdin.end();
  });
}

function cleanEnv() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    const lower = key.toLowerCase();
    if (lower === 'http_proxy' || lower === 'https_proxy' || lower === 'all_proxy') delete env[key];
    if (key.startsWith('LINKHIVE_')) delete env[key];
  }
  return env;
}

async function request({ url, method = 'GET', headers = {}, body = null, timeoutMs = 40000 }) {
  const args = ['-k', '-sS', '--max-time', String(Math.ceil(timeoutMs / 1000))];
  if (method === 'POST') {
    args.push('-X', 'POST');
    for (const [key, value] of Object.entries(headers)) args.push('-H', `${key}: ${value}`);
    args.push('--data-binary', '@-');
  } else {
    for (const [key, value] of Object.entries(headers)) args.push('-H', `${key}: ${value}`);
  }
  args.push('-w', '\n__HTTP__%{http_code}', url);
  const result = await runCurl(args, { input: body ?? undefined, env: cleanEnv(), timeoutMs });
  const markerIdx = result.stdout.lastIndexOf('__HTTP__');
  const status = markerIdx >= 0 ? Number.parseInt(result.stdout.slice(markerIdx + 8).trim(), 10) : 0;
  const responseBody = markerIdx >= 0 ? result.stdout.slice(0, markerIdx) : result.stdout;
  if (!status) {
    const hint = (result.stderr || '').trim().slice(0, 200);
    throw new Error(`请求失败（curl exit ${result.code}）${hint ? `：${hint}` : ''}`);
  }
  return { status, body: responseBody };
}

module.exports = { request, runCurl, findCurl };
