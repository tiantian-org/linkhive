'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { buildDiagnostics, redactSensitive } = require('../src/main/diagnostics');

const state = {
  appVersion: '0.1.0',
  binaryVersion: '1.3.1',
  dataDir: 'C:\\Users\\alice\\AppData\\Roaming\\VPN Hub',
  instances: [{
    id: 'a', name: '测试网关', server: '1.2.3.4', serverPort: 443, protocol: 'easyconnect',
    username: 'tester', socksPort: 1080, httpPort: 8888, priority: 50, extraRoutes: [], forwards: [],
  }],
  runtime: {
    a: { status: 'running', lastAuth: 'password+hid', hasSession: true, pid: 123, error: '', resources: { ranges: 4, domains: 0, fetchedAt: '2026-11-26T01:00:00Z' } },
  },
  settings: {
    autoSystemProxy: true, protectProxy: true, restoreOnExit: true, launchAtLogin: true,
    autoConnect: true, closeToTray: true, debugLogs: false, bindInterface: '', extraDirect: [], pacPort: 18091,
  },
  deviceProfile: { present: true, source: 'official-client-log', updatedAt: '2026-11-26T00:00:00Z' },
  proxy: { autoConfigUrl: 'http://127.0.0.1:18091/routes.pac', ours: true, backupExists: true, proxyServer: '127.0.0.1:7897' },
  pac: { port: 18091, rules: { ranges: 4, domains: 0, manualIp: 0, manualDomain: 0 }, bytes: 1024, overlaps: [] },
  adapters: ['Sangfor VNIC 10.0.0.2/32'],
};

const logs = {
  a: 'password=hunter2 TWFID=0123456789abcdef hid=abcdef0123456789abcdef0123456789 mac 00:11:22:33:44:55 pNote=abcdef|00:11:22:33:44:55|aGVsbG8= 登录成功',
};
const secrets = ['hunter2', '0123456789abcdef'];

test('diagnostics bundle is structured and redacted', () => {
  const bundle = buildDiagnostics({
    state, logs, secrets, hint: 'GitLab 打不开',
    env: { homeDir: 'C:\\Users\\alice', platform: 'win32', release: '10', arch: 'x64', electron: '38', isPackaged: true },
  });
  assert.match(bundle.fullText, /VPN Hub 诊断包/);
  assert.match(bundle.fullText, /GitLab 打不开/);
  assert.match(bundle.fullText, /测试网关/);
  assert.match(bundle.fullText, /最近日志/);
  assert.match(bundle.fullText, /<用户目录>/);
  assert.ok(!bundle.fullText.includes('hunter2'));
  assert.ok(!bundle.fullText.includes('0123456789abcdef'));
  assert.ok(!bundle.fullText.includes('abcdef0123456789abcdef0123456789'));
  assert.ok(!bundle.fullText.includes('00:11:22:33:44:55'));
  assert.ok(!bundle.fullText.includes('aGVsbG8='));
  assert.ok(!bundle.fullText.includes('alice'));
  assert.strictEqual(bundle.filename.startsWith('vpn-hub-diag-'), true);
});

test('redactSensitive keeps helpful text intact', () => {
  const out = redactSensitive('password auth success, 登录成功，连接 10.40.10.20 失败', { secrets: [] });
  assert.match(out, /password auth success/);
  assert.match(out, /10\.40\.10\.20/);
});

test('redactSensitive masks session tokens and cookies', () => {
  const raw = 'Update TWFID: 89abcdef01234567 Server session ID: 0a1b2c3d4e5f60718293a4b5c6d7e8f9 cookie: abcdef123456 token=abcdef0123456789 登录成功';
  const out = redactSensitive(raw, { secrets: [] });
  assert.ok(!out.includes('89abcdef01234567'));
  assert.ok(!out.includes('0a1b2c3d4e5f60718293a4b5c6d7e8f9'));
  assert.ok(!out.includes('abcdef123456'));
  assert.ok(!out.includes('abcdef0123456789'));
  assert.match(out, /登录成功/);
});

test('runtime log redaction covers server session IDs and TWFID updates', () => {
  const { redactText } = require('../src/main/util');
  const raw = 'TWFID: cafebabecafebabe Server session ID: deadbeefdeadbeefdeadbeefdeadbeef';
  const out = redactText(raw, []);
  assert.ok(!out.includes('cafebabecafebabe'));
  assert.ok(!out.includes('deadbeefdeadbeefdeadbeefdeadbeef'));
  assert.match(out, /TWFID: \*\*\*/);
});