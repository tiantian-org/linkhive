'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { ConfigStore, validateInstance, defaultInstance, normalizeState } = require('../src/main/config');

function tempStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpnhub-'));
  const crypt = {
    encrypt: (s) => `test:${Buffer.from(s).toString('base64')}`,
    decrypt: (s) => (s && s.startsWith('test:') ? Buffer.from(s.slice(5), 'base64').toString() : ''),
  };
  const store = new ConfigStore({ dir, crypt });
  store.load();
  return { store, dir };
}

test('secrets are encrypted at rest and stripped from public state/export', () => {
  const { store } = tempStore();
  const inst = store.saveInstance({ name: '测试', server: '1.2.3.4', username: 'u', passwordEnc: '' });
  store.setSecret(inst.id, 'passwordEnc', 'p@ss');
  assert.notStrictEqual(store.findInstance(inst.id).passwordEnc, 'p@ss');
  assert.strictEqual(store.getSecret(inst.id, 'passwordEnc'), 'p@ss');
  const pub = store.publicInstance(store.findInstance(inst.id));
  assert.strictEqual(pub.passwordEnc, undefined);
  assert.strictEqual(pub.hasPassword, true);
  const profile = store.exportProfile();
  assert.strictEqual(profile.instances[0].passwordEnc, undefined);
  assert.ok(!JSON.stringify(profile).includes('p@ss'));

  store.updateSettings({ mcpToken: 'local-secret-token' });
  const visible = store.publicState();
  assert.ok(!('mcpToken' in visible.settings));
  assert.ok(!JSON.stringify(visible).includes('local-secret-token'));
});

test('port conflicts are rejected for enabled instances', () => {
  const a = defaultInstance({ name: 'a', server: '1.1.1.1', username: 'u', socksPort: 1080, httpPort: 8888 });
  const b = defaultInstance({ name: 'b', server: '2.2.2.2', username: 'u', socksPort: 1080, httpPort: 8889 });
  const result = validateInstance(b, [a], true);
  assert.ok(result.errors.some((e) => e.includes('1080')));

  b.enabled = false;
  assert.ok(!validateInstance(b, [a], true).errors.some((e) => e.includes('1080')));
});

test('manual rule proxy type is normalized and preserved in profiles', () => {
  const normalized = normalizeState({ manualRules: [
    { kind: 'cidr', value: '172.32.10.1', targetId: 'a', proxyType: 'socks5' },
    { kind: 'cidr', value: '10.0.0.1', targetId: 'a', proxyType: 'invalid' },
  ] });
  assert.deepStrictEqual(normalized.manualRules.map((r) => r.proxyType), ['socks5', 'http']);

  const { store } = tempStore();
  const inst = store.saveInstance({ name: '早诊早治', server: '111.203.193.193', username: 'u', socksPort: 1080, httpPort: 8888 });
  store.saveManualRules([{ kind: 'cidr', value: '172.32.10.1', targetId: inst.id, proxyType: 'socks5' }]);
  const imported = tempStore().store;
  imported.importProfile(store.exportProfile());
  assert.strictEqual(imported.manualRules[0].proxyType, 'socks5');
});

test('invalid server and rates are rejected', () => {
  const bad = defaultInstance({ name: 'x', server: 'https://host/path', username: 'u' });
  assert.ok(validateInstance(bad, [], true).errors.length > 0);
  const badCidr = defaultInstance({ name: 'y', server: '1.2.3.4', username: 'u', extraRoutes: ['300.1.1.0/24'] });
  assert.ok(validateInstance(badCidr, [], true).errors.some((e) => e.includes('补充网段')));
});

test('forward ports cannot collide with proxy or other listeners', () => {
  const a = defaultInstance({
    name: 'a', server: '1.1.1.1', username: 'u', socksPort: 1080, httpPort: 8888,
    forwards: [{ type: 'tcp', localPort: 15432, remote: '10.0.0.1:5432' }],
  });
  const own = defaultInstance({
    name: 'b', server: '2.2.2.2', username: 'u', socksPort: 1081, httpPort: 8889,
    forwards: [{ type: 'tcp', localPort: 8889, remote: '10.0.0.1:80' }],
  });
  assert.ok(validateInstance(own, [a], true).errors.some((e) => e.includes('本实例的 HTTP 端口')));

  const udpOk = defaultInstance({
    name: 'c', server: '3.3.3.3', username: 'u', socksPort: 1082, httpPort: 8890,
    forwards: [{ type: 'udp', localPort: 8890, remote: '10.0.0.1:53' }],
  });
  assert.strictEqual(validateInstance(udpOk, [a], true).errors.length, 0);

  const otherProxy = defaultInstance({
    name: 'd', server: '4.4.4.4', username: 'u', socksPort: 1083, httpPort: 8891,
    forwards: [{ type: 'tcp', localPort: 1080, remote: '10.0.0.1:80' }],
  });
  assert.ok(validateInstance(otherProxy, [a], true).errors.some((e) => e.includes('SOCKS 端口')));

  const proxyVsForward = defaultInstance({
    name: 'e', server: '5.5.5.5', username: 'u', socksPort: 1084, httpPort: 15432, forwards: [],
  });
  assert.ok(validateInstance(proxyVsForward, [a], true).errors.some((e) => e.includes('端口转发')));

  const forwardVsForward = defaultInstance({
    name: 'f', server: '6.6.6.6', username: 'u', socksPort: 1085, httpPort: 8892,
    forwards: [{ type: 'tcp', localPort: 15432, remote: '10.0.0.1:80' }],
  });
  assert.ok(validateInstance(forwardVsForward, [a], true).errors.some((e) => e.includes('端口转发')));

  const duplicate = defaultInstance({
    name: 'g', server: '7.7.7.7', username: 'u', socksPort: 1086, httpPort: 8893,
    forwards: [
      { type: 'tcp', localPort: 20000, remote: '10.0.0.1:80' },
      { type: 'tcp', localPort: 20000, remote: '10.0.0.2:80' },
    ],
  });
  assert.ok(validateInstance(duplicate, [], true).errors.some((e) => e.includes('重复')));
});

test('legacy profile import remaps names and keeps secrets empty', () => {
  const { store } = tempStore();
  const added = store.importProfile({
    kind: 'vpn-hub-profile',
    instances: [{ name: 'a', server: '1.1.1.1', username: 'u', socksPort: 1080, httpPort: 8888 }],
    manualRules: [],
  });
  assert.strictEqual(added, 1);
  const inst = store.instances[0];
  assert.strictEqual(inst.passwordEnc || '', '');
  assert.strictEqual(store.getSecret(inst.id, 'passwordEnc'), '');
});
