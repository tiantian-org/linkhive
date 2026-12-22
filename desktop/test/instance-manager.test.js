'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { InstanceManager, shouldAutoRetry, retryDelayMs } = require('../src/main/instance-manager');

function tempManager() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpnhub-im-'));
  const instances = [{ id: 'a', name: '测试网关', enabled: true, protocol: 'easyconnect', socksPort: 1080, httpPort: 8888, forwards: [] }];
  const config = {
    instances,
    findInstance: (id) => instances.find((i) => i.id === id) || null,
    getSecret: () => '',
  };
  const manager = new InstanceManager({ dataDir: dir, binaryPath: 'missing', config, getSettings: () => ({}) });
  return manager;
}

test('transient failures retry while auth and config failures need the user', () => {
  assert.strictEqual(shouldAutoRetry(new Error('请求超时（40 秒）')), true);
  assert.strictEqual(shouldAutoRetry(Object.assign(new Error('网关返回 HTTP 502'), { code: 'LOGIN_AUTH' })), true);
  assert.strictEqual(shouldAutoRetry(Object.assign(new Error('pw'), { code: 'PASSWORD_FAILED' })), false);
  assert.strictEqual(shouldAutoRetry(Object.assign(new Error('cancel'), { code: 'AUTH_CANCELLED' })), false);
  assert.strictEqual(shouldAutoRetry(Object.assign(new Error('timeout'), { code: 'AUTH_TIMEOUT' })), false);
  assert.strictEqual(shouldAutoRetry(Object.assign(new Error('port'), { code: 'PORT_CONFLICT' })), false);
  assert.strictEqual(shouldAutoRetry(Object.assign(new Error('otp'), { code: 'TOTP_REQUIRED' })), false);
  assert.strictEqual(shouldAutoRetry(Object.assign(new Error('hid'), { code: 'HID_FAILED' })), false);
  assert.strictEqual(shouldAutoRetry(null), false);
});

test('retry delay grows exponentially and is capped', () => {
  assert.strictEqual(retryDelayMs(0), 5000);
  assert.strictEqual(retryDelayMs(1), 10000);
  assert.strictEqual(retryDelayMs(2), 20000);
  assert.strictEqual(retryDelayMs(3), 40000);
  assert.strictEqual(retryDelayMs(4), 60000);
  assert.strictEqual(retryDelayMs(50), 60000);
});

test('retry scheduling backs off, can be cancelled, and resumes on demand', async () => {
  const manager = tempManager();
  const inst = manager.config.findInstance('a');
  manager.desiredRunning.add('a');
  manager.runtimeOf('a').status = 'error';
  manager.scheduleRestart(inst);
  assert.strictEqual(manager.retryTimers.size, 1);
  assert.ok(manager.runtimeOf('a').nextRetryAt > Date.now());
  assert.strictEqual(manager.runtimeOf('a').restarts, 1);
  manager.scheduleRestart(inst);
  assert.strictEqual(manager.retryTimers.size, 1);
  assert.strictEqual(manager.runtimeOf('a').restarts, 2);
  manager.clearRetry('a');
  assert.strictEqual(manager.retryTimers.size, 0);
  assert.strictEqual(manager.runtimeOf('a').nextRetryAt, null);

  let started = 0;
  manager.start = async () => { started += 1; };
  const triggered = manager.retryNow('测试恢复');
  assert.strictEqual(triggered, true);
  assert.strictEqual(started, 1);
  assert.strictEqual(manager.runtimeOf('a').restarts, 0);
  manager.desiredRunning.delete('a');
});

test('log tail redacts session tokens', () => {
  const manager = tempManager();
  manager.runtimeOf('a').logs = ['[stderr] Server session ID: deadbeefdeadbeefdeadbeefdeadbeef TWFID: cafebabecafebabe'];
  const tail = manager.getLogTail('a');
  assert.ok(!tail.includes('deadbeefdeadbeefdeadbeefdeadbeef'));
  assert.ok(!tail.includes('cafebabecafebabe'));
});
