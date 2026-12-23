// Contract test for scripts/hub-bridge.js.
//
// The bridge exposes exactly the window.hub surface that the Electron build
// defined in desktop/src/preload.js (37 request methods + 5 event
// subscriptions = 42 keys). That file was removed when Electron retired, so
// the key set is frozen here as the contract fixture. The shared renderer
// (src/renderer/app.js) still depends on every single key.

import test from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const bridgePath = path.join(here, 'hub-bridge.js');

// Frozen contract from desktop/src/preload.js (contextBridge.exposeInMainWorld).
const CONTRACT_METHODS = [
  'getState', 'rendererReady', 'submitAuthCode', 'cancelAuthCode',
  'saveInstance', 'deleteInstance', 'startInstance', 'stopInstance',
  'restartInstance', 'startAll', 'stopAll', 'refreshResources',
  'getLogs', 'testRoute', 'getPacPreview', 'extractHardid',
  'importHardid', 'clearHardid', 'saveSettings', 'saveManualRules',
  'setProxyEnabled', 'proxyRestore', 'aiDiagnostics', 'aiSaveDiagnostics',
  'mcpGetInfo', 'mcpGetToken', 'mcpSetEnabled', 'mcpSetAllowWrites',
  'mcpSetPort', 'mcpRotateToken', 'exportProfile', 'importProfile',
  'getInterfaces', 'openLogs', 'openExternal', 'quit', 'showWindow',
];

const CONTRACT_EVENTS = [
  'onState', 'onLog', 'onToast', 'onAuthChallenge', 'onAuthChallengeDismiss',
];

const CONTRACT_EVENT_NAMES = [
  'hub:state', 'hub:log', 'hub:toast', 'hub:auth-challenge', 'hub:auth-challenge-dismiss',
];

function extractBridgeTable(name) {
  const source = readFileSync(bridgePath, 'utf8');
  const block = source.match(new RegExp(`const ${name} = \\{([\\s\\S]*?)\\n  \\};`));
  assert.ok(block, `${name} not found in hub-bridge.js`);
  const entries = [];
  const pattern = /([A-Za-z0-9_]+):\s*'([^']+)'/g;
  let match = pattern.exec(block[1]);
  while (match) {
    entries.push({ key: match[1], value: match[2] });
    match = pattern.exec(block[1]);
  }
  return entries;
}

function loadBridge(mock) {
  const sandbox = { window: mock, console };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(readFileSync(bridgePath, 'utf8'), sandbox, { filename: bridgePath });
  return sandbox.window.hub;
}

function createMock() {
  const calls = [];
  const subscriptions = [];
  const app = {};
  for (const entry of extractBridgeTable('INVOKE_MAP')) {
    app[entry.value] = (...args) => {
      calls.push({ method: entry.value, args });
      return Promise.resolve({ ok: true, method: entry.value, args });
    };
  }
  const mock = {
    go: { main: { App: app } },
    runtime: {
      EventsOn: (eventName, callback) => {
        subscriptions.push({ eventName, callback });
        return () => {
          const index = subscriptions.findIndex((item) => item.callback === callback);
          if (index >= 0) subscriptions.splice(index, 1);
        };
      },
    },
    calls,
    subscriptions,
  };
  return mock;
}

test('the bridge exposes exactly the frozen preload key set', () => {
  const expected = [...CONTRACT_METHODS, ...CONTRACT_EVENTS].sort();
  assert.strictEqual(expected.length, 42);

  const mock = createMock();
  const hub = loadBridge(mock);
  assert.deepStrictEqual(Object.keys(hub).sort(), expected);
});

test('the bridge method table covers every preload request method', () => {
  const bridgeMethods = extractBridgeTable('INVOKE_MAP').map((entry) => entry.key).sort();
  assert.deepStrictEqual(bridgeMethods, [...CONTRACT_METHODS].sort());
  assert.strictEqual(bridgeMethods.length, 37);
});

test('the bridge event table covers every preload subscription', () => {
  const bridgeEvents = extractBridgeTable('EVENT_MAP').map((entry) => entry.key).sort();
  assert.deepStrictEqual(bridgeEvents, [...CONTRACT_EVENTS].sort());
  assert.strictEqual(bridgeEvents.length, 5);
});

test('arguments are forwarded to the Wails binding unchanged', async () => {
  const mock = createMock();
  const hub = loadBridge(mock);

  await hub.deleteInstance('abc');
  assert.deepStrictEqual(mock.calls[0], { method: 'DeleteInstance', args: ['abc'] });

  mock.calls.length = 0;
  await hub.saveInstance({ id: 'x', name: 'demo' });
  assert.deepStrictEqual(mock.calls[0], { method: 'SaveInstance', args: [{ id: 'x', name: 'demo' }] });

  mock.calls.length = 0;
  await hub.openExternal('https://example.com');
  assert.deepStrictEqual(mock.calls[0], { method: 'OpenExternal', args: ['https://example.com'] });
});

test('getLogs forwards a single { id, count } object', async () => {
  const mock = createMock();
  const hub = loadBridge(mock);

  await hub.getLogs('abc', 200);
  assert.strictEqual(mock.calls.length, 1);
  assert.strictEqual(mock.calls[0].method, 'GetLogs');
  assert.strictEqual(mock.calls[0].args.length, 1);
  // The object is created inside the vm sandbox, so compare the fields.
  assert.strictEqual(mock.calls[0].args[0].id, 'abc');
  assert.strictEqual(mock.calls[0].args[0].count, 200);
});

test('a rejected binding rejects the bridge promise', async () => {
  const mock = createMock();
  mock.go.main.App.SaveInstance = () => Promise.reject(new Error('参数不合法'));
  const hub = loadBridge(mock);

  await assert.rejects(() => hub.saveInstance({}), /参数不合法/);
});

test('a business result resolves instead of rejecting', async () => {
  const mock = createMock();
  mock.go.main.App.SubmitAuthCode = () => Promise.resolve({ ok: false, error: '请输入动态口令。' });
  const hub = loadBridge(mock);

  const result = await hub.submitAuthCode({ id: 'a', code: '' });
  assert.deepStrictEqual(result, { ok: false, error: '请输入动态口令。' });
});

test('event subscriptions use the hub event names and can be cancelled', () => {
  const mock = createMock();
  const hub = loadBridge(mock);

  const seen = [];
  const cancel = hub.onState((state) => seen.push(state));
  assert.strictEqual(mock.subscriptions.length, 1);
  assert.strictEqual(mock.subscriptions[0].eventName, 'hub:state');

  mock.subscriptions[0].callback({ version: 2 });
  assert.deepStrictEqual(seen, [{ version: 2 }]);

  cancel();
  assert.strictEqual(mock.subscriptions.length, 0);
});

test('every preload event name is mapped', () => {
  const events = extractBridgeTable('EVENT_MAP').map((entry) => entry.value);
  assert.deepStrictEqual(events.sort(), [...CONTRACT_EVENT_NAMES].sort());
});
