'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { McpServer } = require('../src/main/mcp');

const TOKEN = 'test-token-1234567890';

function makeServer(allowWrites = false) {
  return new McpServer({
    name: 'vpn-hub-test',
    version: '0.0.1',
    getSecurity: () => ({ token: TOKEN, allowWrites }),
    listTools: () => {
      const tools = [{ name: 'vpn_state', description: 'state', inputSchema: { type: 'object', properties: {} } }];
      if (allowWrites) tools.push({ name: 'vpn_start', description: 'start', inputSchema: { type: 'object', properties: {} } });
      return tools;
    },
    callTool: async (name) => {
      if (name === 'vpn_state') return { running: 1 };
      if (name === 'vpn_start') return { ok: true };
      throw new Error('boom');
    },
  });
}

async function post(port, body, token = TOKEN) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  return fetch(`http://127.0.0.1:${port}/mcp`, { method: 'POST', headers, body: JSON.stringify(body) });
}

test('mcp server speaks initialize / tools / tool calls with auth', async () => {
  const server = makeServer(false);
  await server.start(0);
  try {
    const unauthorized = await post(server.port, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }, 'wrong');
    assert.strictEqual(unauthorized.status, 401);

    const init = await post(server.port, {
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
    });
    const initBody = await init.json();
    assert.strictEqual(initBody.result.protocolVersion, '2025-03-26');
    assert.strictEqual(initBody.result.serverInfo.name, 'vpn-hub-test');

    const initialized = await post(server.port, { jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.strictEqual(initialized.status, 202);

    const list = await (await post(server.port, { jsonrpc: '2.0', id: 2, method: 'tools/list' })).json();
    assert.ok(list.result.tools.some((t) => t.name === 'vpn_state'));
    assert.ok(!list.result.tools.some((t) => t.name === 'vpn_start'));

    const call = await (await post(server.port, {
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: 'vpn_state', arguments: {} },
    })).json();
    assert.strictEqual(call.result.isError, false);
    assert.match(call.result.content[0].text, /running/);

    const bad = await (await post(server.port, {
      jsonrpc: '2.0', id: 4, method: 'tools/call',
      params: { name: 'nope', arguments: {} },
    })).json();
    assert.strictEqual(bad.error.code, -32602);
  } finally {
    server.stop();
  }
});

test('write tools appear only when enabled', async () => {
  const server = makeServer(true);
  await server.start(0);
  try {
    const list = await (await post(server.port, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).json();
    assert.ok(list.result.tools.some((t) => t.name === 'vpn_start'));
    const call = await (await post(server.port, {
      jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'vpn_start', arguments: {} },
    })).json();
    assert.strictEqual(call.result.isError, false);
  } finally {
    server.stop();
  }
});