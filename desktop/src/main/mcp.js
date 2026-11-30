'use strict';

const http = require('node:http');

const SUPPORTED_VERSIONS = ['2025-03-26', '2024-11-05'];

function rpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}

class McpServer {
  constructor({ name, version, getSecurity, listTools, callTool }) {
    this.name = name;
    this.version = version;
    this.getSecurity = getSecurity;
    this.listTools = listTools;
    this.callTool = callTool;
    this.server = null;
    this.port = 0;
    this.requests = 0;
    this.lastError = '';
    this.startedAt = null;
  }

  get running() {
    return Boolean(this.server);
  }

  async start(port) {
    if (this.server) return this.port;
    this.lastError = '';
    await new Promise((resolve, reject) => {
      const server = http.createServer((req, res) => this.handle(req, res));
      server.once('error', reject);
      server.listen(port, '127.0.0.1', () => {
        server.removeListener('error', reject);
        this.server = server;
        this.port = server.address().port;
        this.startedAt = new Date().toISOString();
        resolve();
      });
    });
    return this.port;
  }

  stop() {
    if (!this.server) return;
    try { this.server.close(); } catch { /* ignore */ }
    this.server = null;
    this.port = 0;
    this.startedAt = null;
  }

  info() {
    const security = this.getSecurity();
    return {
      running: this.running,
      port: this.port,
      url: this.port ? `http://127.0.0.1:${this.port}/mcp` : '',
      requests: this.requests,
      lastError: this.lastError,
      allowWrites: Boolean(security.allowWrites),
      tokenTail: security.token ? security.token.slice(-4) : '',
      startedAt: this.startedAt,
    };
  }

  authorized(req, url) {
    const security = this.getSecurity();
    if (!security.token) return false;
    const header = req.headers.authorization || '';
    const bearer = /^Bearer\s+(.+)$/i.exec(header);
    const candidate = (bearer ? bearer[1] : '') || req.headers['x-api-key'] || url.searchParams.get('token') || '';
    return candidate === security.token;
  }

  async readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 1024 * 1024) throw new Error('请求体过大');
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  async handle(req, res) {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type, mcp-protocol-version, mcp-session-id, x-api-key');
    res.setHeader('Access-Control-Allow-Methods', 'POST, GET, DELETE, OPTIONS');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }
    if (url.pathname !== '/mcp') {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('not found');
      return;
    }
    if (!this.authorized(req, url)) {
      res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(rpcError(null, -32001, 'unauthorized: missing or invalid token')));
      return;
    }
    if (req.method === 'GET') {
      res.writeHead(405, { Allow: 'POST, DELETE, OPTIONS', 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('use POST');
      return;
    }
    if (req.method === 'DELETE') {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, { Allow: 'POST, DELETE, OPTIONS' });
      res.end();
      return;
    }

    let payload;
    try {
      payload = JSON.parse(await this.readBody(req));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(rpcError(null, -32700, `parse error: ${err.message}`)));
      return;
    }

    this.requests += 1;
    const batch = Array.isArray(payload);
    const messages = batch ? payload : [payload];
    const responses = [];
    for (const message of messages) {
      const response = await this.dispatch(message);
      if (response) responses.push(response);
    }

    if (!responses.length) {
      res.writeHead(202);
      res.end();
      return;
    }

    const body = batch ? responses : responses[0];
    const accept = String(req.headers.accept || '');
    if (/text\/event-stream/i.test(accept) && !/application\/json/i.test(accept)) {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-store',
        Connection: 'keep-alive',
      });
      res.end(`event: message\ndata: ${JSON.stringify(body)}\n\n`);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body));
  }

  async dispatch(message) {
    if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
      return message && message.id !== undefined ? rpcError(message.id, -32600, 'invalid request') : null;
    }
    const { id, method, params } = message;
    const isNotification = id === undefined || id === null;

    try {
      if (method === 'initialize') {
        const requested = params && params.protocolVersion;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: SUPPORTED_VERSIONS.includes(requested) ? requested : SUPPORTED_VERSIONS[0],
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: this.name, version: this.version },
            instructions: [
              'VPN Hub local diagnostics server. Call vpn_state or vpn_diagnostics first to understand the current VPN status.',
              'All secrets (passwords, TWFID, device fingerprint) are redacted; internal IP addresses are intentionally visible for troubleshooting.',
              'Write tools (start/stop/refresh) only exist when the user enables them in VPN Hub settings.',
            ].join(' '),
          },
        };
      }
      if (method.startsWith('notifications/')) return null;
      if (method === 'ping') return { jsonrpc: '2.0', id, result: {} };
      if (method === 'logging/setLevel') return { jsonrpc: '2.0', id, result: {} };
      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: this.listTools() } };
      }
      if (method === 'tools/call') {
        const name = params && params.name;
        const args = (params && params.arguments) || {};
        if (!name) return rpcError(id, -32602, 'missing tool name');
        const tool = this.listTools().find((t) => t.name === name);
        if (!tool) return rpcError(id, -32602, `unknown tool: ${name}`);
        try {
          const result = await this.callTool(name, args);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: typeof result === 'string' ? result : JSON.stringify(result, null, 2) }],
              isError: false,
            },
          };
        } catch (err) {
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: `tool error: ${err.message}` }],
              isError: true,
            },
          };
        }
      }
      if (isNotification) return null;
      return rpcError(id, -32601, `method not found: ${method}`);
    } catch (err) {
      if (isNotification) return null;
      return rpcError(id, -32603, `internal error: ${err.message}`);
    }
  }
}

module.exports = { McpServer };