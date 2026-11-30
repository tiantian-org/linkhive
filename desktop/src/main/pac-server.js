'use strict';

const http = require('node:http');

class PacServer {
  constructor() {
    this.server = null;
    this.port = 0;
    this.content = 'function FindProxyForURL(url, host) { return "DIRECT"; }\n';
    this.version = 0;
  }

  async start(preferredPort = 18091) {
    if (this.server) return this.port;
    const candidates = [];
    for (let i = 0; i < 20; i++) candidates.push(preferredPort + i);
    candidates.push(0);
    let lastError = null;
    for (const port of candidates) {
      try {
        this.port = await new Promise((resolve, reject) => {
          const server = http.createServer((req, res) => this.handle(req, res));
          server.once('error', reject);
          server.listen(port, '127.0.0.1', () => {
            server.removeListener('error', reject);
            this.server = server;
            resolve(server.address().port);
          });
        });
        return this.port;
      } catch (err) {
        lastError = err;
      }
    }
    throw new Error(`无法启动本地 PAC 服务：${lastError ? lastError.message : '未知错误'}`);
  }

  handle(req, res) {
    const path = (req.url || '').split('?')[0];
    if (path !== '/routes.pac') {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
      return;
    }
    const body = Buffer.from(this.content, 'utf8');
    res.writeHead(200, {
      'Content-Type': 'application/x-ns-proxy-autoconfig',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Content-Length': body.length,
    });
    res.end(body);
  }

  setPac(content) {
    this.content = content;
    this.version += 1;
  }

  get url() {
    return `http://127.0.0.1:${this.port}/routes.pac?v=${this.version}`;
  }

  stop() {
    if (this.server) {
      try { this.server.close(); } catch { /* ignore */ }
      this.server = null;
    }
  }
}

module.exports = { PacServer };
