'use strict';

function ipToInt(ip) {
  const parts = String(ip).trim().split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value >>> 0;
}

function intToIp(value) {
  const v = Number(value) >>> 0;
  return `${(v >>> 24) & 255}.${(v >>> 16) & 255}.${(v >>> 8) & 255}.${v & 255}`;
}

function parseCidr(value) {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(String(value).trim());
  if (!match) return null;
  const ip = ipToInt(match[1]);
  if (ip === null) return null;
  const prefix = match[2] === undefined ? 32 : Number(match[2]);
  if (prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const start = (ip & mask) >>> 0;
  const end = (start | (~mask >>> 0)) >>> 0;
  return { start, end, prefix };
}

function attr(tagText, name) {
  const match = new RegExp(`${name}\\s*=\\s*"([^"]*)"`).exec(tagText);
  return match ? match[1] : '';
}

function parseHostEntry(raw) {
  let host = String(raw || '').trim();
  if (!host) return null;
  if (host.includes('~')) {
    const [a, b] = host.split('~').map((x) => x.trim());
    const start = ipToInt(a);
    const end = ipToInt(b);
    if (start === null || end === null || end < start) return null;
    return { type: 'range', start, end };
  }
  host = host.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  host = host.split('?')[0].split('#')[0];
  const cidrMatch = /^(\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2})(?:\/.*)?$/.exec(host);
  if (cidrMatch) {
    const cidr = parseCidr(cidrMatch[1]);
    return cidr ? { type: 'range', start: cidr.start, end: cidr.end } : null;
  }
  host = host.split('/')[0];
  host = host.replace(/\*/g, '');
  if (host.startsWith('[')) {
    return null;
  }
  if (host.includes(':')) {
    const idx = host.lastIndexOf(':');
    if (/^\d+$/.test(host.slice(idx + 1))) host = host.slice(0, idx);
  }
  host = host.trim().replace(/^\.+/, '').toLowerCase();
  if (!host) return null;
  const ip = ipToInt(host);
  if (ip !== null) return { type: 'range', start: ip, end: ip };
  if (/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(host)) {
    return { type: 'domain', domain: host };
  }
  return null;
}

function parseRcXml(xml) {
  const ranges = new Map();
  const domains = new Set();
  const re = /<Rc\b([^>]*)\/?>/g;
  let match;
  while ((match = re.exec(xml || '')) !== null) {
    const text = match[1];
    const type = attr(text, 'type');
    const proto = attr(text, 'proto');
    if (type !== '1' && type !== '2') continue;
    if (proto !== '0' && proto !== '-1') continue;
    for (const rawHost of attr(text, 'host').split(';')) {
      const parsed = parseHostEntry(rawHost);
      if (!parsed) continue;
      if (parsed.type === 'range') ranges.set(`${parsed.start}-${parsed.end}`, [parsed.start, parsed.end]);
      else domains.add(parsed.domain);
    }
  }
  return {
    ranges: [...ranges.values()].sort((a, b) => a[0] - b[0] || a[1] - b[1]),
    domains: [...domains].sort(),
  };
}

function normalizeLocalSubnets(subnets) {
  const out = [];
  for (const value of subnets || []) {
    const cidr = parseCidr(value);
    if (cidr) out.push([cidr.start, cidr.end]);
  }
  return out;
}

function proxyFor(instance, proxyType = 'http') {
  return proxyType === 'socks5'
    ? `SOCKS5 127.0.0.1:${instance.socksPort}`
    : `PROXY 127.0.0.1:${instance.httpPort}`;
}

function normalizeUpstream(raw) {
  let value = String(raw == null ? '' : raw).trim();
  if (!value) return null;
  let kind = 'PROXY';
  const scheme = /^([a-z0-9]+)\s+(.*)$/i.exec(value);
  if (scheme) {
    const name = scheme[1].toUpperCase();
    if (name !== 'PROXY' && name !== 'SOCKS5') return null;
    kind = name;
    value = scheme[2].trim();
  }
  value = value.replace(/;+$/, '').trim();
  if (!value || /^direct$/i.test(value)) return null;
  let host = '';
  let port = 0;
  if (/^\d{1,5}$/.test(value)) {
    host = '127.0.0.1';
    port = Number(value);
  } else {
    const idx = value.lastIndexOf(':');
    if (idx <= 0) return null;
    host = value.slice(0, idx).trim().toLowerCase();
    port = Number(value.slice(idx + 1));
  }
  if (!/^[a-z0-9._-]+$/.test(host)) return null;
  if (host === '0.0.0.0' || host === '::') return null;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { kind, host, port, clause: `${kind} ${host}:${port}; DIRECT` };
}

function upstreamResult(rules) {
  const up = rules && rules.upstream;
  if (!up) return { action: 'DIRECT', reason: '未命中任何规则' };
  return {
    action: 'PROXY', proxy: `${up.kind} ${up.host}:${up.port}`,
    targetId: 'upstream', targetName: '上游代理', reason: '上游兜底',
  };
}

function buildRules({ instances, resources, manualRules, localSubnets, extraDirect, upstream, runningOnly = true }) {
  const resolved = normalizeUpstream(upstream);

  const byId = new Map(instances.map((inst, index) => [inst.id, { inst, index }]));
  const isActive = (inst) => inst.enabled !== false && (!runningOnly || inst.__running);

  const localDirect = [
    [ipToInt('127.0.0.0'), ipToInt('127.255.255.255')],
    [ipToInt('169.254.0.0'), ipToInt('169.254.255.255')],
    ...normalizeLocalSubnets(localSubnets),
    ...normalizeLocalSubnets(extraDirect),
  ].filter(([s, e]) => s !== null && e !== null).sort((a, b) => a[0] - b[0] || a[1] - b[1]);

  const manualIp = [];
  const manualDomain = [];
  for (const rule of manualRules || []) {
    let target = null;
    if (rule.targetId === 'DIRECT') {
      target = { targetId: 'DIRECT', targetName: '直连', proxy: 'DIRECT' };
    } else {
      const entry = byId.get(rule.targetId);
      if (!entry || !isActive(entry.inst)) continue;
      target = { targetId: entry.inst.id, targetName: entry.inst.name, proxy: proxyFor(entry.inst, rule.proxyType) };
    }
    if (rule.kind === 'domain') {
      const domain = String(rule.value || '').trim().toLowerCase().replace(/^\.+/, '');
      if (domain) manualDomain.push({ domain, ...target, source: 'manual' });
    } else {
      const cidr = parseCidr(rule.value);
      if (cidr) manualIp.push({ start: cidr.start, end: cidr.end, ...target, source: 'manual', value: rule.value });
    }
  }

  const ranges = [];
  const domains = [];
  for (const inst of instances) {
    if (!isActive(inst)) continue;
    const entry = byId.get(inst.id);
    const res = resources?.get ? resources.get(inst.id) : resources?.[inst.id];
    if (res) {
      for (const [start, end] of res.ranges || []) {
        ranges.push({
          start, end, size: end - start + 1,
          proxy: proxyFor(inst), targetId: inst.id, targetName: inst.name,
          priority: inst.priority ?? 50, order: entry.index, source: 'auto',
        });
      }
      for (const domain of res.domains || []) {
        domains.push({
          domain, proxy: proxyFor(inst), targetId: inst.id, targetName: inst.name,
          priority: inst.priority ?? 50, order: entry.index, source: 'auto',
        });
      }
    }
  }
  ranges.sort((a, b) => a.size - b.size || b.priority - a.priority || a.order - b.order || a.start - b.start);
  domains.sort((a, b) => b.priority - a.priority || a.order - b.order || a.domain.localeCompare(b.domain));

  return {
    localDirect, manualIp, manualDomain, ranges, domains,
    upstream: resolved,
    fallback: resolved ? resolved.clause : 'DIRECT',
  };
}

function domainMatches(host, domain) {
  return host === domain || host.endsWith(`.${domain}`);
}

function resolveHost(host, rules) {
  const name = String(host || '').trim().toLowerCase();
  if (!name) return { action: 'DIRECT', reason: '空主机名' };
  const ip = ipToInt(name);
  if (ip !== null) return resolveIp(ip, rules);
  for (const rule of rules.manualDomain || []) {
    if (domainMatches(name, rule.domain)) {
      return { action: rule.proxy === 'DIRECT' ? 'DIRECT' : 'PROXY', proxy: rule.proxy, targetId: rule.targetId, targetName: rule.targetName, reason: '手动规则' };
    }
  }
  for (const rule of rules.domains || []) {
    if (domainMatches(name, rule.domain)) {
      return { action: 'PROXY', proxy: rule.proxy, targetId: rule.targetId, targetName: rule.targetName, reason: '资源域名' };
    }
  }
  return upstreamResult(rules);
}

function resolveIp(ipValue, rules) {
  for (const [start, end] of rules.localDirect || []) {
    if (ipValue >= start && ipValue <= end) {
      return { action: 'DIRECT', reason: '本机直连网段', targetName: '本机' };
    }
  }
  for (const rule of rules.manualIp || []) {
    if (ipValue >= rule.start && ipValue <= rule.end) {
      return { action: rule.proxy === 'DIRECT' ? 'DIRECT' : 'PROXY', proxy: rule.proxy, targetId: rule.targetId, targetName: rule.targetName, reason: '手动规则' };
    }
  }
  for (const rule of rules.ranges || []) {
    if (ipValue >= rule.start && ipValue <= rule.end) {
      return { action: 'PROXY', proxy: rule.proxy, targetId: rule.targetId, targetName: rule.targetName, reason: '资源网段' };
    }
  }
  return upstreamResult(rules);
}

function computeOverlaps(rules, limit = 200) {
  const ranges = (rules.ranges || []).filter((r) => r.size > 0);
  const groups = new Map();
  for (let i = 0; i < ranges.length && i < 400; i++) {
    for (let j = i + 1; j < ranges.length && j < 400; j++) {
      const a = ranges[i];
      const b = ranges[j];
      if (a.targetId === b.targetId) continue;
      const start = Math.max(a.start, b.start);
      const end = Math.min(a.end, b.end);
      if (start > end) continue;
      const mid = start + Math.floor((end - start) / 2);
      const winner = resolveIp(mid, rules);
      const pair = [a.targetName, b.targetName].sort().join(' ⨯ ');
      const key = `${pair}→${winner.targetName || 'DIRECT'}`;
      const item = groups.get(key) || {
        pair, winner: winner.targetName || '直连', winnerId: winner.targetId || 'DIRECT', overlapSize: 0,
        examples: [], members: [a.targetName, b.targetName],
      };
      item.overlapSize += end - start + 1;
      if (item.examples.length < 3) item.examples.push(`${intToIp(start)} - ${intToIp(end)}`);
      groups.set(key, item);
    }
  }
  return [...groups.values()]
    .sort((a, b) => b.overlapSize - a.overlapSize)
    .slice(0, limit)
    .map((item) => ({ ...item, overlapText: formatSize(item.overlapSize) }));
}

function formatSize(size) {
  if (size >= 16777216) return `${Math.round(size / 16777216 * 10) / 10} 个 /8`;
  if (size >= 65536) return `${Math.round(size / 65536 * 10) / 10} 个 /16`;
  if (size >= 256) return `${Math.round(size / 256 * 10) / 10} 个 /24`;
  return `${size} 个地址`;
}

function jsString(value) {
  return JSON.stringify(String(value));
}

function generatePac(rules) {
  const lines = [];
  lines.push('// VPN Hub generated PAC');
  lines.push('var LD = [');
  lines.push((rules.localDirect || []).map(([s, e]) => `  [${s}, ${e}]`).join(',\n'));
  lines.push('];');
  lines.push('var MD = [');
  lines.push((rules.manualDomain || []).map((r) => `  [${jsString(r.domain)}, ${jsString(r.proxy)}]`).join(',\n'));
  lines.push('];');
  lines.push('var MI = [');
  lines.push((rules.manualIp || []).map((r) => `  [${r.start}, ${r.end}, ${jsString(r.proxy)}]`).join(',\n'));
  lines.push('];');
  lines.push('var R = [');
  lines.push((rules.ranges || []).map((r) => `  [${r.start}, ${r.end}, ${jsString(r.proxy)}]`).join(',\n'));
  lines.push('];');
  lines.push('var D = [');
  lines.push((rules.domains || []).map((r) => `  [${jsString(r.domain)}, ${jsString(r.proxy)}]`).join(',\n'));
  lines.push('];');
  lines.push(`var FB = ${jsString(rules.fallback || 'DIRECT')};`);
  lines.push(`
function domainIs(host, domain) {
  return host === domain || host.lastIndexOf(domain, host.length - domain.length) !== -1;
}
function ip2int(ip) {
  var p = ip.split('.');
  return ((+p[0]) * 16777216 + (+p[1]) * 65536 + (+p[2]) * 256 + (+p[3])) >>> 0;
}
function inRange(v, start, end) {
  return v >= start && v <= end;
}
function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  var i;
  if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host)) {
    var v = ip2int(host);
    for (i = 0; i < LD.length; i++) if (inRange(v, LD[i][0], LD[i][1])) return "DIRECT";
    for (i = 0; i < MI.length; i++) if (inRange(v, MI[i][0], MI[i][1])) return MI[i][2];
    for (i = 0; i < R.length; i++) if (inRange(v, R[i][0], R[i][1])) return R[i][2];
  } else {
    for (i = 0; i < MD.length; i++) if (domainIs(host, MD[i][0])) return MD[i][1];
    for (i = 0; i < D.length; i++) if (domainIs(host, D[i][0])) return D[i][1];
  }
  return FB;
}
`);
  return lines.join('\n');
}

function pacRuleCount(rules) {
  return {
    ranges: (rules.ranges || []).length,
    domains: (rules.domains || []).length,
    manualIp: (rules.manualIp || []).length,
    manualDomain: (rules.manualDomain || []).length,
    localDirect: (rules.localDirect || []).length,
    fallback: rules.fallback || 'DIRECT',
  };
}

module.exports = {
  ipToInt,
  intToIp,
  parseCidr,
  parseHostEntry,
  parseRcXml,
  buildRules,
  resolveHost,
  resolveIp,
  computeOverlaps,
  generatePac,
  pacRuleCount,
  proxyFor,
  normalizeUpstream,
};
