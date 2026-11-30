'use strict';

const test = require('node:test');
const assert = require('node:assert');
const vm = require('node:vm');
const {
  parseCidr, parseHostEntry, parseRcXml, buildRules, resolveHost, resolveIp, computeOverlaps, generatePac,
} = require('../src/main/routing');

const XML = `<?xml version="1.0" encoding="utf-8"?>
<Resource><Rcs>
<Rc id="1" name="a" type="2" proto="0" svc="HTTP" host="10.40.11.12" port="32241~32241" />
<Rc id="2" name="b" type="2" proto="0" svc="HTTP" host="10.40.10.0~10.40.10.255" port="80~80" />
<Rc id="3" name="c" type="2" proto="0" svc="HTTP" host="10.0.0.0/8" port="80~80" />
<Rc id="4" name="d" type="2" proto="0" svc="HTTP" host="https://app.example.com:8443/path" port="443~443" />
<Rc id="5" name="e" type="1" proto="-1" svc="Other" host="*.internal.example.com" port="1~65535" />
<Rc id="6" name="f" type="3" proto="0" svc="Other" host="9.9.9.9" port="80~80" />
</Rcs></Resource>`;

const instances = [
  { id: 'a', name: '履职', enabled: true, socksPort: 1080, httpPort: 8890, priority: 50, __running: true },
  { id: 'b', name: '兆维', enabled: true, socksPort: 1081, httpPort: 8891, priority: 50, __running: true },
  { id: 'c', name: '备用', enabled: true, socksPort: 1082, httpPort: 8892, priority: 60, __running: false },
];

const resources = new Map([
  ['a', { ranges: [[0x0a280a00, 0x0a280aff]], domains: ['app.example.com'] }],
  ['b', { ranges: [[0x0a000000, 0x0affffff]], domains: [] }],
  ['c', { ranges: [[0x0a000000, 0x0affffff]], domains: [] }],
]);

test('parseCidr normalizes to network range', () => {
  assert.deepStrictEqual(parseCidr('10.0.0.5/8'), { start: 0x0a000000, end: 0x0affffff, prefix: 8 });
  assert.deepStrictEqual(parseCidr('192.168.1.10'), { start: 0xc0a8010a, end: 0xc0a8010a, prefix: 32 });
  assert.strictEqual(parseCidr('256.1.1.1/24'), null);
  assert.strictEqual(parseCidr('10.0.0.0/33'), null);
});

test('parseHostEntry handles formats', () => {
  assert.deepStrictEqual(parseHostEntry('10.40.10.20'), { type: 'range', start: 0x0a280a14, end: 0x0a280a14 });
  assert.deepStrictEqual(parseHostEntry('10.40.10.0~10.40.10.255'), { type: 'range', start: 0x0a280a00, end: 0x0a280aff });
  assert.deepStrictEqual(parseHostEntry('10.40.0.0/16'), { type: 'range', start: 0x0a280000, end: 0x0a28ffff });
  assert.deepStrictEqual(parseHostEntry('https://10.40.10.20:443/x'), { type: 'range', start: 0x0a280a14, end: 0x0a280a14 });
  assert.deepStrictEqual(parseHostEntry('*.foo.example.com'), { type: 'domain', domain: 'foo.example.com' });
  assert.strictEqual(parseHostEntry('fe80::1'), null);
});

test('parseRcXml extracts ranges and domains, ignores non-2/1 types', () => {
  const parsed = parseRcXml(XML);
  assert.deepStrictEqual(parsed.ranges, [
    [0x0a000000, 0x0affffff],
    [0x0a280a00, 0x0a280aff],
    [0x0a280b0c, 0x0a280b0c],
  ]);
  assert.deepStrictEqual(parsed.domains, ['app.example.com', 'internal.example.com']);
});

test('specific ranges beat broad ranges regardless of instance priority', () => {
  const rules = buildRules({ instances, resources, manualRules: [], localSubnets: ['10.160.26.0/24'], extraDirect: [] });
  const hit = resolveHost('10.40.10.20', rules);
  assert.strictEqual(hit.targetName, '履职');
  const hitBroad = resolveHost('10.99.0.1', rules);
  assert.strictEqual(hitBroad.targetName, '兆维');
  const local = resolveHost('10.160.26.5', rules);
  assert.strictEqual(local.action, 'DIRECT');
});

test('equal range conflict is decided by priority, stopped instances excluded', () => {
  const tied = [
    { id: 'b', name: '兆维', enabled: true, httpPort: 8891, priority: 40, __running: true },
    { id: 'c', name: '备用', enabled: true, httpPort: 8892, priority: 60, __running: true },
  ];
  const res = new Map([
    ['b', { ranges: [[0x0a000000, 0x0affffff]], domains: [] }],
    ['c', { ranges: [[0x0a000000, 0x0affffff]], domains: [] }],
  ]);
  const rules = buildRules({ instances: tied, resources: res });
  assert.strictEqual(resolveHost('10.1.2.3', rules).targetName, '备用');

  const stopped = tied.map((i) => ({ ...i, __running: i.id === 'b' }));
  const rules2 = buildRules({ instances: stopped, resources: res });
  assert.strictEqual(resolveHost('10.1.2.3', rules2).targetName, '兆维');

  const overlaps = computeOverlaps(rules);
  assert.ok(overlaps.length >= 1);
  assert.strictEqual(overlaps[0].winner, '备用');
});

test('manual rules override automatic rules and can force DIRECT', () => {
  const manualRules = [
    { kind: 'cidr', value: '10.40.10.0/24', targetId: 'b' },
    { kind: 'domain', value: 'app.example.com', targetId: 'DIRECT' },
  ];
  const rules = buildRules({ instances, resources, manualRules, localSubnets: [] });
  assert.strictEqual(resolveHost('10.40.10.20', rules).targetName, '兆维');
  assert.strictEqual(resolveIp(0x0a280a14, rules).reason, '手动规则');
  assert.strictEqual(resolveHost('app.example.com', rules).action, 'DIRECT');
  assert.strictEqual(resolveHost('x.app.example.com', rules).action, 'DIRECT');
});

test('manual rule to a stopped instance is skipped', () => {
  const manualRules = [{ kind: 'cidr', value: '10.40.10.0/24', targetId: 'c' }];
  const rules = buildRules({ instances, resources, manualRules });
  assert.strictEqual(resolveHost('10.40.10.20', rules).targetName, '履职');
});

test('manual rule can select the instance SOCKS5 proxy', () => {
  const manualRules = [{ kind: 'cidr', value: '172.32.10.1', targetId: 'a', proxyType: 'socks5' }];
  const rules = buildRules({ instances, resources, manualRules, localSubnets: [] });
  assert.strictEqual(resolveHost('172.32.10.1', rules).proxy, 'SOCKS5 127.0.0.1:1080');
  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(generatePac(rules), ctx);
  assert.strictEqual(vm.runInContext('FindProxyForURL("http://172.32.10.1/", "172.32.10.1")', ctx), 'SOCKS5 127.0.0.1:1080');
});

test('generated PAC is valid JScript-ish JS and routes correctly', () => {
  const rules = buildRules({ instances, resources, manualRules: [], localSubnets: ['10.160.26.0/24'], extraDirect: [] });
  const pac = generatePac(rules);
  const ctx = { result: null };
  vm.createContext(ctx);
  vm.runInContext(pac, ctx);
  const call = (host) => vm.runInContext(`FindProxyForURL("http://${host}/", "${host}")`, ctx);
  assert.strictEqual(call('10.40.10.20'), 'PROXY 127.0.0.1:8890');
  assert.strictEqual(call('10.99.0.1'), 'PROXY 127.0.0.1:8891');
  assert.strictEqual(call('10.160.26.5'), 'DIRECT');
  assert.strictEqual(call('8.8.8.8'), 'DIRECT');
  assert.strictEqual(call('app.example.com'), 'PROXY 127.0.0.1:8890');
  assert.strictEqual(call('sub.app.example.com'), 'PROXY 127.0.0.1:8890');
  assert.strictEqual(call('example.org'), 'DIRECT');
});
