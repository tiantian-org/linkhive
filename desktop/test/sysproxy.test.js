'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { enablePlan, watchDecision, initialWatchState } = require('../src/main/sysproxy');

const URL = 'http://127.0.0.1:18091/routes.pac?v=3';

test('takeover installs the PAC before switching the system proxy on', () => {
  const ops = enablePlan(URL, { ProxyEnable: '0', ProxyServer: '127.0.0.1:7897' });
  assert.deepStrictEqual(ops, [
    { name: 'AutoConfigURL', value: URL, type: 'REG_SZ' },
    { name: 'ProxyEnable', value: '1', type: 'REG_DWORD' },
  ]);
});

test('an already enabled system proxy is not rewritten', () => {
  const ops = enablePlan(URL, { ProxyEnable: '1' });
  assert.deepStrictEqual(ops, [{ name: 'AutoConfigURL', value: URL, type: 'REG_SZ' }]);
});

test('a missing ProxyEnable value is treated as disabled', () => {
  const ops = enablePlan(URL, {});
  assert.strictEqual(ops[1].name, 'ProxyEnable');
  assert.strictEqual(ops[1].type, 'REG_DWORD');
});

test('watchdog pauses with cooldown then resumes instead of disabling protection', () => {
  let state = initialWatchState();
  const start = 1_000_000;
  let now = start;
  const changed = { active: true, changed: true, foreign: false, staticProxy: '' };

  let d = watchDecision(state, { ...changed, foreign: true }, { protect: true, now });
  assert.strictEqual(d.action, 'notify-foreign');
  state = d.state;
  d = watchDecision(state, { ...changed, foreign: true }, { protect: true, now: now + 15000 });
  assert.strictEqual(d.action, 'fix');
  state = d.state;

  for (let i = 0; i < 4; i += 1) {
    const tick = watchDecision(state, changed, { protect: true, now });
    assert.strictEqual(tick.action, 'none');
    const fix = watchDecision(tick.state, changed, { protect: true, now: now + 1 });
    assert.strictEqual(fix.action, 'fix');
    state = fix.state;
    now += 1000;
  }

  const first = watchDecision(state, changed, { protect: true, now });
  d = watchDecision(first.state, changed, { protect: true, now: now + 1 });
  assert.strictEqual(d.action, 'pause');
  assert.strictEqual(d.cooldownMs, 5 * 60 * 1000);
  assert.strictEqual(d.state.pausedUntil, now + 1 + 5 * 60 * 1000);
  assert.strictEqual(d.state.pauseRound, 1);

  const during = watchDecision(d.state, changed, { protect: true, now: now + 5000 });
  assert.strictEqual(during.action, 'none');

  const afterExpiry = d.state.pausedUntil + 1;
  const t1 = watchDecision(during.state, changed, { protect: true, now: afterExpiry });
  assert.strictEqual(t1.action, 'none');
  const t2 = watchDecision(t1.state, changed, { protect: true, now: afterExpiry + 1 });
  assert.strictEqual(t2.action, 'fix');

  const expiredStable = watchDecision(
    { ...initialWatchState(), pausedUntil: now + 1000, pauseRound: 2 },
    { active: true, changed: false },
    { protect: true, now: now + 2000 },
  );
  assert.deepStrictEqual(expiredStable.state, initialWatchState());
});

test('watchdog respects protectProxy off and ignores inactive state', () => {
  let state = initialWatchState();
  const changed = { active: true, changed: true, foreign: false, staticProxy: '' };
  for (let i = 0; i < 5; i += 1) {
    state = watchDecision(state, changed, { protect: false, now: 1000 + i }).state;
  }
  assert.strictEqual(state.fixes, 0);
  const inactive = watchDecision({ ...initialWatchState(), changed: 2 }, { active: false }, { protect: true, now: 1000 });
  assert.strictEqual(inactive.action, 'none');
  assert.deepStrictEqual(inactive.state, initialWatchState());
});
