'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { totp, base32Decode } = require('../src/main/totp');

test('base32 decode', () => {
  assert.strictEqual(base32Decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ').toString(), '12345678901234567890');
});

test('RFC 6238 vector (SHA1, 6 digits)', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.strictEqual(totp(secret, 59 * 1000), '287082');
  assert.strictEqual(totp(secret, 1111111109 * 1000), '081804');
  assert.strictEqual(totp(secret, 1234567890 * 1000), '005924');
});
