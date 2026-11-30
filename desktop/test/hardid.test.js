'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { readCachedHardid, formatVolumeSerial, rc4, decodeHost } = require('../src/main/hardid');

function md5Upper(text) {
  return crypto.createHash('md5').update(text, 'latin1').digest('hex').toUpperCase();
}

function writeHardidXml(dir, { hid, hash, encrypted }) {
  const file = path.join(dir, 'hardid.xml');
  fs.writeFileSync(file, [
    '<?xml version="1.0" encoding="UTF-8" ?>',
    '<Conf>',
    `    <HardID_V2>${encrypted}</HardID_V2>`,
    `    <Hash_V2>${hash}</Hash_V2>`,
    '</Conf>',
    '',
  ].join('\r\n'));
  return file;
}

test('official hardid.xml cache is RC4-decoded and hash-verified', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpnhub-hid-'));
  const hid = '0123456789ABCDEF0123456789ABCDEF';
  const encrypted = rc4(Buffer.from('hardidrc4key', 'ascii'), Buffer.from(hid, 'latin1'))
    .toString('hex').toUpperCase();
  const file = writeHardidXml(dir, { hid, hash: md5Upper(hid), encrypted });
  const cached = readCachedHardid([file]);
  assert.strictEqual(cached.hid, hid);
  assert.strictEqual(cached.sourceFile, 'hardid.xml');
});

test('official hardid.xml cache with a mismatched Hash_V2 is ignored', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpnhub-hid-'));
  const hid = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF';
  const encrypted = rc4(Buffer.from('hardidrc4key', 'ascii'), Buffer.from(hid, 'latin1'))
    .toString('hex').toUpperCase();
  const file = writeHardidXml(dir, { hid, hash: '0'.repeat(32), encrypted });
  assert.strictEqual(readCachedHardid([file]), null);
});

test('volume serial uses the official byte order and case mix', () => {
  assert.strictEqual(formatVolumeSerial('884BE25C'), '4b5Ce288');
  assert.strictEqual(formatVolumeSerial(''), '');
  assert.strictEqual(formatVolumeSerial('XYZ'), '');
});

test('hostname base64 round-trips', () => {
  const host = 'DESKTOP-TEST01';
  assert.strictEqual(decodeHost(Buffer.from(host, 'utf8').toString('base64')), host);
});
