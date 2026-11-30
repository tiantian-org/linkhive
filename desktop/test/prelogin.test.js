'use strict';

const test = require('node:test');
const assert = require('node:assert');
const {
  isHidChallenge,
  isSmsChallenge,
  isTotpChallenge,
  parseAuthResult,
  challengeFromAuth,
  summarize,
} = require('../src/main/prelogin');

function auth(body) {
  return parseAuthResult(`<Auth>${body}</Auth>`);
}

test('official password response points to token challenge', () => {
  const result = auth('<ErrorCode>1</ErrorCode><NextService>auth/token</NextService>');
  assert.strictEqual(result.code, 2);
  assert.strictEqual(result.nextService, 'auth/token');
  assert.strictEqual(challengeFromAuth(result).kind, 'token');
});

test('official token success and failure codes', () => {
  const success = auth('<ErrorCode>1</ErrorCode><TwfID>new-twfid</TwfID>');
  assert.strictEqual(success.code, 1);
  assert.strictEqual(success.twfid, 'new-twfid');
  assert.strictEqual(challengeFromAuth(success), null);

  const failed = auth('<ErrorCode>20032</ErrorCode><Message>invalid token</Message>');
  assert.strictEqual(failed.code, 20032);
  assert.strictEqual(failed.errorCode, 20032);
  assert.strictEqual(challengeFromAuth(failed), null);
});

test('radius challenge uses auth/challenge service', () => {
  const byCode = auth('<ErrorCode>20029</ErrorCode><ChallengeMsg>请输入令牌</ChallengeMsg>');
  assert.strictEqual(challengeFromAuth(byCode).kind, 'radius');

  const byService = auth('<ErrorCode>1</ErrorCode><NextService>auth/challenge</NextService>');
  assert.strictEqual(byService.code, 2);
  assert.strictEqual(challengeFromAuth(byService).kind, 'radius');
});

test('legacy XML without ErrorCode still detects challenges and success', () => {
  const legacyChallenge = parseAuthResult('<Auth><Result>0</Result><NextAuth>7</NextAuth></Auth>');
  assert.strictEqual(legacyChallenge.hasErrorCode, false);
  assert.strictEqual(legacyChallenge.code, 0);
  assert.strictEqual(challengeFromAuth(legacyChallenge).kind, 'token');

  const legacySuccess = parseAuthResult('<Auth><Result>1</Result><TwfID>abc</TwfID></Auth>');
  assert.strictEqual(legacySuccess.code, 1);
  assert.strictEqual(legacySuccess.twfid, 'abc');
});

test('HID and SMS challenges are detected by official and legacy signals', () => {
  assert.strictEqual(challengeFromAuth(auth('<ErrorCode>20046</ErrorCode>')).kind, 'hid');
  assert.strictEqual(challengeFromAuth(parseAuthResult('<Auth><NextAuth>2</NextAuth><NextService>auth/sms</NextService></Auth>')).kind, 'sms');
});

test('legacy helper predicates still work', () => {
  assert.strictEqual(isTotpChallenge({ nextAuth: '7', nextService: '' }), true);
  assert.strictEqual(isTotpChallenge({ nextAuth: '', nextService: 'auth/token' }), true);
  assert.strictEqual(isSmsChallenge({ nextAuth: '2', nextService: 'auth/sms' }), true);
  assert.strictEqual(isHidChallenge({ nextAuth: '4', nextService: 'auth/hid' }), true);
});

test('summarize reads next service and TwfID', () => {
  const info = summarize('<Auth><NextService>auth/token</NextService><TwfID>abc123</TwfID></Auth>');
  assert.strictEqual(info.nextService, 'auth/token');
  assert.strictEqual(info.twfid, 'abc123');
});
