'use strict';

const crypto = require('node:crypto');
const { request } = require('./curl');
const { totp } = require('./totp');

class AuthError extends Error {
  constructor(code, message, detail = '') {
    super(message);
    this.name = 'AuthError';
    this.code = code;
    this.detail = detail;
  }
}

function tag(xml, name) {
  const match = new RegExp(`<${name}>([\\s\\S]*?)</${name}>`).exec(xml || '');
  if (!match) return '';
  return decodeXml(match[1].replace(/^<!\[CDATA\[/, '').replace(/\]\]>$/, '').trim());
}

function decodeXml(text) {
  return String(text)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');
}

function form(obj) {
  return new URLSearchParams(obj).toString();
}

function rsaEncrypt(modHex, expDec, text) {
  const modulus = Buffer.from(modHex, 'hex');
  let eHex = BigInt(expDec).toString(16);
  if (eHex.length % 2) eHex = `0${eHex}`;
  const key = crypto.createPublicKey({
    key: {
      kty: 'RSA',
      n: modulus.toString('base64url'),
      e: Buffer.from(eHex, 'hex').toString('base64url'),
    },
    format: 'jwk',
  });
  return crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(text, 'utf8')).toString('hex');
}

function summarize(xml) {
  return {
    result: tag(xml, 'Result'),
    errorCode: tag(xml, 'ErrorCode'),
    nextAuth: tag(xml, 'NextAuth'),
    nextService: tag(xml, 'NextService'),
    message: tag(xml, 'Message').slice(0, 200),
    challengeMsg: tag(xml, 'ChallengeMsg').slice(0, 200),
    authInfo: tag(xml, 'AuthInfo').slice(0, 200),
    twfid: tag(xml, 'TwfID'),
  };
}

const AUTH_CODE = Object.freeze({
  SUCCESS: 1,
  NEXT_ACTION: 2,
  REDIRECT_START: 400,
  REDIRECT_END: 500,
  RELOGIN: 20021,
  RADIUS_CHALLENGE: 20029,
  CHALLENGE_FAILED: 20030,
  TOKEN_FAILED: 20032,
  HID_ERR: 20046,
  CHALLENGE_TIMEOUT: 20047,
  SMS_TIMEOUT: 20044,
  WRONG_PHONE: 20054,
  NOT_MATCH_PHONE: 20055,
  VERIFYCODE_TIMEOUT: 20268,
});

function parseAuthResult(body) {
  const info = summarize(body);
  const hasErrorCode = info.errorCode !== '';
  let errorCode = hasErrorCode ? Number.parseInt(info.errorCode, 10) : 0;
  if (!Number.isFinite(errorCode)) errorCode = 0;
  let code = errorCode;
  if (code === AUTH_CODE.RELOGIN) code = AUTH_CODE.SUCCESS;
  else if (code === AUTH_CODE.HID_ERR) code = 0;
  if (code === AUTH_CODE.SUCCESS && info.nextService) code = AUTH_CODE.NEXT_ACTION;
  if (!hasErrorCode) {
    const legacySuccess = info.result === '1' || Boolean(info.twfid);
    if (legacySuccess) code = info.nextService ? AUTH_CODE.NEXT_ACTION : AUTH_CODE.SUCCESS;
    else code = 0;
  }
  return {
    code,
    errorCode,
    hasErrorCode,
    info,
    nextService: info.nextService,
    twfid: info.twfid,
  };
}

function challengeFromAuth(auth) {
  const info = auth.info;
  const service = auth.nextService || '';
  if (auth.errorCode === AUTH_CODE.HID_ERR || info.nextAuth === '4' || /auth\/hid/.test(service)) {
    return { kind: 'hid', service };
  }
  if (info.nextAuth === '2' || /auth\/sms/.test(service)) {
    return { kind: 'sms', service };
  }
  if (info.nextAuth === '7' || /auth\/token/.test(service)) {
    return { kind: 'token', service };
  }
  if (/auth\/(?:radius|challenge)/.test(service) || auth.errorCode === AUTH_CODE.RADIUS_CHALLENGE) {
    return { kind: 'radius', service };
  }
  if (info.nextAuth === '0' || /auth\/logincert/.test(service)) {
    return { kind: 'cert', service };
  }
  return null;
}

async function fetchRcList({ server, port, twfid, timeoutMs = 40000 }) {
  const res = await request({
    url: `https://${server}:${port}/por/rclist.csp?apiversion=1`,
    headers: { Cookie: `TWFID=${twfid}` },
    timeoutMs,
  });
  const ok = res.status === 200 && res.body.includes('<Resource');
  return { ok, status: res.status, xml: ok ? res.body : '', length: res.body.length };
}

function isHidChallenge(info) {
  return info.nextAuth === '4' || /auth\/hid/.test(info.nextService);
}

function isTotpChallenge(info) {
  return info.nextAuth === '7' || /auth\/token/.test(info.nextService);
}

function isSmsChallenge(info) {
  return info.nextAuth === '2' || /auth\/sms/.test(info.nextService);
}

function isAuthSuccess(auth) {
  return auth.code === AUTH_CODE.SUCCESS || auth.code === AUTH_CODE.NEXT_ACTION;
}

async function submitHid({ server, port, twfid, device, log }) {
  const hostVariants = [device.host, device.decodedHost]
    .filter((value, index, arr) => value && arr.indexOf(value) === index);
  let currentTwfid = twfid;
  let lastInfo = null;
  for (const hostname of hostVariants) {
    const hidBody = form({ hid: device.hid, hostname, macaddress: device.mac, ignore: '0' });
    const hidRes = await request({
      url: `https://${server}:${port}/por/login_hid.csp?manual_submit=1`,
      method: 'POST',
      headers: {
        Cookie: `TWFID=${currentTwfid}`,
        'User-Agent': 'EasyConnect_windows',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: hidBody,
    });
    const hidAuth = parseAuthResult(hidRes.body);
    const hidInfo = hidAuth.info;
    if (hidAuth.twfid) currentTwfid = hidAuth.twfid;
    log(`HID 校验：HTTP ${hidRes.status}${hidInfo.message ? `，${hidInfo.message}` : ''}`);
    lastInfo = hidInfo;
    if (isAuthSuccess(hidAuth)) {
      return { twfid: currentTwfid, info: hidInfo, body: hidRes.body };
    }
    const subRes = await request({
      url: `https://${server}:${port}/por/submithid.csp`,
      method: 'POST',
      headers: {
        Cookie: `TWFID=${currentTwfid}`,
        'User-Agent': 'EasyConnect_windows',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: form({ hid: device.hid, hostname, macaddress: device.mac }),
    });
    const subAuth = parseAuthResult(subRes.body);
    const subInfo = subAuth.info;
    if (subAuth.twfid) currentTwfid = subAuth.twfid;
    log(`HID 提交：HTTP ${subRes.status}${subInfo.message ? `，${subInfo.message}` : ''}`);
    lastInfo = subInfo;
    if (isAuthSuccess(subAuth)) {
      return { twfid: currentTwfid, info: subInfo, body: subRes.body };
    }
  }
  throw new AuthError('HID_FAILED', '设备特征码未被网关接受。请确认本机已在官方客户端成功登录过该网关，或联系管理员登记设备。', lastInfo?.message || '');
}

const CHALLENGE_SPECS = {
  token: { path: '/por/login_token.csp', field: 'svpn_inputtoken', label: '动态口令' },
  radius: { path: '/por/login_radius.csp', field: 'svpn_inputradius', label: '令牌' },
};

const INVALID_CODE_AUTH = new Set([
  0,
  AUTH_CODE.CHALLENGE_FAILED,
  AUTH_CODE.TOKEN_FAILED,
  AUTH_CODE.CHALLENGE_TIMEOUT,
  AUTH_CODE.SMS_TIMEOUT,
  AUTH_CODE.WRONG_PHONE,
  AUTH_CODE.NOT_MATCH_PHONE,
  AUTH_CODE.VERIFYCODE_TIMEOUT,
]);

async function submitChallenge({ kind, server, port, twfid, code, log, timeoutMs = 40000 }) {
  const spec = CHALLENGE_SPECS[kind];
  if (!spec) throw new AuthError('AUTH_UNSUPPORTED', `不支持的认证挑战：${kind}`);
  const res = await request({
    url: `https://${server}:${port}${spec.path}`,
    method: 'POST',
    headers: {
      Cookie: `TWFID=${twfid}`,
      'User-Agent': 'EasyConnect_windows',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: form({ [spec.field]: code }),
  });
  const auth = parseAuthResult(res.body);
  log(`${spec.label}校验：HTTP ${res.status}${auth.info.message ? `，${auth.info.message}` : ''}${auth.errorCode ? `（code ${auth.errorCode}）` : ''}`);
  const nextTwfid = auth.twfid || twfid;
  if (isAuthSuccess(auth)) {
    return { twfid: nextTwfid, auth };
  }
  if (auth.code >= AUTH_CODE.REDIRECT_START && auth.code < AUTH_CODE.REDIRECT_END) {
    throw new AuthError('AUTH_REDIRECT', '网关要求网页跳转完成认证，当前客户端暂不支持。', auth.info.message);
  }
  if (auth.hasErrorCode) {
    if (INVALID_CODE_AUTH.has(auth.errorCode)) {
      const err = new AuthError('CODE_INVALID', '动态口令不正确或已过期，请重新输入。', auth.info.message);
      err.twfid = nextTwfid;
      throw err;
    }
    throw new AuthError('AUTH_FAILED', auth.info.message || `网关拒绝认证（code ${auth.errorCode}）`);
  }
  const rc = await fetchRcList({ server, port, twfid: nextTwfid, timeoutMs });
  if (rc.ok) {
    return { twfid: nextTwfid, auth };
  }
  const err = new AuthError('CODE_INVALID', '动态口令不正确或已过期，请重新输入。', auth.info.message);
  err.twfid = nextTwfid;
  throw err;
}

async function login(options) {
  const {
    server, port, username, password, totpSecret, device, manualTwfid,
    log = () => {}, timeoutMs = 40000,
    requestCode = null,
    maxOtpAttempts = 3,
  } = options;
  if (!server) throw new AuthError('CONFIG', '服务器地址为空');

  if (manualTwfid) {
    log('尝试手动会话 TWFID');
    const rc = await fetchRcList({ server, port, twfid: manualTwfid, timeoutMs });
    if (rc.ok) return { twfid: manualTwfid, rcXml: rc.xml, via: 'manual-twfid' };
    log(`手动 TWFID 无效（HTTP ${rc.status}）`);
    if (!password) {
      throw new AuthError('TWFID_INVALID', '手动会话 TWFID 已失效，请更新或清除后使用账号密码登录。');
    }
  }

  if (!password) throw new AuthError('CONFIG', '密码为空');

  log(`连接网关 ${server}:${port}`);
  const authRes = await request({
    url: `https://${server}:${port}/por/login_auth.csp?apiversion=1`,
    headers: { 'User-Agent': 'EasyConnect_windows' },
    timeoutMs,
  });
  if (authRes.status !== 200) {
    throw new AuthError('LOGIN_AUTH', `网关返回 HTTP ${authRes.status}，请检查地址、端口和网络。`, authRes.body.slice(0, 300));
  }
  let twfid = tag(authRes.body, 'TwfID');
  const rsaKey = tag(authRes.body, 'RSA_ENCRYPT_KEY');
  const rsaExp = tag(authRes.body, 'RSA_ENCRYPT_EXP') || '65537';
  const csrf = tag(authRes.body, 'CSRF_RAND_CODE');
  const captcha = tag(authRes.body, 'RndImg');
  log(`登录握手：HTTP 200，${twfid ? '已取得会话' : '无会话'}${captcha === '1' ? '，需要图形验证码' : ''}`);
  if (!twfid || !rsaKey) {
    throw new AuthError('LOGIN_AUTH', '网关未返回预期的登录参数（可能不是 EasyConnect 网关）。', authRes.body.slice(0, 300));
  }
  if (captcha === '1') {
    throw new AuthError('CAPTCHA_REQUIRED', '该网关要求图形验证码。请先用官方客户端登录，再在「高级」中粘贴会话 TWFID。');
  }

  const encrypted = rsaEncrypt(rsaKey, rsaExp, password + (csrf ? `_${csrf}` : ''));
  const pswRes = await request({
    url: `https://${server}:${port}/por/login_psw.csp?anti_replay=1&encrypt=1`,
    method: 'POST',
    headers: {
      Cookie: `TWFID=${twfid}`,
      'User-Agent': 'EasyConnect_windows',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: form({
      svpn_rand_code: '',
      mitm: '',
      svpn_req_randcode: csrf,
      svpn_name: username,
      svpn_password: encrypted,
    }),
    timeoutMs,
  });
  let auth = parseAuthResult(pswRes.body);
  let info = auth.info;
  if (auth.twfid) twfid = auth.twfid;
  log(`密码校验：HTTP ${pswRes.status}${info.message ? `，${info.message}` : ''}${auth.nextService ? `，下一步 ${auth.nextService}` : ''}${auth.errorCode ? `（code ${auth.errorCode}）` : ''}`);
  if (pswRes.status !== 200) {
    throw new AuthError('PASSWORD_FAILED', `密码登录请求失败（HTTP ${pswRes.status}）。`, info.message);
  }

  let hidDone = false;
  let tokenDone = false;
  let radiusDone = false;
  let challengeSucceeded = false;
  for (let round = 0; round < 6; round++) {
    const challenge = challengeFromAuth(auth);
    if (!challenge) break;
    if (challenge.kind === 'sms') {
      throw new AuthError('SMS_REQUIRED', '该网关要求短信验证码。请用官方客户端登录后，在「高级」中粘贴会话 TWFID（本工具不处理短信）。');
    }
    if (challenge.kind === 'cert') {
      throw new AuthError('CERT_REQUIRED', '该网关要求证书登录，本工具暂不支持。');
    }
    if (challenge.kind === 'hid') {
      if (hidDone) throw new AuthError('HID_FAILED', '设备特征码校验后仍需 HID 认证。', info.message);
      if (!device || !device.hid) {
        throw new AuthError('HID_REQUIRED', '该网关要求设备特征码（HID）。请先在「设置 → 设备特征码」中从本机官方客户端提取，或导入特征码文件。');
      }
      const hid = await submitHid({ server, port, twfid, device, log });
      twfid = hid.twfid;
      hidDone = true;
      challengeSucceeded = true;
      auth = parseAuthResult(hid.body);
      info = auth.info;
      continue;
    }
    if (challenge.kind === 'token' || challenge.kind === 'radius') {
      const done = challenge.kind === 'token' ? tokenDone : radiusDone;
      const label = challenge.kind === 'token' ? '动态口令' : '令牌';
      if (done) throw new AuthError('AUTH_FAILED', `${label}校验后仍需认证。`, info.message);
      let lastError = '';
      let accepted = false;
      for (let attempt = 1; attempt <= maxOtpAttempts; attempt++) {
        let code = '';
        if (challenge.kind === 'token' && totpSecret) {
          const offsets = [0, -30000, 30000];
          try {
            code = totp(totpSecret, Date.now() + offsets[Math.min(attempt - 1, offsets.length - 1)]);
          } catch (err) {
            log(`已保存的 TOTP 密钥无效，改为手动输入：${err.message}`);
          }
        }
        if (!code) {
          if (!requestCode) {
            throw new AuthError('TOTP_REQUIRED', '该网关要求动态口令，但当前环境无法弹出输入框。');
          }
          code = await requestCode({
            kind: challenge.kind,
            message: info.challengeMsg || info.authInfo || (challenge.kind === 'token'
              ? '请输入 OTP App 当前显示的动态口令。'
              : '请输入令牌或动态口令。'),
            error: lastError,
            attempt,
            maxAttempts: maxOtpAttempts,
          });
          code = String(code || '').trim();
          if (!code) continue;
        }
        try {
          const result = await submitChallenge({ kind: challenge.kind, server, port, twfid, code, log, timeoutMs });
          twfid = result.twfid;
          auth = result.auth;
          info = auth.info;
          accepted = true;
          break;
        } catch (err) {
          if (!(err instanceof AuthError) || err.code !== 'CODE_INVALID') throw err;
          if (err.twfid) twfid = err.twfid;
          lastError = err.message;
          log(`${label}未通过（第 ${attempt}/${maxOtpAttempts} 次）`);
        }
      }
      if (!accepted) {
        throw new AuthError('TOTP_FAILED', lastError || '动态口令验证失败，请重新连接。');
      }
      challengeSucceeded = true;
      if (challenge.kind === 'token') tokenDone = true;
      else radiusDone = true;
      continue;
    }
    throw new AuthError('AUTH_UNSUPPORTED', `不支持的认证方式：${challenge.service || challenge.kind}`);
  }

  const hasAuthMarkers = auth.hasErrorCode || info.result !== '' || info.nextAuth !== '' || auth.nextService !== '' || info.twfid !== '';
  if (!challengeSucceeded && hasAuthMarkers) {
    if (auth.code >= AUTH_CODE.REDIRECT_START && auth.code < AUTH_CODE.REDIRECT_END) {
      throw new AuthError('AUTH_REDIRECT', '网关要求网页跳转完成认证，当前客户端暂不支持。', info.message);
    }
    if (auth.code === AUTH_CODE.NEXT_ACTION && auth.nextService) {
      throw new AuthError('AUTH_UNSUPPORTED', `不支持的下一步认证：${auth.nextService}`, info.message);
    }
    if (auth.code !== AUTH_CODE.SUCCESS && auth.code !== AUTH_CODE.NEXT_ACTION) {
      throw new AuthError('LOGIN_REJECTED', `登录被拒绝：${info.message || `code ${auth.errorCode || auth.code}`}`, info.message);
    }
  }

  const rc = await fetchRcList({ server, port, twfid, timeoutMs });
  if (!rc.ok) {
    throw new AuthError('RC_LIST', `登录后获取资源列表失败（HTTP ${rc.status}），会话可能未生效。`, info.message);
  }
  log(`登录成功，资源列表 ${rc.length} 字节`);
  return {
    twfid,
    rcXml: rc.xml,
    via: tokenDone ? 'password+token' : (radiusDone ? 'password+radius' : (hidDone ? 'password+hid' : 'password')),
  };
}

module.exports = {
  AuthError,
  login,
  fetchRcList,
  tag,
  summarize,
  rsaEncrypt,
  isHidChallenge,
  isSmsChallenge,
  isTotpChallenge,
  parseAuthResult,
  challengeFromAuth,
};
