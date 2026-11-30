'use strict';

const STATUS_TEXT = {
  stopped: '未连接',
  starting: '启动中',
  auth: '登录中',
  running: '已连接',
  stopping: '停止中',
  error: '异常',
};

function redactSensitive(text, { secrets = [], homeDir = '' } = {}) {
  let out = String(text ?? '');
  for (const secret of secrets) {
    if (secret && String(secret).length >= 6) out = out.split(String(secret)).join('<已隐藏>');
  }
  out = out
    .replace(/pNote=\S+/gi, 'pNote=<已隐藏>')
    .replace(/(TWFID|twfid)(\s*[=:]\s*)["']?[0-9a-fA-F]{8,}["']?/g, '$1$2<已隐藏>')
    .replace(/\b(hid|hardid)(\s*[=:]\s*)["']?[0-9a-fA-F]{16,}["']?/gi, '$1$2<已隐藏>')
    .replace(/\b([0-9A-F]{2}:){5}[0-9A-F]{2}\b/gi, '**:**:**:**:**:**')
    .replace(/(password|passwd|pwd|cookie|authorization)(["']?\s*[:=]\s*)["']?[^\s"',;}]+/gi, '$1$2<已隐藏>');
  if (homeDir) out = out.split(homeDir).join('<用户目录>');
  return out;
}

function table(headers, rows) {
  const lines = [`| ${headers.join(' | ')} |`, `| ${headers.map(() => '---').join(' | ')} |`];
  for (const row of rows) lines.push(`| ${row.map((v) => String(v ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ')).join(' | ')} |`);
  return lines.join('\n');
}

function buildPrompt(hint) {
  const issue = String(hint || '').trim();
  return [
    '你是 VPN Hub 的排障助手。VPN Hub 是一个基于 LinkHive 的桌面工具：每个 VPN 网关启动一个本地代理进程（只监听 127.0.0.1），登录后按网关返回的资源生成 PAC，自动接管 Windows 系统代理；支持 EasyConnect / aTrust、密码 / 设备特征码（HID）/ TOTP 登录。',
    '',
    issue ? `我遇到的问题是：${issue}` : '我遇到的问题是：请根据诊断包判断是否有异常。',
    '',
    '下面是一份脱敏诊断包。请按以下要求分析：',
    '1. 先用 2-4 句话总结当前状态（哪些实例在线/异常，系统代理是否接管）。',
    '2. 按可能性从高到低列出原因，并引用诊断包中的具体证据（状态、错误信息、日志关键字）。',
    '3. 给出逐步可执行的修复操作（优先在 VPN Hub 界面或 Windows 设置中完成），每一步写明预期结果。',
    '4. 如果信息不足，只列出需要补充的一两项信息；不要索要密码、TWFID、设备特征码、短信/动态验证码等凭据。',
    '5. 不要建议关闭杀毒软件/防火墙、安装来源不明的软件，或违反单位网络管理规定的操作。',
    '6. 用中文回答，保持简洁。',
    '',
    '注意：诊断包中的密码、会话令牌、设备特征码已被隐藏；日志中的内网 IP 是排障所需，请勿在回答中扩散。',
  ].join('\n');
}

function buildDiagnostics({ state, logs = {}, secrets = [], hint = '', env = {} }) {
  const redact = (text) => redactSensitive(text, { secrets, homeDir: env.homeDir });
  const now = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}`;
  const runtime = state.runtime || {};
  const proxy = state.proxy || {};
  const pac = state.pac || {};
  const settings = state.settings || {};
  const device = state.deviceProfile || {};

  const lines = [];
  lines.push('# VPN Hub 诊断包');
  lines.push('');
  lines.push(`- 生成时间：${now.toISOString()}`);
  lines.push(`- 应用版本：${state.appVersion || '-'}${env.isPackaged ? '（安装版）' : '（开发版）'}`);
  lines.push(`- 代理内核：linkhive ${state.binaryVersion || '(未检测)'}`);
  lines.push(`- 系统：${env.platform || process.platform} ${env.release || ''} ${env.arch || process.arch} · Electron ${env.electron || process.versions.electron || '-'}`);
  lines.push(`- 数据目录：${redact(state.dataDir || '')}`);
  lines.push('');

  lines.push('## 实例状态');
  lines.push('');
  lines.push(table(
    ['名称', '状态', '网关', '认证', '资源', 'SOCKS/HTTP', '优先级', '错误'],
    (state.instances || []).map((inst) => {
      const rt = runtime[inst.id] || {};
      return [
        inst.name || '-',
        STATUS_TEXT[rt.status] || rt.status || '-',
        `${inst.server}:${inst.serverPort}`,
        rt.lastAuth || '-',
        rt.resources ? `${rt.resources.ranges} 网段 / ${rt.resources.domains} 域名` : '未同步',
        `${inst.socksPort}/${inst.httpPort}`,
        inst.priority,
        rt.error || '',
      ];
    }),
  ));
  lines.push('');

  lines.push('## 系统代理与 PAC');
  lines.push('');
  lines.push(`- AutoConfigURL：${redact(proxy.autoConfigUrl || '(空)')}`);
  lines.push(`- 由 VPN Hub 接管：${proxy.ours ? '是' : '否'}`);
  lines.push(`- 接管备份存在：${proxy.backupExists ? '是' : '否'}`);
  lines.push(`- 系统代理服务器：${redact(proxy.proxyServer || '(无)')}`);
  lines.push(`- PAC 服务：127.0.0.1:${pac.port || '-'}，${(pac.rules && pac.rules.ranges) || 0} 网段 / ${(pac.rules && pac.rules.domains) || 0} 域名 / ${(pac.rules && ((pac.rules.manualIp || 0) + (pac.rules.manualDomain || 0))) || 0} 手动规则，${pac.bytes || 0} 字节`);
  if ((pac.overlaps || []).length) {
    lines.push(`- 网段冲突：${pac.overlaps.slice(0, 6).map((o) => `${o.pair} → ${o.winner}（${o.overlapText}）`).join('；')}`);
  }
  lines.push('');

  lines.push('## 设置（脱敏）');
  lines.push('');
  lines.push('```json');
  lines.push(JSON.stringify({
    autoSystemProxy: settings.autoSystemProxy,
    protectProxy: settings.protectProxy,
    restoreOnExit: settings.restoreOnExit,
    launchAtLogin: settings.launchAtLogin,
    autoConnect: settings.autoConnect,
    closeToTray: settings.closeToTray,
    debugLogs: settings.debugLogs,
    bindInterface: settings.bindInterface || '',
    extraDirect: settings.extraDirect || [],
    pacPort: settings.pacPort,
    deviceProfile: device.present ? `已配置（${device.source || '未知来源'}，${device.updatedAt || ''}）` : '未配置',
    mcpEnabled: settings.mcpEnabled,
  }, null, 2));
  lines.push('```');
  lines.push('');

  if ((state.adapters || []).length) {
    lines.push('## 环境网卡');
    lines.push('');
    for (const adapter of state.adapters) lines.push(`- ${redact(adapter)}`);
    lines.push('');
  }

  lines.push('## 实例详情与日志');
  for (const inst of state.instances || []) {
    const rt = runtime[inst.id] || {};
    lines.push('');
    lines.push(`### ${inst.name || inst.id}`);
    lines.push('');
    lines.push(`- 网关：${inst.server}:${inst.serverPort}（${inst.protocol}）`);
    lines.push(`- 账号：${inst.username || '-'}`);
    lines.push(`- 状态：${STATUS_TEXT[rt.status] || rt.status || '-'}${rt.error ? `，错误：${rt.error}` : ''}`);
    lines.push(`- 认证方式：${rt.lastAuth || '-'}；会话：${rt.hasSession ? '已建立' : '无'}`);
    lines.push(`- 端口：SOCKS 127.0.0.1:${inst.socksPort} / HTTP 127.0.0.1:${inst.httpPort}`);
    if ((inst.extraRoutes || []).length) lines.push(`- 补充网段：${inst.extraRoutes.join('、')}`);
    if ((inst.forwards || []).length) lines.push(`- 端口转发：${inst.forwards.map((f) => `${f.type} ${f.localPort}→${f.remote}`).join('；')}`);
    const logText = logs[inst.id] || '';
    lines.push('');
    lines.push('最近日志：');
    lines.push('');
    lines.push('```text');
    lines.push(redact(logText || '（暂无日志）'));
    lines.push('```');
  }

  const markdown = redact(lines.join('\n'));
  const prompt = buildPrompt(hint);
  return {
    prompt,
    markdown,
    fullText: `${prompt}\n\n---\n\n${markdown}`,
    filename: `vpn-hub-diag-${stamp}.md`,
  };
}

module.exports = { buildDiagnostics, buildPrompt, redactSensitive };