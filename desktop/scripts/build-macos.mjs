#!/usr/bin/env node
// One-click macOS packaging for VPN Hub (Wails v2, native WebKit WKWebView).
//
// Produces in desktop/dist:
//   VPNHub-<version>-<arch>-mac.dmg   UDZO disk image (VPN Hub.app + Applications link)
//   VPNHub-<version>-<arch>-mac.zip   ditto zip preserving permissions and resource forks
//
// Usage: node scripts/build-macos.mjs [--skip-tests] [--arch arm64|amd64] [--version <tag>]

import { execFileSync, spawnSync } from 'node:child_process';
import { chmod, cp, mkdir, mkdtemp, readFile, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';

import {
  findMissingEntries,
  kernelBuildArgs,
  parseMacArch,
  resolveMacArtifactPaths,
  resolveVersion,
  wailsAppBundleBuiltPath,
  wailsMacBuildArgs,
} from './version.mjs';

export { parseMacArch, resolveMacArtifactPaths, wailsMacBuildArgs } from './version.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const desktopRoot = resolve(here, '..');
const repoRoot = resolve(desktopRoot, '..');
const wailsJsonPath = join(desktopRoot, 'wails.json');
const distDir = join(desktopRoot, 'dist');

function run(command, args, cwd, extraEnv) {
  console.log(`> ${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, {
    cwd,
    stdio: 'inherit',
    shell: false,
    env: extraEnv ? { ...process.env, ...extraEnv } : process.env,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`${command} exited with status ${result.status}`);
  }
}

function capture(command, args, cwd) {
  return execFileSync(command, args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 16 * 1024 * 1024,
  });
}

function assertContents(actualEntriesText, required, label) {
  const missing = findMissingEntries(actualEntriesText, required);
  if (missing.length > 0) {
    throw new Error(`${label} is missing required entries: ${missing.join(', ')}`);
  }
}

export function canExecuteTargetArch(targetArch, hostProcessArch = process.arch) {
  const target = parseMacArch(['--arch', targetArch], 'arm64');
  const host = parseMacArch([], hostProcessArch);
  return target === host;
}

export function lipoArchName(goArch) {
  const normalized = parseMacArch(['--arch', goArch], 'arm64');
  return normalized === 'amd64' ? 'x86_64' : normalized;
}

export function lipoArchMatches(lipoOutput, expectedArch) {
  return String(lipoOutput).trim().split(/\s+/).includes(lipoArchName(expectedArch));
}

function verifyBinaryArch(binaryPath, expectedArch, label) {
  const out = capture('/usr/bin/lipo', ['-archs', binaryPath], desktopRoot);
  if (!lipoArchMatches(out, expectedArch)) {
    throw new Error(`${label} architecture mismatch: expected ${expectedArch}, lipo reported ${out.trim()}`);
  }
}

export const guideFileName = '首次打开说明.html';

export function firstOpenGuideHtml() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VPN Hub · macOS 首次打开指南</title>
<style>
  body { margin: 0; padding: 40px 20px; background: #f6f7f5; color: #1d2521; font: 15px/1.65 -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif; }
  main { max-width: 680px; margin: 0 auto; }
  h1 { font-size: 24px; margin: 0 0 6px; }
  h2 { font-size: 17px; margin: 0 0 10px; }
  p { margin: 8px 0; }
  ol { margin: 8px 0 14px; padding-left: 22px; }
  li { margin: 6px 0; }
  .sub { color: #5c6660; margin-bottom: 22px; }
  .card { background: #fff; border: 1px solid #dfe4e0; border-radius: 12px; padding: 22px 24px; margin-bottom: 18px; }
  a.btn, button.btn { display: inline-block; background: #146c43; color: #fff; border: 0; border-radius: 8px; padding: 10px 18px; font-size: 15px; font-weight: 600; text-decoration: none; cursor: pointer; }
  a.btn:hover, button.btn:hover { background: #0f5736; }
  code.cmd { display: block; background: #f2f4f3; border: 1px solid #e2e7e4; border-radius: 6px; padding: 10px 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; word-break: break-all; margin: 10px 0; user-select: all; }
  .tip { background: #fff8e6; border: 1px solid #f0dfa8; border-radius: 10px; padding: 12px 16px; font-size: 14px; color: #5d4b14; margin-top: 18px; }
  .muted { color: #6a736d; font-size: 13px; }
</style>
</head>
<body>
<main>
  <h1>VPN Hub for macOS</h1>
  <p class="sub">首次打开指南 · 只需放行一次，以后双击即可正常启动</p>

  <p>安装包已内置全部运行组件，仅因未购买 Apple 开发者证书做公证，从浏览器/网盘下载后首次启动会被 macOS 安全机制（Gatekeeper）拦截。任选下面一种方式处理即可。</p>

  <div class="card">
    <h2>方法一：纯鼠标放行（不用打开终端）</h2>
    <ol>
      <li>回到安装窗口，把 <strong>VPN Hub</strong> 拖进 <strong>Applications</strong> 文件夹。</li>
      <li>先双击一次 <strong>VPN Hub</strong>。如果弹出“无法验证开发者”提示，点「完成 / 好」关闭即可（这一步让系统把它记入安全列表）。</li>
      <li>点击下方按钮直达系统设置面板：<br><br>
        <a class="btn" href="x-apple.systempreferences:com.apple.settings.PrivacySecurity">打开「系统设置 → 隐私与安全性」</a>
      </li>
      <li>在该设置页<strong>滚动到最底部的「安全性」区域</strong>，找到关于 VPN Hub 的拦截提示，点击<strong>「仍要打开」</strong>，用 Touch ID 或开机密码确认后再点「打开」。</li>
    </ol>
    <p class="muted">提示：macOS 15 及之后系统已取消「右键 → 打开」直接跳过拦截的功能，请走上面的「仍要打开」入口。</p>
  </div>

  <div class="card">
    <h2>方法二：终端命令（一键复制，适合已经放进应用程序的情况）</h2>
    <p>复制下面这条命令（也可自行删除 <code>com.apple.quarantine</code> 标记，无需 sudo）：</p>
    <code class="cmd" id="cmd">xattr -dr com.apple.quarantine "/Applications/VPN Hub.app"</code>
    <button class="btn" id="copyBtn" type="button">复制这条命令</button>
    <ol style="margin-top:12px">
      <li>按 <code>Cmd + 空格</code> 输入「终端」并回车，打开「终端」App。</li>
      <li>按 <code>Cmd + V</code> 粘贴后回车（正常执行没有任何输出）。如果提示权限不足，在命令最前面加上 <code>sudo </code> 再执行并输入开机密码。</li>
      <li>回到「应用程序」双击 <strong>VPN Hub</strong> 即可直接打开。</li>
    </ol>
  </div>

  <div class="tip">
    <strong>提示“VPN Hub 已损坏，应将其移到废纸篓”？</strong><br>
    这不是文件坏了，而是未公证应用带隔离属性时的常见提示，执行方法二中的命令清除隔离属性后即可正常打开。
  </div>
</main>
<script>
(function () {
  var btn = document.getElementById('copyBtn');
  var text = document.getElementById('cmd').textContent;
  btn.addEventListener('click', function () {
    function done(ok) { btn.textContent = ok ? '已复制 ✓' : '复制失败，请手动选中上方命令复制'; }
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      done(ok);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
    } else {
      fallback();
    }
  });
})();
</script>
</body>
</html>
`;
}

export async function verifyMountedDmg(dmgPath, arch) {
  const mountDir = await mkdtemp(join(tmpdir(), 'vpnhub-dmg-mnt-'));
  let attached = false;
  try {
    for (let attempt = 1; attempt <= 3; attempt++) {
      const result = spawnSync('hdiutil', ['attach', '-nobrowse', '-readonly', '-mountpoint', mountDir, dmgPath], {
        cwd: desktopRoot,
        stdio: 'inherit',
        shell: false,
      });
      if (result.status === 0) {
        attached = true;
        break;
      }
      if (attempt < 3) {
        spawnSync('/bin/sleep', ['2']);
      }
    }
    if (!attached) {
      throw new Error(`Failed to mount DMG after retries: ${dmgPath}`);
    }
    const mountedApp = join(mountDir, 'VPN Hub.app');
    const mountedKernel = join(mountedApp, 'Contents', 'Resources', 'bin', 'linkhive');
    if (!existsSync(join(mountedApp, 'Contents', 'MacOS', 'VPNHub'))) {
      throw new Error('Mounted DMG is missing VPN Hub.app/Contents/MacOS/VPNHub');
    }
    if (!existsSync(mountedKernel)) {
      throw new Error('Mounted DMG is missing Contents/Resources/bin/linkhive');
    }
    if (!existsSync(join(mountDir, guideFileName))) {
      throw new Error(`Mounted DMG is missing ${guideFileName}`);
    }
    verifyBinaryArch(mountedKernel, arch, 'DMG bundled kernel');
    if (canExecuteTargetArch(arch)) {
      const versionOutput = capture(mountedKernel, ['--version'], mountDir).trim();
      console.log(`[build-macos] bundled kernel in DMG (${arch}): ${versionOutput}`);
    } else {
      console.log(`[build-macos] cross-built DMG kernel (${arch}) verified via lipo`);
    }
  } finally {
    if (attached) {
      try {
        capture('hdiutil', ['detach', '-force', mountDir], desktopRoot);
      } catch (error) {
        console.warn(`[build-macos] warning: failed to detach DMG mountpoint ${mountDir}: ${error.message}`);
      }
    }
    await rm(mountDir, { recursive: true, force: true });
  }
}

async function main() {
  const skipTests = process.argv.includes('--skip-tests');
  const arch = parseMacArch(process.argv.slice(2));
  const originalWailsJson = await readFile(wailsJsonPath);
  const wailsConfig = JSON.parse(originalWailsJson.toString('utf8'));
  const { rawTag, cleanVersion } = resolveVersion({
    argv: process.argv.slice(2),
    env: process.env,
    defaultVersion: wailsConfig.info?.productVersion || '0.3.0',
  });
  const paths = resolveMacArtifactPaths(desktopRoot, cleanVersion, arch);
  const wailsBin = process.env.WAILS_BIN || 'wails';

  console.log(`[build-macos] kernel tag=${rawTag}, cleanVersion=${cleanVersion}, arch=${arch}`);

  if (!skipTests) {
    run('go', ['test', './...'], repoRoot);
    run('go', ['test', './...'], desktopRoot);
    run('node', ['--test', 'scripts/hub-bridge.test.mjs', 'scripts/build-windows.test.mjs', 'scripts/build-macos.test.mjs'], desktopRoot);
  }

  await rm(distDir, { recursive: true, force: true });
  await mkdir(distDir, { recursive: true });
  await mkdir(dirname(paths.kernelOut), { recursive: true });

  // 1. Kernel: static (CGO disabled) darwin binary for the target architecture.
  run('go', kernelBuildArgs(rawTag, paths.kernelOut), repoRoot, {
    CGO_ENABLED: '0',
    GOOS: 'darwin',
    GOARCH: arch,
  });
  await chmod(paths.kernelOut, 0o755);

  // 2. Wails build: native WKWebView .app bundle. frontend:build in wails.json
  //    runs scripts/prepare-frontend.mjs from desktop/.
  const wailsApp = wailsAppBundleBuiltPath(desktopRoot);
  try {
    const updatedConfig = { ...wailsConfig, info: { ...wailsConfig.info, productVersion: cleanVersion } };
    await writeFile(wailsJsonPath, `${JSON.stringify(updatedConfig, null, 2)}\n`, 'utf8');
    run(wailsBin, wailsMacBuildArgs(cleanVersion, arch), desktopRoot);
  } finally {
    await writeFile(wailsJsonPath, originalWailsJson);
  }

  if (!existsSync(wailsApp)) {
    throw new Error(`Wails app bundle not found at ${wailsApp}`);
  }
  if (wailsApp !== paths.appBundle) {
    await rm(paths.appBundle, { recursive: true, force: true });
    await rename(wailsApp, paths.appBundle);
  }
  if (!existsSync(paths.appExec)) {
    throw new Error(`App executable missing after bundle packaging: ${paths.appExec}`);
  }

  // 3. Bundle kernel into Contents/Resources/bin/linkhive and re-seal bundle signature
  //    (adding files after Wails' self-sign would otherwise break the seal).
  await mkdir(dirname(paths.kernelInBundle), { recursive: true });
  await cp(paths.kernelOut, paths.kernelInBundle);
  await chmod(paths.kernelInBundle, 0o755);
  run('/usr/bin/codesign', ['--force', '--deep', '--sign', '-', paths.appBundle], desktopRoot);
  verifyBinaryArch(paths.appExec, arch, 'App executable');
  verifyBinaryArch(paths.kernelInBundle, arch, 'Bundled kernel');
  if (canExecuteTargetArch(arch)) {
    const kernelVersionOutput = capture(paths.kernelInBundle, ['--version'], desktopRoot).trim();
    console.log(`[build-macos] bundled kernel: ${kernelVersionOutput}`);
  } else {
    console.log(`[build-macos] cross-built ${arch} app and kernel verified via lipo`);
  }

  // 4. ZIP via ditto (preserves symlinks, modes and resource forks).
  run('ditto', ['-c', '-k', '--sequesterRsrc', '--keepParent', paths.appBundle, paths.zipOut], desktopRoot);
  const zipEntries = capture('zipinfo', ['-1', paths.zipOut], desktopRoot).replace(/\\/g, '/');
  assertContents(zipEntries, [
    'VPN Hub.app/Contents/MacOS/VPNHub',
    'VPN Hub.app/Contents/Resources/bin/linkhive',
  ], 'macOS zip');

  // 5. DMG with VPN Hub.app and Applications symlink.
  const stagingDir = await mkdtemp(join(tmpdir(), 'vpnhub-dmg-src-'));
  try {
    await cp(paths.appBundle, join(stagingDir, 'VPN Hub.app'), { recursive: true });
    await symlink('/Applications', join(stagingDir, 'Applications'));
    await writeFile(join(stagingDir, guideFileName), firstOpenGuideHtml(), 'utf8');
    run('hdiutil', ['create', '-volname', 'VPN Hub', '-srcfolder', stagingDir, '-ov', '-format', 'UDZO', paths.dmgOut], desktopRoot);
  } finally {
    await rm(stagingDir, { recursive: true, force: true });
  }

  await verifyMountedDmg(paths.dmgOut, arch);

  console.log(`\nmacOS packaging complete:\n  ${paths.dmgOut}\n  ${paths.zipOut}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((error) => {
    console.error('[build-macos] failed:', error.message);
    process.exitCode = 1;
  });
}
