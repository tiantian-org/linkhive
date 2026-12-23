#!/usr/bin/env node
// One-click Windows packaging for VPN Hub (Wails v2).
//
// Produces two artifacts in desktop/dist:
//   VPNHub-Setup-<version>.exe       NSIS user-scope installer
//   VPNHub-<version>-portable.zip    portable directory archive
//
// Usage: node scripts/build-windows.mjs [--skip-tests]

import { spawnSync } from 'node:child_process';
import { cp, mkdir, readFile, rename, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const desktopRoot = resolve(here, '..');
const repoRoot = resolve(desktopRoot, '..');
const distDir = join(desktopRoot, 'dist');
const binDir = join(desktopRoot, 'resources', 'bin');
const skipTests = process.argv.includes('--skip-tests');

function run(command, args, cwd) {
  console.log(`> ${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, {
    cwd,
    stdio: 'inherit',
    shell: process.platform === 'win32',
    env: process.env,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`${command} exited with status ${result.status}`);
  }
}

async function main() {
  const version = JSON.parse(await readFile(join(desktopRoot, 'wails.json'), 'utf8'))
    .info.productVersion;

  if (!skipTests) {
    run('go', ['test', './...'], repoRoot);
    run('go', ['test', './...'], desktopRoot);
    run('node', ['--test', 'scripts/hub-bridge.test.mjs'], desktopRoot);
  }

  await rm(distDir, { recursive: true, force: true });
  await mkdir(distDir, { recursive: true });
  await mkdir(binDir, { recursive: true });

  // 1. Kernel: the root package builds linkhive.exe.
  const versionFlags = `-s -w -X main.linkhiveVersion=${version}`;
  run('go', ['build', '-trimpath', '-ldflags', versionFlags, '-o', 'resources/bin/linkhive.exe', '.'], repoRoot);

  // 2. Frontend: copy src/renderer + hub-bridge.js into frontend/dist.
  run('node', ['scripts/prepare-frontend.mjs'], desktopRoot);

  // 3. NSIS installer (uses build/windows/installer/project.nsi).
  run('wails', ['build', '-clean', '-platform', 'windows/amd64', '-nsis', '-o', 'VPNHub.exe'], desktopRoot);
  const installer = join(desktopRoot, 'build', 'bin', `VPNHub-Setup-${version}.exe`);
  const installerFallback = join(desktopRoot, 'build', 'bin', 'VPNHub-amd64-installer.exe');
  const setupOut = join(distDir, `VPNHub-Setup-${version}.exe`);
  const source = existsSync(installer) ? installer : installerFallback;
  if (!existsSync(source)) {
    throw new Error(`NSIS installer not found at ${installer} or ${installerFallback}`);
  }
  await cp(source, setupOut);

  // 4. Portable build: zip the unpacked application directory.
  run('wails', ['build', '-clean', '-platform', 'windows/amd64', '-o', 'VPNHub.exe'], desktopRoot);
  const unpacked = join(desktopRoot, 'build', 'bin');
  const zipOut = join(distDir, `VPNHub-${version}-portable`);
  if (process.platform === 'win32') {
    const ps = `
      $src = '${unpacked}'
      $dst = '${zipOut}.zip'
      if (Test-Path $dst) { Remove-Item $dst -Force }
      Compress-Archive -Path (Join-Path $src '*') -DestinationPath $dst -CompressionLevel Optimal
    `;
    run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], desktopRoot);
  } else {
    run('zip', ['-rq', `${zipOut}.zip`, '.'], unpacked);
  }

  console.log(`\nPackaging complete:\n  ${setupOut}\n  ${zipOut}.zip`);
}

main().catch((error) => {
  console.error('[build-windows] failed:', error.message);
  process.exitCode = 1;
});
