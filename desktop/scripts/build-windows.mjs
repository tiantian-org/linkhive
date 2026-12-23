#!/usr/bin/env node
// One-click Windows packaging for VPN Hub (Wails v2).
//
// Produces two artifacts in desktop/dist:
//   VPNHub-Setup-<version>.exe       NSIS user-scope installer (bundles linkhive.exe)
//   VPNHub-<version>-portable.zip    portable directory archive (bundles linkhive.exe)
//
// Usage: node scripts/build-windows.mjs [--skip-tests] [--version <tag>]
// Version precedence: --version <tag> > VERSION env > wails.json info.productVersion.

import { spawnSync } from 'node:child_process';
import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';

import {
  buildCompressArchiveScript,
  buildListZipEntriesScript,
  findMissingEntries,
  kernelBuildArgs,
  resolveArtifactPaths,
  resolveVersion,
  wailsBuildArgs,
} from './version.mjs';

export { findMissingEntries, resolveVersion } from './version.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const desktopRoot = resolve(here, '..');
const repoRoot = resolve(desktopRoot, '..');
const wailsJsonPath = join(desktopRoot, 'wails.json');
const distDir = join(desktopRoot, 'dist');

function run(command, args, cwd) {
  console.log(`> ${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, {
    cwd,
    stdio: 'inherit',
    shell: false,
    env: process.env,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`${command} exited with status ${result.status}`);
  }
}

function capture(command, args, cwd) {
  const result = spawnSync(command, args, {
    cwd,
    encoding: 'utf8',
    shell: false,
    env: process.env,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} exited with status ${result.status}: ${result.stderr || result.stdout}`);
  }
  return result.stdout || '';
}

function find7z() {
  if (process.env.SEVEN_ZIP && existsSync(process.env.SEVEN_ZIP)) return process.env.SEVEN_ZIP;
  const lookup = spawnSync('where.exe', ['7z'], { encoding: 'utf8', shell: false });
  if (lookup.status === 0 && lookup.stdout) {
    const first = lookup.stdout.split(/\r?\n/).find(Boolean);
    if (first && existsSync(first.trim())) return first.trim();
  }
  const standard = 'C:\\Program Files\\7-Zip\\7z.exe';
  return existsSync(standard) ? standard : null;
}

const sleep = (ms) => new Promise((resolvePromise) => setTimeout(resolvePromise, ms));

async function compressPortableZip(unpackedDir, zipPath) {
  if (process.platform !== 'win32') {
    run('zip', ['-rq', zipPath, '.'], unpackedDir);
    return;
  }
  const script = buildCompressArchiveScript(unpackedDir, zipPath);
  const attempts = 5;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], desktopRoot);
      return;
    } catch (error) {
      if (attempt === attempts) throw error;
      console.warn(`[build-windows] Compress-Archive failed (attempt ${attempt}/${attempts}), retrying in 1.5s: ${error.message}`);
      await sleep(1500);
    }
  }
}

function assertContents(actualEntriesText, required, label) {
  const missing = findMissingEntries(actualEntriesText, required);
  if (missing.length > 0) {
    throw new Error(`${label} is missing required entries: ${missing.join(', ')}`);
  }
}

async function main() {
  const skipTests = process.argv.includes('--skip-tests');
  const originalWailsJson = await readFile(wailsJsonPath);
  const wailsConfig = JSON.parse(originalWailsJson.toString('utf8'));
  const { rawTag, cleanVersion } = resolveVersion({
    argv: process.argv.slice(2),
    env: process.env,
    defaultVersion: wailsConfig.info?.productVersion || '0.3.0',
  });
  const paths = resolveArtifactPaths(desktopRoot, cleanVersion);

  console.log(`[build-windows] kernel tag=${rawTag}, cleanVersion=${cleanVersion}`);

  if (!skipTests) {
    run('go', ['test', './...'], repoRoot);
    run('go', ['test', './...'], desktopRoot);
    run('node', ['--test', 'scripts/hub-bridge.test.mjs', 'scripts/build-windows.test.mjs'], desktopRoot);
  }

  await rm(distDir, { recursive: true, force: true });
  await mkdir(distDir, { recursive: true });
  await mkdir(dirname(paths.kernelOut), { recursive: true });

  // 1. Kernel: the root package builds linkhive.exe into desktop/resources/bin (absolute path).
  run('go', kernelBuildArgs(rawTag, paths.kernelOut), repoRoot);

  // 2. Frontend: copy src/renderer + hub-bridge.js into frontend/dist.
  run('node', ['scripts/prepare-frontend.mjs'], desktopRoot);

  // 3. Single Wails build for app + user-scope NSIS installer. project.nsi reads
  // INFO_PRODUCTVERSION from wails.json via wails_tools.nsh, so pass cleanVersion via
  // a temporary wails.json update and always restore the exact original bytes.
  let builtInstaller = paths.installerBuilt;
  try {
    const updatedConfig = { ...wailsConfig, info: { ...wailsConfig.info, productVersion: cleanVersion } };
    await writeFile(wailsJsonPath, `${JSON.stringify(updatedConfig, null, 2)}\n`, 'utf8');
    run('wails', wailsBuildArgs(cleanVersion), desktopRoot);
  } finally {
    await writeFile(wailsJsonPath, originalWailsJson);
  }

  if (!existsSync(paths.installerBuilt)) {
    builtInstaller = paths.installerFallback;
  }
  if (!existsSync(builtInstaller)) {
    throw new Error(`NSIS installer not found at ${paths.installerBuilt} or ${paths.installerFallback}`);
  }

  // Copy Setup out of build/bin before building the portable zip; do NOT delete dist afterwards.
  await cp(builtInstaller, paths.setupOut);

  const sevenZip = find7z();
  if (sevenZip) {
    const listing = capture(sevenZip, ['l', paths.setupOut], desktopRoot);
    assertContents(listing, ['VPNHub.exe', 'resources/bin/linkhive.exe'], 'NSIS installer');
  } else {
    console.warn('[build-windows] 7z not found; skipping installer payload listing check (makensis File check still applies).');
  }

  // 4. Portable zip: stage bundled kernel into build/bin and compress without the Setup exe.
  await mkdir(dirname(paths.portableKernelDest), { recursive: true });
  await cp(paths.kernelOut, paths.portableKernelDest);
  await compressPortableZip(paths.buildBinDir, paths.zipOut);

  if (process.platform === 'win32') {
    const zipEntries = capture(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', buildListZipEntriesScript(paths.zipOut)],
      desktopRoot,
    );
    assertContents(zipEntries, ['VPNHub.exe', 'resources/bin/linkhive.exe'], 'Portable zip');
  }

  console.log(`\nPackaging complete:\n  ${paths.setupOut}\n  ${paths.zipOut}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((error) => {
    console.error('[build-windows] failed:', error.message);
    process.exitCode = 1;
  });
}
