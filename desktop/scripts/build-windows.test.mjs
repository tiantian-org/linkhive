import test from 'node:test';
import assert from 'node:assert/strict';
import { isAbsolute, join } from 'node:path';

import {
  buildCompressArchiveScript,
  findMissingEntries,
  kernelBuildArgs,
  resolveArtifactPaths,
  resolveVersion,
  wailsBuildArgs,
} from './version.mjs';

test('resolveVersion falls back to wails.json productVersion when no tag is given', () => {
  assert.deepEqual(
    resolveVersion({ argv: [], env: {}, defaultVersion: '0.3.0' }),
    { rawTag: '0.3.0', cleanVersion: '0.3.0' },
  );
  assert.deepEqual(
    resolveVersion({ argv: ['--skip-tests'], env: { VERSION: '' }, defaultVersion: '0.3.0' }),
    { rawTag: '0.3.0', cleanVersion: '0.3.0' },
  );
});

test('resolveVersion prefers --version over VERSION and keeps raw tag for kernel ldflags', () => {
  assert.deepEqual(
    resolveVersion({ argv: ['--version', 'v0.3.2'], env: { VERSION: 'v9.9.9' }, defaultVersion: '0.3.0' }),
    { rawTag: 'v0.3.2', cleanVersion: '0.3.2' },
  );
  assert.deepEqual(
    resolveVersion({ argv: [], env: { VERSION: 'v0.4.0-rc.1' }, defaultVersion: '0.3.0' }),
    { rawTag: 'v0.4.0-rc.1', cleanVersion: '0.4.0' },
  );
  assert.deepEqual(
    resolveVersion({ argv: ['--version=v1.2+build.5'], env: {}, defaultVersion: '0.3.0' }),
    { rawTag: 'v1.2+build.5', cleanVersion: '1.2.0' },
  );
});

test('resolveVersion rejects malformed versions', () => {
  assert.throws(() => resolveVersion({ argv: ['--version', 'vabc'], env: {}, defaultVersion: '0.3.0' }), /Invalid version/);
  assert.throws(() => resolveVersion({ argv: ['--version'], env: {}, defaultVersion: '0.3.0' }), /Invalid version|--version/);
});

test('kernelBuildArgs writes kernel to absolute desktop/resources/bin path with raw tag', () => {
  const desktopRoot = join(process.cwd(), 'desktop');
  const paths = resolveArtifactPaths(desktopRoot, '0.3.1');
  const args = kernelBuildArgs('v0.3.1', paths.kernelOut);
  const outIdx = args.indexOf('-o');
  assert.ok(outIdx !== -1, 'go build must pass -o');
  assert.ok(isAbsolute(args[outIdx + 1]), 'kernel -o path must be absolute');
  assert.equal(args[outIdx + 1], join(desktopRoot, 'resources', 'bin', 'linkhive.exe'));
  const ldIdx = args.indexOf('-ldflags');
  assert.match(args[ldIdx + 1], /-X main\.linkhiveVersion=v0\.3\.1/);
});

test('wailsBuildArgs runs a single clean NSIS user-scope build with appVersion ldflags', () => {
  const args = wailsBuildArgs('0.3.1');
  assert.deepEqual(
    args,
    [
      'build',
      '-clean',
      '-platform', 'windows/amd64',
      '-nsis',
      '-o', 'VPNHub.exe',
      '-installscope', 'user',
      '-ldflags', '-X main.appVersion=0.3.1',
    ],
  );
});

test('resolveArtifactPaths locates setup, zip and portable kernel in the right folders', () => {
  const desktopRoot = join(process.cwd(), 'desktop');
  const paths = resolveArtifactPaths(desktopRoot, '0.3.1');
  assert.equal(paths.kernelOut, join(desktopRoot, 'resources', 'bin', 'linkhive.exe'));
  assert.equal(paths.installerBuilt, join(desktopRoot, 'build', 'bin', 'VPNHub-Setup-0.3.1.exe'));
  assert.equal(paths.installerFallback, join(desktopRoot, 'build', 'bin', 'VPNHub-amd64-installer.exe'));
  assert.equal(paths.portableKernelDest, join(desktopRoot, 'build', 'bin', 'resources', 'bin', 'linkhive.exe'));
  assert.equal(paths.setupOut, join(desktopRoot, 'dist', 'VPNHub-Setup-0.3.1.exe'));
  assert.equal(paths.zipOut, join(desktopRoot, 'dist', 'VPNHub-0.3.1-portable.zip'));
});

test('buildCompressArchiveScript escapes single quotes and excludes setup installer from zip', () => {
  const script = buildCompressArchiveScript("D:\\build's\\bin", "D:\\out's\\VPNHub-0.3.1-portable.zip");
  assert.ok(script.includes("'D:\\build''s\\bin'"), 'unpacked dir single quotes must be doubled');
  assert.ok(script.includes("'D:\\out''s\\VPNHub-0.3.1-portable.zip'"), 'zip path single quotes must be doubled');
  assert.ok(script.includes('Compress-Archive'));
  assert.ok(script.includes('VPNHub-Setup-*.exe'));
  assert.ok(script.includes('VPNHub-amd64-installer.exe'));
});

test('findMissingEntries matches nested kernel and exe entries in 7z and zip listings', () => {
  const sevenZOutput = [
    '   Date      Time    Attr         Size   Compressed  Name',
    '------------------- ----- ------------ ------------  ------------------------',
    '2026-12-23 10:00:00 ....A     10000000      8000000  VPNHub.exe',
    '2026-12-23 10:00:00 ....A     12000000      5000000  resources\\bin\\linkhive.exe',
    '------------------- ----- ------------ ------------  ------------------------',
  ].join('\r\n');
  assert.deepEqual(findMissingEntries(sevenZOutput, ['VPNHub.exe', 'resources/bin/linkhive.exe']), []);

  const zipEntries = ['VPNHub.exe', 'resources/bin/linkhive.exe', 'resources/'].join('\n');
  assert.deepEqual(findMissingEntries(zipEntries, ['VPNHub.exe', 'resources/bin/linkhive.exe']), []);

  assert.deepEqual(
    findMissingEntries('VPNHub.exe\n', ['VPNHub.exe', 'resources/bin/linkhive.exe']),
    ['resources/bin/linkhive.exe'],
  );
});
