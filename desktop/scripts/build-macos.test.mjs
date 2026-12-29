import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';

import {
  parseMacArch,
  resolveMacArtifactPaths,
  wailsMacBuildArgs,
} from './version.mjs';
import { firstOpenGuideHtml, guideFileName } from './build-macos.mjs';

test('parseMacArch normalizes aliases and CLI flags', () => {
  assert.equal(parseMacArch([], 'arm64'), 'arm64');
  assert.equal(parseMacArch([], 'x64'), 'amd64');
  assert.equal(parseMacArch(['--arch', 'amd64']), 'amd64');
  assert.equal(parseMacArch(['--arch=x64']), 'amd64');
  assert.equal(parseMacArch(['--arch=arm64']), 'arm64');
  assert.throws(() => parseMacArch(['--arch']), /--arch requires/);
  assert.throws(() => parseMacArch(['--arch=ia32']), /Invalid macOS arch/);
});

test('wailsMacBuildArgs targets darwin with ldflags version', () => {
  const args = wailsMacBuildArgs('0.3.1', 'arm64');
  assert.deepEqual(args, [
    'build', '-clean', '-platform', 'darwin/arm64', '-o', 'VPNHub',
    '-ldflags', '-X main.appVersion=0.3.1',
  ]);
});

test('resolveMacArtifactPaths places kernel inside .app Resources and names DMG/ZIP', () => {
  const paths = resolveMacArtifactPaths('/repo/desktop', '0.3.1', 'arm64');
  assert.equal(paths.appBundle, join('/repo/desktop', 'build', 'bin', 'VPN Hub.app'));
  assert.equal(paths.kernelInBundle, join(paths.appBundle, 'Contents', 'Resources', 'bin', 'linkhive'));
  assert.equal(paths.appExec, join(paths.appBundle, 'Contents', 'MacOS', 'VPNHub'));
  assert.equal(paths.dmgOut, join('/repo/desktop', 'dist', 'VPNHub-0.3.1-arm64-mac.dmg'));
  assert.equal(paths.zipOut, join('/repo/desktop', 'dist', 'VPNHub-0.3.1-arm64-mac.zip'));
});

test('firstOpenGuideHtml provides settings shortcut and xattr command', () => {
  assert.equal(guideFileName, '首次打开说明.html');
  const html = firstOpenGuideHtml();
  assert.match(html, /x-apple\.systempreferences:com\.apple\.settings\.PrivacySecurity/);
  assert.match(html, /xattr -dr com\.apple\.quarantine "\/Applications\/VPN Hub\.app"/);
  assert.match(html, /仍要打开/);
  assert.doesNotMatch(html, /sudo xattr/);
});
