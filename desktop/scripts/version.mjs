import { join } from 'node:path';

/**
 * Resolve the release/kernel tag and clean numeric version.
 * - rawTag keeps the original tag (e.g. `v0.3.1-rc.1`) for the kernel's ldflags.
 * - cleanVersion is `major.minor.patch` digits only (e.g. `0.3.1`) for wails.json,
 *   NSIS VIProductVersion (`${INFO_PRODUCTVERSION}.0` => 4 numeric parts) and artifact names.
 */
export function resolveVersion({ argv = process.argv.slice(2), env = process.env, defaultVersion } = {}) {
  let cliTag;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--version') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) {
        throw new Error('--version requires a tag argument (e.g. --version v0.3.1)');
      }
      cliTag = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--version=')) {
      cliTag = arg.slice('--version='.length);
    }
  }

  const rawTag = (cliTag ?? '').trim() || (env.VERSION ?? '').trim() || String(defaultVersion ?? '').trim();
  const withoutPrefix = rawTag.replace(/^[vV]/, '');
  const core = withoutPrefix.split(/[-+]/, 1)[0];
  if (!/^\d+(\.\d+){0,2}$/.test(core)) {
    throw new Error(`Invalid version "${rawTag}"; expected something like v0.3.1 or 0.3.1`);
  }
  const parts = core.split('.');
  while (parts.length < 3) parts.push('0');
  return { rawTag, cleanVersion: parts.join('.') };
}

export function kernelBuildArgs(rawTag, kernelOut) {
  return ['build', '-trimpath', '-ldflags', `-s -w -X main.linkhiveVersion=${rawTag}`, '-o', kernelOut, '.'];
}

export function wailsBuildArgs(cleanVersion) {
  return [
    'build',
    '-clean',
    '-platform', 'windows/amd64',
    '-nsis',
    '-o', 'VPNHub.exe',
    '-installscope', 'user',
    '-ldflags', `-X main.appVersion=${cleanVersion}`,
  ];
}

export function resolveArtifactPaths(desktopRoot, cleanVersion) {
  const buildBinDir = join(desktopRoot, 'build', 'bin');
  return {
    kernelOut: join(desktopRoot, 'resources', 'bin', 'linkhive.exe'),
    buildBinDir,
    installerBuilt: join(buildBinDir, `VPNHub-Setup-${cleanVersion}.exe`),
    installerFallback: join(buildBinDir, 'VPNHub-amd64-installer.exe'),
    portableKernelDest: join(buildBinDir, 'resources', 'bin', 'linkhive.exe'),
    setupOut: join(desktopRoot, 'dist', `VPNHub-Setup-${cleanVersion}.exe`),
    zipOut: join(desktopRoot, 'dist', `VPNHub-${cleanVersion}-portable.zip`),
  };
}

export function psQuote(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

export function buildCompressArchiveScript(unpackedDir, zipPath) {
  return [
    `$src = ${psQuote(unpackedDir)}`,
    `$dst = ${psQuote(zipPath)}`,
    'if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Force }',
    // Keep the installer that Wails/NSIS just wrote in build/bin out of the portable archive.
    `Get-ChildItem -LiteralPath $src -Force | Where-Object { $_.Name -notlike 'VPNHub-Setup-*.exe' -and $_.Name -ne 'VPNHub-amd64-installer.exe' } | Compress-Archive -DestinationPath $dst -CompressionLevel Optimal -Force`,
  ].join('\n');
}

export function buildListZipEntriesScript(zipPath) {
  return [
    'Add-Type -AssemblyName System.IO.Compression.FileSystem',
    `$archive = [System.IO.Compression.ZipFile]::OpenRead(${psQuote(zipPath)})`,
    'try { $archive.Entries | ForEach-Object { $_.FullName } } finally { $archive.Dispose() }',
  ].join('\n');
}

function entryLinePattern(entry) {
  const escaped = entry
    .replace(/\\/g, '/')
    .replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\//g, '[/\\\\]');
  return new RegExp(`(^|[\\s/])${escaped}$`);
}

/** Return the required entry paths that are missing from a `7z l` or zip-entry listing. */
export function findMissingEntries(listingText, required) {
  const lines = String(listingText).split(/\r?\n/).map((line) => line.trimEnd());
  return required.filter((entry) => {
    const pattern = entryLinePattern(entry);
    return !lines.some((line) => pattern.test(line));
  });
}

export function parseMacArch(argv = process.argv.slice(2), defaultArch = process.arch) {
  const normalize = (value) => {
    const v = String(value || '').trim().toLowerCase();
    if (v === 'arm64' || v === 'aarch64') return 'arm64';
    if (v === 'amd64' || v === 'x64' || v === 'x86_64') return 'amd64';
    throw new Error(`Invalid macOS arch "${value}"; expected arm64 or amd64/x64`);
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--arch') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) {
        throw new Error('--arch requires arm64 or amd64');
      }
      return normalize(argv[i + 1]);
    }
    if (arg.startsWith('--arch=')) return normalize(arg.slice('--arch='.length));
  }
  return normalize(defaultArch);
}

export function wailsMacBuildArgs(cleanVersion, arch) {
  return [
    'build',
    '-clean',
    '-platform', `darwin/${arch}`,
    '-o', 'VPNHub',
    '-ldflags', `-X main.appVersion=${cleanVersion}`,
  ];
}

export function resolveMacArtifactPaths(desktopRoot, cleanVersion, arch) {
  const buildBinDir = join(desktopRoot, 'build', 'bin');
  const appBundle = join(buildBinDir, 'VPN Hub.app');
  return {
    kernelOut: join(desktopRoot, 'resources', 'bin', 'linkhive'),
    kernelInBundle: join(appBundle, 'Contents', 'Resources', 'bin', 'linkhive'),
    appBundle,
    appExec: join(appBundle, 'Contents', 'MacOS', 'VPNHub'),
    dmgOut: join(desktopRoot, 'dist', `VPNHub-${cleanVersion}-${arch}-mac.dmg`),
    zipOut: join(desktopRoot, 'dist', `VPNHub-${cleanVersion}-${arch}-mac.zip`),
  };
}

export function wailsAppBundleBuiltPath(desktopRoot) {
  return join(desktopRoot, 'build', 'bin', 'VPNHub.app');
}
