#!/usr/bin/env node
// Copies the renderer sources into frontend/dist and injects the Wails bridge.
//
// The desktop shell has no bundler: the renderer is plain HTML/CSS/JS, so the
// "build" step is only a copy plus one script tag for hub-bridge.js.

import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const desktopRoot = resolve(here, '..');
const rendererDir = join(desktopRoot, 'src', 'renderer');
const bridgeSource = join(here, 'hub-bridge.js');
const distDir = join(desktopRoot, 'frontend', 'dist');

async function main() {
  if (!existsSync(rendererDir)) {
    throw new Error(`renderer sources not found: ${rendererDir}`);
  }
  if (!existsSync(bridgeSource)) {
    throw new Error(`bridge script not found: ${bridgeSource}`);
  }

  await rm(distDir, { recursive: true, force: true });
  await mkdir(distDir, { recursive: true });

  await cp(rendererDir, distDir, { recursive: true });
  await cp(bridgeSource, join(distDir, 'hub-bridge.js'));

  const indexPath = join(distDir, 'index.html');
  const html = await readFile(indexPath, 'utf8');
  const pattern = /([ \t]*)<script src="app\.js"><\/script>/;
  if (!pattern.test(html)) {
    throw new Error('index.html does not contain the expected app.js script tag');
  }
  const patched = html.replace(
    pattern,
    (_match, indent) => `${indent}<script src="hub-bridge.js"></script>\n${indent}<script src="app.js"></script>`,
  );
  await writeFile(indexPath, patched, 'utf8');

  // Keep the placeholder so that `go:embed all:frontend/dist` keeps working
  // before the frontend has been prepared.
  await writeFile(join(distDir, '.gitkeep'), '', 'utf8');

  console.log('[prepare-frontend] frontend/dist is ready');
}

main().catch((error) => {
  console.error('[prepare-frontend] failed:', error.message);
  process.exitCode = 1;
});
