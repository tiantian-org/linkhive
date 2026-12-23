#!/usr/bin/env node
// Generate a Windows multi-size icon.ico (uncompressed 32-bit DIB frames) and
// appicon.png from desktop/build/icon.png. Pure Node, runs on Windows/macOS/Linux.

import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { inflateSync } from 'node:zlib';

const here = dirname(fileURLToPath(import.meta.url));
const desktopRoot = resolve(here, '..');

export function decodePngRgba(buf) {
  if (buf.length < 33 || buf.readUInt32BE(0) !== 0x89504e47) {
    throw new Error('input is not a PNG file');
  }
  let pos = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  const idat = [];
  while (pos + 12 <= buf.length) {
    const len = buf.readUInt32BE(pos);
    const type = buf.toString('ascii', pos + 4, pos + 8);
    const data = buf.subarray(pos + 8, pos + 8 + len);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
      interlace = data[12];
    } else if (type === 'IDAT') {
      idat.push(data);
    } else if (type === 'IEND') {
      break;
    }
    pos += 12 + len;
  }
  if (bitDepth !== 8 || (colorType !== 6 && colorType !== 2) || interlace !== 0) {
    throw new Error(`unsupported PNG format: bitDepth=${bitDepth} colorType=${colorType} interlace=${interlace}`);
  }
  const channels = colorType === 6 ? 4 : 3;
  const stride = width * channels;
  const raw = inflateSync(Buffer.concat(idat));
  if (raw.length < (stride + 1) * height) {
    throw new Error('PNG pixel data truncated');
  }
  const out = Buffer.alloc(width * height * 4);
  const prev = Buffer.alloc(stride);
  const cur = Buffer.alloc(stride);
  let srcOff = 0;
  for (let y = 0; y < height; y += 1) {
    const filter = raw[srcOff++];
    raw.copy(cur, 0, srcOff, srcOff + stride);
    srcOff += stride;
    for (let x = 0; x < stride; x += 1) {
      const a = x >= channels ? cur[x - channels] : 0;
      const b = prev[x];
      const c = x >= channels ? prev[x - channels] : 0;
      let val = cur[x];
      if (filter === 1) val = (val + a) & 0xff;
      else if (filter === 2) val = (val + b) & 0xff;
      else if (filter === 3) val = (val + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        val = (val + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c)) & 0xff;
      } else if (filter !== 0) {
        throw new Error(`unsupported PNG filter ${filter}`);
      }
      cur[x] = val;
    }
    for (let x = 0, o = y * width * 4; x < width; x += 1) {
      const s = x * channels;
      out[o + 0] = cur[s];
      out[o + 1] = cur[s + 1];
      out[o + 2] = cur[s + 2];
      out[o + 3] = channels === 4 ? cur[s + 3] : 255;
      o += 4;
    }
    cur.copy(prev);
  }
  return { width, height, rgba: out };
}

// Area-average downsample in premultiplied-alpha space (avoids dark halos on rounded corners).
export function resizeRgbaPremultiplied(src, srcW, srcH, size) {
  const dst = new Uint8Array(size * size * 4);
  const scale = srcW / size;
  for (let dy = 0; dy < size; dy += 1) {
    const y0 = Math.floor(dy * scale);
    const y1 = Math.max(y0 + 1, Math.floor((dy + 1) * scale));
    for (let dx = 0; dx < size; dx += 1) {
      const x0 = Math.floor(dx * scale);
      const x1 = Math.max(x0 + 1, Math.floor((dx + 1) * scale));
      let sr = 0;
      let sg = 0;
      let sb = 0;
      let sa = 0;
      let count = 0;
      for (let y = y0; y < y1 && y < srcH; y += 1) {
        for (let x = x0; x < x1 && x < srcW; x += 1) {
          const i = (y * srcW + x) * 4;
          const a = src[i + 3] / 255;
          sr += src[i] * a;
          sg += src[i + 1] * a;
          sb += src[i + 2] * a;
          sa += src[i + 3];
          count += 1;
        }
      }
      const di = (dy * size + dx) * 4;
      const avgA = sa / count;
      if (avgA > 0.5) {
        dst[di] = Math.min(255, Math.round(sr / count / (avgA / 255)));
        dst[di + 1] = Math.min(255, Math.round(sg / count / (avgA / 255)));
        dst[di + 2] = Math.min(255, Math.round(sb / count / (avgA / 255)));
        dst[di + 3] = Math.min(255, Math.round(avgA));
      }
    }
  }
  return dst;
}

function encodeBmpFrame(rgba, size) {
  const maskRowBytes = Math.ceil(size / 32) * 4;
  const pixelsBytes = size * size * 4;
  const buf = Buffer.alloc(40 + pixelsBytes + maskRowBytes * size);
  buf.writeUInt32LE(40, 0);
  buf.writeInt32LE(size, 4);
  buf.writeInt32LE(size * 2, 8);
  buf.writeUInt16LE(1, 12);
  buf.writeUInt16LE(32, 14);
  buf.writeUInt32LE(0, 16);
  buf.writeUInt32LE(pixelsBytes + maskRowBytes * size, 20);
  for (let y = 0; y < size; y += 1) {
    const srcY = size - 1 - y;
    for (let x = 0; x < size; x += 1) {
      const si = (srcY * size + x) * 4;
      const di = 40 + (y * size + x) * 4;
      buf[di] = rgba[si + 2];
      buf[di + 1] = rgba[si + 1];
      buf[di + 2] = rgba[si];
      buf[di + 3] = rgba[si + 3];
      if (rgba[si + 3] < 128) {
        buf[40 + pixelsBytes + y * maskRowBytes + (x >> 3)] |= 0x80 >> (x & 7);
      }
    }
  }
  return buf;
}

export function encodeIco(pngBuf, sizes = [16, 24, 32, 48, 64, 128, 256]) {
  const { width, height, rgba } = decodePngRgba(pngBuf);
  const frames = sizes.map((s) => encodeBmpFrame(resizeRgbaPremultiplied(rgba, width, height, s), s));
  const headerSize = 6 + sizes.length * 16;
  const header = Buffer.alloc(headerSize);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(sizes.length, 4);
  let offset = headerSize;
  sizes.forEach((s, i) => {
    const e = 6 + i * 16;
    header[e] = s % 256;
    header[e + 1] = s % 256;
    header[e + 2] = 0;
    header[e + 3] = 0;
    header.writeUInt16LE(1, e + 4);
    header.writeUInt16LE(32, e + 6);
    header.writeUInt32LE(frames[i].length, e + 8);
    header.writeUInt32LE(offset, e + 12);
    offset += frames[i].length;
  });
  return Buffer.concat([header, ...frames]);
}

function main() {
  const pngPath = join(desktopRoot, 'build', 'icon.png');
  const png = readFileSync(pngPath);
  const ico = encodeIco(png);
  writeFileSync(join(desktopRoot, 'build', 'windows', 'icon.ico'), ico);
  copyFileSync(pngPath, join(desktopRoot, 'build', 'appicon.png'));
  console.log(`Generated build/windows/icon.ico (${ico.length} bytes) and build/appicon.png from ${pngPath}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}
