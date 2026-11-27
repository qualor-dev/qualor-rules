// Installs ast-grep of exactly package.json's "astGrep" version (the engine of the quality rules),
// checked against its SHA-256 before anything is written. `node tools/install-ast-grep.mjs
// [--platform p] [--dest dir]` prints the binary's path. DEST defaults to $RUNNER_TEMP/ast-grep,
// else <root>/.tmp/ast-grep/<version>/<platform>. tools/check.test.mjs checks the pin equals package.json.
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

export const AST_GREP_VERSION = '0.51.3';

/** GitHub release assets (the `digest` field of the release, read 2026-11-27). */
export const AST_GREP_ASSETS = {
  'win32-x64': {
    asset: 'app-x86_64-pc-windows-msvc.zip',
    sha256: '1f27ff60ee033bdfe5d7ea781a869e410b2d882d6c84a6afea8280fc4bbf0716',
    binary: 'ast-grep.exe',
  },
  'linux-x64': {
    asset: 'app-x86_64-unknown-linux-gnu.zip',
    sha256: '22803eb0c5bf83164fb7fd76d4721d355ecf0c8466ef47342c1ec7d80897ca47',
    binary: 'ast-grep',
  },
};

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const hostPlatform = () => `${process.platform}-${process.arch}`;

/** The bytes of entry `name` of `zip`, read through the central directory (stored or deflated only). */
export function extractEntry(zip, name) {
  let end = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 65535); i--) {
    if (zip.readUInt32LE(i) === 0x06054b50) {
      end = i;
      break;
    }
  }
  if (end < 0) throw new Error('not a zip: no end record');
  let count = zip.readUInt16LE(end + 10);
  let at = zip.readUInt32LE(end + 16);
  if (count === 0xffff || at === 0xffffffff) throw new Error('ZIP64 is not supported');
  for (; count > 0; count--) {
    if (zip.readUInt32LE(at) !== 0x02014b50) throw new Error('corrupt zip central directory');
    const method = zip.readUInt16LE(at + 10);
    const size = zip.readUInt32LE(at + 20);
    const nameLen = zip.readUInt16LE(at + 28);
    const extraLen = zip.readUInt16LE(at + 30);
    const commentLen = zip.readUInt16LE(at + 32);
    const local = zip.readUInt32LE(at + 42);
    const entry = zip.toString('utf8', at + 46, at + 46 + nameLen);
    at += 46 + nameLen + extraLen + commentLen;
    if (entry !== name) continue;
    if (size === 0xffffffff || local === 0xffffffff) throw new Error('ZIP64 is not supported');
    const data = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    const raw = zip.subarray(data, data + size);
    if (method === 0) return Buffer.from(raw);
    if (method === 8) return zlib.inflateRawSync(raw);
    throw new Error(`zip entry ${name}: unsupported method ${method}`);
  }
  throw new Error(`no entry ${name} in the zip`);
}

async function fetchBuffer(url) {
  const res = await fetch(url, { redirect: 'follow' });
  if (!res.ok) throw new Error(`download ${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

export const defaultDest = (platform = hostPlatform()) =>
  process.env.RUNNER_TEMP
    ? path.join(process.env.RUNNER_TEMP, 'ast-grep')
    : path.join(root, '.tmp', 'ast-grep', AST_GREP_VERSION, platform);

/** Downloads, verifies and unpacks ast-grep into `dest`; returns the binary's path. */
export async function installAstGrep({ platform = hostPlatform(), dest, download = fetchBuffer, assets = AST_GREP_ASSETS } = {}) {
  const pin = assets[platform];
  if (pin === undefined) throw new Error(`no ast-grep pin for ${platform}`);
  const dir = dest ?? defaultDest(platform);
  const bin = path.join(dir, pin.binary);
  const stamp = path.join(dir, '.zip-sha256');
  if (existsSync(bin) && existsSync(stamp) && readFileSync(stamp, 'utf8').trim() === pin.sha256) return bin;
  const url = `https://github.com/ast-grep/ast-grep/releases/download/${AST_GREP_VERSION}/${pin.asset}`;
  const zip = await download(url);
  const actual = createHash('sha256').update(zip).digest('hex');
  if (actual !== pin.sha256) throw new Error(`ast-grep ${pin.asset}: checksum ${actual} does not match the pin ${pin.sha256}`);
  const bytes = extractEntry(zip, pin.binary);
  mkdirSync(dir, { recursive: true });
  const part = `${bin}.part`;
  writeFileSync(part, bytes, { mode: 0o755 });
  chmodSync(part, 0o755);
  renameSync(part, bin);
  writeFileSync(stamp, `${pin.sha256}\n`);
  return bin;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const arg = (flag) => {
    const i = process.argv.indexOf(flag);
    return i < 0 ? undefined : process.argv[i + 1];
  };
  try {
    console.log(await installAstGrep({ platform: arg('--platform'), dest: arg('--dest') }));
  } catch (err) {
    console.error(`install-ast-grep: ${err.message}`);
    process.exit(1);
  }
}
