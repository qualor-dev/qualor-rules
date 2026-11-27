import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import zlib from 'node:zlib';
import { AST_GREP_ASSETS, AST_GREP_VERSION, extractEntry, hostPlatform, installAstGrep } from './install-ast-grep.mjs';

const crc32 = (buf) => {
  let c = ~0;
  for (const b of buf) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return ~c >>> 0;
};

/** A zip of `entries` ([name, bytes, method]) with a central directory and an end record. */
function makeZip(entries) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const [name, data, method] of entries) {
    const stored = method === 8 ? zlib.deflateRawSync(data) : data;
    const n = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc32(data), 14);
    lh.writeUInt32LE(stored.length, 18);
    lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc32(data), 16);
    ch.writeUInt32LE(stored.length, 20);
    ch.writeUInt32LE(data.length, 24);
    ch.writeUInt16LE(n.length, 28);
    ch.writeUInt32LE(offset, 42);
    locals.push(lh, n, stored);
    central.push(ch, n);
    offset += 30 + n.length + stored.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

const BIN = Buffer.from('#!/bin/sh\necho ast-grep\n'.repeat(20));
const ZIP = makeZip([
  ['sg', Buffer.from('other'), 0],
  ['ast-grep', BIN, 8],
]);
const sha = (b) => createHash('sha256').update(b).digest('hex');
const tmp = () => mkdtempSync(path.join(tmpdir(), 'qr-astgrep-'));

test('extractEntry reads stored and deflated entries and refuses a missing one', () => {
  assert.deepEqual(extractEntry(ZIP, 'ast-grep'), BIN);
  assert.deepEqual(extractEntry(ZIP, 'sg'), Buffer.from('other'));
  assert.throws(() => extractEntry(ZIP, 'nope'), /no entry nope/);
});

test('installAstGrep verifies the zip, writes the binary with mode 0755 and reuses the install', async () => {
  const dest = tmp();
  try {
    const platform = 'linux-x64';
    const assets = { [platform]: { asset: 'a.zip', sha256: sha(ZIP), binary: 'ast-grep' } };
    let calls = 0;
    const download = async () => (calls++, ZIP);
    const bin = await installAstGrep({ platform, dest, download, assets });
    assert.equal(bin, path.join(dest, 'ast-grep'));
    assert.deepEqual(readFileSync(bin), BIN);
    if (process.platform !== 'win32') assert.equal(statSync(bin).mode & 0o777, 0o755);
    await installAstGrep({ platform, dest, download, assets });
    assert.equal(calls, 1, 'the second call reuses the install');
  } finally {
    rmSync(dest, { recursive: true, force: true });
  }
});

test('installAstGrep rejects a download whose checksum differs and writes nothing', async () => {
  const dest = tmp();
  try {
    const assets = { 'linux-x64': { asset: 'a.zip', sha256: '0'.repeat(64), binary: 'ast-grep' } };
    await assert.rejects(installAstGrep({ platform: 'linux-x64', dest, download: async () => ZIP, assets }), /checksum/);
    assert.equal(existsSync(path.join(dest, 'ast-grep')), false);
  } finally {
    rmSync(dest, { recursive: true, force: true });
  }
});

test('installAstGrep refuses a platform without a pin', async () => {
  await assert.rejects(installAstGrep({ platform: 'plan9-x64', dest: tmp() }), /no ast-grep pin for plan9-x64/);
});

test('the pin names both platforms with SHA-256 values', () => {
  assert.equal(AST_GREP_VERSION, '0.51.3');
  for (const p of ['win32-x64', 'linux-x64']) assert.match(AST_GREP_ASSETS[p].sha256, /^[0-9a-f]{64}$/);
  assert.equal(hostPlatform(), `${process.platform}-${process.arch}`);
});
