import cDefault from 'crypto';
import ncDefault, { createHash, hash, createHmac, subtle as nodeSubtle } from 'node:crypto';
import * as ncNs from 'node:crypto';
import { createHash as makeHash, hash as hashOneShot } from 'node:crypto';

export async function unsafeEsWeakHashes(data: string, buf: BufferSource) {
  // ruleid: js.weak-hash
  const h1 = cDefault.createHash('md5').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h2 = ncDefault.createHash('sha1').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h3 = ncNs.createHash('ripemd160').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h4 = createHash('md4').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h5 = makeHash('SHA1').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h6 = cDefault.hash('md5', data);
  // ruleid: js.weak-hash
  const h7 = ncDefault.hash('sha-1', data);
  // ruleid: js.weak-hash
  const h8 = ncNs.hash('md5', data);
  // ruleid: js.weak-hash
  const h9 = hash('sha1', data);
  // ruleid: js.weak-hash
  const h10 = hashOneShot('md5', data);
  // ruleid: js.weak-hash
  const w1 = await window.crypto.subtle.digest('SHA-1', buf);
  // ruleid: js.weak-hash
  const w2 = await ncDefault.subtle.digest({ name: 'SHA-1' }, buf);
  // ruleid: js.weak-hash
  const w3 = await nodeSubtle.digest('SHA-1', buf);
  return [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, w1, w2, w3];
}

export async function safeEsHashes(data: string, key: string, buf: BufferSource) {
  // ok: js.weak-hash
  const s1 = createHash('sha256').update(data).digest('hex');
  // ok: js.weak-hash
  const s2 = ncDefault.hash('sha512', data);
  // ok: js.weak-hash
  const s3 = ncNs.createHash('sha384').update(data).digest('hex');
  // ok: js.weak-hash
  const s4 = createHmac('sha1', key).update(data).digest('hex');
  // ok: js.weak-hash
  const s5 = await window.crypto.subtle.digest('SHA-256', buf);
  // ok: js.weak-hash
  const s6 = await nodeSubtle.digest({ name: 'SHA-384' }, buf);
  return [s1, s2, s3, s4, s5, s6];
}
