const crypto = require('crypto');
const { createHash, hash, createHmac } = require('crypto');
const customCrypto = require('./custom-crypto');

const LEGACY_HASH = 'md5';
const SHA1_ALG = 'SHA-1';

function unsafeNodeCryptoHashes(data) {
  const nodeCrypto = require('node:crypto');
  // ruleid: js.weak-hash
  const h1 = crypto.createHash('md5').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h2 = crypto.createHash('MD5').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h3 = crypto.createHash('md4').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h4 = crypto.createHash('md2').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h5 = crypto.createHash('sha1').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h6 = crypto.createHash('SHA-1').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h7 = crypto.createHash('ripemd160').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h8 = crypto.createHash('rmd160').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h9 = nodeCrypto.createHash('sha1').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h10 = createHash('md5').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h11 = createHash(LEGACY_HASH).update(data).digest('hex');
  // ruleid: js.weak-hash
  const h12 = require('crypto').createHash('sha1').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h13 = require('node:crypto').createHash('md5').update(data).digest('hex');
  // ruleid: js.weak-hash
  const h14 = crypto.hash('md5', data);
  // ruleid: js.weak-hash
  const h15 = nodeCrypto.hash('sha1', data, 'hex');
  // ruleid: js.weak-hash
  const h16 = hash(SHA1_ALG, data);
  // ruleid: js.weak-hash
  const h17 = require('node:crypto').hash('md5', data);
  return [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17];
}

function unsafeDestructuredNodeCrypto(data) {
  const { createHash: mkHash, hash: oneShot } = require('node:crypto');
  // ruleid: js.weak-hash
  const a = mkHash('sha1').update(data).digest('hex');
  // ruleid: js.weak-hash
  const b = oneShot('md5', data);
  return [a, b];
}

async function unsafeWebCrypto(data) {
  const { webcrypto } = require('node:crypto');
  // ruleid: js.weak-hash
  const w1 = await crypto.subtle.digest('SHA-1', data);
  // ruleid: js.weak-hash
  const w2 = await crypto.subtle.digest('sha-1', data);
  // ruleid: js.weak-hash
  const w3 = await crypto.subtle.digest({ name: 'SHA-1' }, data);
  // ruleid: js.weak-hash
  const w4 = await globalThis.crypto.subtle.digest('SHA-1', data);
  // ruleid: js.weak-hash
  const w5 = await webcrypto.subtle.digest({ name: 'sha-1' }, data);
  const { subtle } = globalThis.crypto;
  // ruleid: js.weak-hash
  const w6 = await subtle.digest('SHA-1', data);
  // ruleid: js.weak-hash
  const w7 = await subtle.digest({ name: 'SHA-1' }, data);
  let { subtle: letSubtle } = globalThis.crypto;
  // ruleid: js.weak-hash
  const w8 = await letSubtle.digest('SHA-1', data);
  const webSubtle = globalThis.crypto.subtle;
  // ruleid: js.weak-hash
  const w9 = await webSubtle.digest('SHA-1', data);
  return [w1, w2, w3, w4, w5, w6, w7, w8, w9];
}

async function safeHashes(data, key, config) {
  const nodeCrypto = require('node:crypto');
  // Strong hashes.
  // ok: js.weak-hash
  const s1 = crypto.createHash('sha256').update(data).digest('hex');
  // ok: js.weak-hash
  const s2 = crypto.createHash('sha384').update(data).digest('hex');
  // ok: js.weak-hash
  const s3 = nodeCrypto.createHash('sha512').update(data).digest('hex');
  // ok: js.weak-hash
  const s4 = crypto.createHash('sha3-256').update(data).digest('hex');
  // ok: js.weak-hash
  const s5 = crypto.createHash('blake2b512').update(data).digest('hex');
  // ok: js.weak-hash
  const s6 = crypto.hash('sha256', data);
  // ok: js.weak-hash
  const s7 = await crypto.subtle.digest('SHA-256', data);
  // ok: js.weak-hash
  const s8 = await globalThis.crypto.subtle.digest({ name: 'SHA-512' }, data);

  // HMAC with SHA-1 or MD5 is explicitly left out (TOTP / webhook / OAuth compatibility).
  // ok: js.weak-hash
  const m1 = crypto.createHmac('sha1', key).update(data).digest('hex');
  // ok: js.weak-hash
  const m2 = crypto.createHmac('md5', key).update(data).digest('hex');
  // ok: js.weak-hash
  const m3 = createHmac('sha1', key).update(data).digest('hex');

  // Dynamic algorithm from configuration.
  // ok: js.weak-hash
  const d1 = crypto.createHash(config.hashAlgorithm).update(data).digest('hex');

  // Look-alike library methods.
  // ok: js.weak-hash
  const o1 = customCrypto.createHash('md5');
  // ok: js.weak-hash
  const o2 = customCrypto.hash('sha1', data);
  // ok: js.weak-hash
  const o3 = customCrypto.digest('SHA-1', data);
  return [s1, s2, s3, s4, s5, s6, s7, s8, m1, m2, m3, d1, o1, o2, o3];
}

function safeBareLookAlikes(data) {
  const createHash = (_alg) => ({ update: () => ({ digest: () => '' }) });
  const hash = (_alg, _d) => '';
  const subtle = { digest: async (_alg, _d) => new ArrayBuffer(0) };
  // ok: js.weak-hash
  const b1 = createHash('md5');
  // ok: js.weak-hash
  const b2 = hash('sha1', data);
  // ok: js.weak-hash
  const b3 = subtle.digest('SHA-1', data);
  return [b1, b2, b3];
}

// Known limits:
// - An algorithm chosen at runtime (ternary, helper return, or config fallback) is not followed.
function knownLimits(data, legacy) {
  const alg = legacy ? 'sha1' : 'sha256';
  // todoruleid: js.weak-hash
  return crypto.createHash(alg).update(data).digest('hex');
}

module.exports = {
  unsafeNodeCryptoHashes,
  unsafeDestructuredNodeCrypto,
  unsafeWebCrypto,
  safeHashes,
  safeBareLookAlikes,
  knownLimits,
};
