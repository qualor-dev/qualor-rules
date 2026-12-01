const crypto = require('crypto');
const {
  createCipher,
  createDecipher,
  createCipheriv,
  createDecipheriv,
} = require('crypto');
const customCrypto = require('./custom-crypto');

const LEGACY_ALG = 'aes-128-ecb';
const RC4_ALG = 'RC4';

// DEP0106: createCipher and createDecipher (weak unsalted MD5 KDF + static IV) for any algorithm.
function unsafeCreateCipher(password) {
  const nodeCrypto = require('node:crypto');
  // ruleid: js.weak-cipher
  const c1 = crypto.createCipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const d1 = crypto.createDecipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const c2 = nodeCrypto.createCipher('aes-192-cbc', password);
  // ruleid: js.weak-cipher
  const d2 = nodeCrypto.createDecipher('aes-192-cbc', password);
  // ruleid: js.weak-cipher
  const c3 = createCipher('aes-256-ctr', password);
  // ruleid: js.weak-cipher
  const d3 = createDecipher('aes-256-ctr', password);
  // ruleid: js.weak-cipher
  const c4 = require('crypto').createCipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const d4 = require('node:crypto').createDecipher('aes-256-cbc', password);
  return [c1, d1, c2, d2, c3, d3, c4, d4];
}

// Destructured node:crypto require in its own scope (no module-object nodeCrypto in scope).
function unsafeNodeCryptoDestructured(password, key, iv) {
  const {
    createCipher: mkCipher,
    createDecipher: mkDecipher,
    createCipheriv: mkCipheriv,
    createDecipheriv: mkDecipheriv,
  } = require('node:crypto');
  // ruleid: js.weak-cipher
  const c1 = mkCipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const d1 = mkDecipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const c2 = mkCipheriv('des-ede3-cbc', key, iv);
  // ruleid: js.weak-cipher
  const d2 = mkDecipheriv('aes-256-ecb', key, null);
  return [c1, d1, c2, d2];
}

// createCipheriv / createDecipheriv with broken algorithms or ECB mode (case-insensitive).
function unsafeCipheriv(key, iv) {
  const nodeCrypto = require('node:crypto');
  // ruleid: js.weak-cipher
  const a1 = crypto.createCipheriv('des', key, iv);
  // ruleid: js.weak-cipher
  const a2 = crypto.createCipheriv('des-cbc', key, iv);
  // ruleid: js.weak-cipher
  const a3 = crypto.createCipheriv('des3', key, iv);
  // ruleid: js.weak-cipher
  const a4 = crypto.createCipheriv('desx-cbc', key, iv);
  // ruleid: js.weak-cipher
  const a5 = crypto.createCipheriv('DES-EDE3-CBC', key, iv);
  // ruleid: js.weak-cipher
  const a6 = crypto.createCipheriv('rc2-cbc', key, iv);
  // ruleid: js.weak-cipher
  const a7 = crypto.createCipheriv('rc4', key, '');
  // ruleid: js.weak-cipher
  const a8 = crypto.createDecipheriv('rc4-40', key, '');
  // ruleid: js.weak-cipher
  const a9 = crypto.createCipheriv('bf', key, iv);
  // ruleid: js.weak-cipher
  const a10 = crypto.createCipheriv('bf-cbc', key, iv);
  // ruleid: js.weak-cipher
  const a11 = crypto.createCipheriv('idea-cbc', key, iv);
  // ruleid: js.weak-cipher
  const a12 = crypto.createCipheriv('cast5-cbc', key, iv);
  // ruleid: js.weak-cipher
  const a13 = crypto.createCipheriv('aes-256-ecb', key, null);
  // ruleid: js.weak-cipher
  const a14 = crypto.createDecipheriv('AES-128-ECB', key, null);
  // ruleid: js.weak-cipher
  const a15 = nodeCrypto.createCipheriv('aes-192-ecb', key, null);
  // ruleid: js.weak-cipher
  const a16 = nodeCrypto.createDecipheriv('des-ede-cbc', key, iv);
  // ruleid: js.weak-cipher
  const a17 = createCipheriv(LEGACY_ALG, key, null);
  // ruleid: js.weak-cipher
  const a18 = createDecipheriv(RC4_ALG, key, '');
  // ruleid: js.weak-cipher
  const a19 = require('crypto').createCipheriv('rc4', key, '');
  // ruleid: js.weak-cipher
  const a20 = require('node:crypto').createDecipheriv('bf-ecb', key, null);
  return [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20];
}

// Safe ciphers, Web Crypto AES-GCM, dynamic configuration, and look-alike libraries.
async function safeUsage(key, iv, data, webKey, config) {
  const nodeCrypto = require('node:crypto');
  // ok: js.weak-cipher
  const s1 = crypto.createCipheriv('aes-256-gcm', key, iv);
  // ok: js.weak-cipher
  const s2 = crypto.createDecipheriv('aes-128-gcm', key, iv);
  // ok: js.weak-cipher
  const s3 = nodeCrypto.createCipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
  // ok: js.weak-cipher
  const s4 = crypto.createCipheriv('aes-256-cbc', key, iv);
  // ok: js.weak-cipher
  const s5 = nodeCrypto.createDecipheriv('aes-128-ctr', key, iv);
  // ok: js.weak-cipher
  const s6 = crypto.createCipheriv(config.cipherAlgorithm, key, iv);
  // ok: js.weak-cipher
  const s7 = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, webKey, data);

  // Look-alike library with the same method names.
  // ok: js.weak-cipher
  const o1 = customCrypto.createCipher('aes-256-cbc', 'pw');
  // ok: js.weak-cipher
  const o2 = customCrypto.createDecipher('aes-256-cbc', 'pw');
  // ok: js.weak-cipher
  const o3 = customCrypto.createCipheriv('des-ede3-cbc', key, iv);
  // ok: js.weak-cipher
  const o4 = customCrypto.createDecipheriv('aes-256-ecb', key, null);
  return [s1, s2, s3, s4, s5, s6, s7, o1, o2, o3, o4];
}

// Local helpers shadowing bare createCipher* names without node:crypto named imports stay quiet.
function safeBareLookAlikes(key, iv) {
  const createCipher = (_a, _p) => ({});
  const createDecipher = (_a, _p) => ({});
  const createCipheriv = (_a, _k, _i) => ({});
  const createDecipheriv = (_a, _k, _i) => ({});
  // ok: js.weak-cipher
  const b1 = createCipher('aes-256-cbc', 'pw');
  // ok: js.weak-cipher
  const b2 = createDecipher('aes-256-cbc', 'pw');
  // ok: js.weak-cipher
  const b3 = createCipheriv('rc4', key, '');
  // ok: js.weak-cipher
  const b4 = createDecipheriv('des-cbc', key, iv);
  return [b1, b2, b3, b4];
}

// Known limits:
// - An algorithm chosen at runtime (ternary, helper return, or configuration default) is not followed.
function knownLimits(key, iv, useLegacy) {
  const alg = useLegacy ? 'des-ede3-cbc' : 'aes-256-gcm';
  // todoruleid: js.weak-cipher
  return crypto.createCipheriv(alg, key, iv);
}

module.exports = {
  unsafeCreateCipher,
  unsafeNodeCryptoDestructured,
  unsafeCipheriv,
  safeUsage,
  safeBareLookAlikes,
  knownLimits,
};
