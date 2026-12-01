import cDefault from 'crypto';
import ncDefault, {
  createCipher,
  createDecipher,
  createCipheriv,
  createDecipheriv,
} from 'node:crypto';
import * as ncNs from 'node:crypto';

export function unsafeEsImports(password: string, key: Buffer, iv: Buffer) {
  // ruleid: js.weak-cipher
  const c1 = cDefault.createCipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const d1 = cDefault.createDecipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const c2 = ncDefault.createCipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const d2 = ncNs.createDecipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const c3 = createCipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const d3 = createDecipher('aes-256-cbc', password);
  // ruleid: js.weak-cipher
  const e1 = cDefault.createCipheriv('aes-256-ecb', key, null);
  // ruleid: js.weak-cipher
  const e2 = ncDefault.createDecipheriv('rc4', key, '');
  // ruleid: js.weak-cipher
  const e3 = ncNs.createCipheriv('bf-cbc', key, iv);
  // ruleid: js.weak-cipher
  const e4 = createCipheriv('des-ede3-cbc', key, iv);
  // ruleid: js.weak-cipher
  const e5 = createDecipheriv('IDEA-CBC', key, iv);
  return [c1, d1, c2, d2, c3, d3, e1, e2, e3, e4, e5];
}

export async function safeEsImports(key: Buffer, iv: Buffer, data: ArrayBuffer, webKey: CryptoKey) {
  // ok: js.weak-cipher
  const a = createCipheriv('aes-256-gcm', key, iv);
  // ok: js.weak-cipher
  const b = ncDefault.createDecipheriv('aes-128-gcm', key, iv);
  // ok: js.weak-cipher
  const c = cDefault.createCipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
  // ok: js.weak-cipher
  const d = ncNs.createCipheriv('aes-256-cbc', key, iv);
  // ok: js.weak-cipher
  const e = await ncDefault.subtle.encrypt({ name: 'AES-GCM', iv }, webKey, data);
  return [a, b, c, d, e];
}
