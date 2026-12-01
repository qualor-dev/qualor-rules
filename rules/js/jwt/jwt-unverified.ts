import j, { verify as jwtVerifyLegacy, decode as jwtDecodeLegacy } from 'jsonwebtoken';
import { UnsecuredJWT, UnsecuredJWT as UJwt } from 'jose/jwt/unsecured';
import { EmbeddedJWK } from 'jose/jwk/embedded';
import { jwtVerify } from 'jose/jwt/verify';
import { compactVerify } from 'jose/jws/compact/verify';
import { decodeJwt } from 'jose/util/decode_jwt';
import { decodeProtectedHeader } from 'jose';

export class AuthService {
  unsafeDefaultImportVerify(token: string, key: string) {
    // ruleid: js.jwt-unverified
    j.verify(token, key, { algorithms: ['none'] });
    // ruleid: js.jwt-unverified
    const opts = { algorithms: ['none'] };
    j.verify(token, key, opts);
    // ruleid: js.jwt-unverified
    const algs = ['HS256', 'none'];
    j.verify(token, key, { algorithms: algs });
    // ruleid: js.jwt-unverified
    jwtVerifyLegacy(token, key, { algorithms: ['none'] });
  }

  unsafeDefaultImportDecode(token: string) {
    // ruleid: js.jwt-unverified
    return j.decode(token);
  }

  unsafeRenamedDecode(token: string) {
    // ruleid: js.jwt-unverified
    return jwtDecodeLegacy(token);
  }

  async unsafeJoseSubpaths(token: string) {
    // ruleid: js.jwt-unverified
    UnsecuredJWT.decode(token);
    // ruleid: js.jwt-unverified
    UJwt.decode(token);
    // ruleid: js.jwt-unverified
    await jwtVerify(token, EmbeddedJWK);
    // ruleid: js.jwt-unverified
    await compactVerify(token, EmbeddedJWK);
  }

  unsafeJoseSubpathDecode(token: string) {
    // ruleid: js.jwt-unverified
    return decodeJwt(token);
  }

  safeDefaultDecodeThenVerify(token: string, getKey: (kid?: string) => string) {
    // ok: js.jwt-unverified
    const parsed = j.decode(token, { complete: true }) as { header?: { kid?: string } } | null;
    return j.verify(token, getKey(parsed?.header?.kid), { algorithms: ['RS256'] });
  }

  async safeJoseSubpathDecodeThenVerify(token: string, getKey: (iss?: string) => Uint8Array) {
    // ok: js.jwt-unverified
    const claims = decodeJwt(token);
    return await jwtVerify(token, getKey(claims.iss));
  }

  async safeJoseSubpathDecodeThenCompact(token: string, getKey: (iss?: string) => Uint8Array) {
    // ok: js.jwt-unverified
    const claims = decodeJwt(token);
    return await compactVerify(token, getKey(claims.iss));
  }

  safeHeader(token: string) {
    // ok: js.jwt-unverified
    return decodeProtectedHeader(token);
  }
}

// Top-level unnamed arrow callbacks (outside any named function).
export const topLevelTsCallbacks = [
  (token: string, getKey: (kid?: string) => string) => {
    // ok: js.jwt-unverified
    const parsed = j.decode(token, { complete: true }) as { header?: { kid?: string } } | null;
    return j.verify(token, getKey(parsed?.header?.kid), { algorithms: ['RS256'] });
  },
  async (token: string, getKey: (iss?: string) => Uint8Array) => {
    // ok: js.jwt-unverified
    const claims = decodeJwt(token);
    return await jwtVerify(token, getKey(claims.iss));
  },
  async (token: string, getKey: (iss?: string) => Uint8Array) => {
    // ok: js.jwt-unverified
    const claims = decodeJwt(token);
    return await compactVerify(token, getKey(claims.iss));
  },
];

