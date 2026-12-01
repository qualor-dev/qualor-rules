import j, { verify as jwtVerifyLegacy, decode as jwtDecodeLegacy } from 'jsonwebtoken';
import { UnsecuredJWT, UnsecuredJWT as UJwt } from 'jose/jwt/unsecured';
import { EmbeddedJWK, EmbeddedJWK as embJwk } from 'jose/jwk/embedded';
import { jwtVerify } from 'jose/jwt/verify';
import { compactVerify } from 'jose/jws/compact/verify';
import { flattenedVerify, flattenedVerify as flatVer } from 'jose/jws/flattened/verify';
import { generalVerify } from 'jose/jws/general/verify';
import { decodeJwt, decodeJwt as parseJwt } from 'jose/util/decode_jwt';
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

  async unsafeJoseSubpaths(token: string, jws: { protected: string; payload: string; signature: string }) {
    // ruleid: js.jwt-unverified
    UnsecuredJWT.decode(token);
    // ruleid: js.jwt-unverified
    UJwt.decode(token);
    // ruleid: js.jwt-unverified
    await jwtVerify(token, EmbeddedJWK);
    // ruleid: js.jwt-unverified
    await compactVerify(token, EmbeddedJWK);
    // ruleid: js.jwt-unverified
    await flattenedVerify(jws, EmbeddedJWK);
    // ruleid: js.jwt-unverified
    await generalVerify(jws as unknown as Parameters<typeof generalVerify>[0], EmbeddedJWK);
    // ruleid: js.jwt-unverified
    await flatVer(jws, embJwk);
  }

  unsafeJoseSubpathDecode(token: string) {
    // ruleid: js.jwt-unverified
    return decodeJwt(token);
  }

  unsafeJoseSubpathRenamedDecode(token: string) {
    // ruleid: js.jwt-unverified
    return parseJwt(token);
  }

  // Direct conditional return in the same function as verify() for ES default & subpath jose.
  unsafeDefaultConditionalReturn(token: string, key: string, skipVerify: boolean) {
    if (skipVerify) {
      // ruleid: js.jwt-unverified
      return j.decode(token);
    }
    return j.verify(token, key, { algorithms: ['RS256'] });
  }

  async unsafeSubpathConditionalReturn(token: string, key: Uint8Array, skipVerify: boolean) {
    if (skipVerify) {
      // ruleid: js.jwt-unverified
      return decodeJwt(token);
    }
    return await jwtVerify(token, key);
  }

  // Safe pre-verification routing lookups for ES default import and subpath jose/util/decode_jwt.
  safeDefaultRoutingSync(token: string, verifyHelper: (t: string, kid: string) => unknown) {
    // ok: js.jwt-unverified
    const parsed = j.decode(token, { complete: true }) as { header: { kid: string } };
    const kid = parsed.header.kid;
    return verifyHelper(token, kid);
  }

  async safeDefaultRoutingAwait(token: string, verifyHelper: (t: string, iss: string) => Promise<unknown>) {
    // ok: js.jwt-unverified
    const parsed = j.decode(token) as { iss: string };
    const iss = parsed.iss;
    const verified = await verifyHelper(token, iss);
    return verified;
  }

  safeSubpathRoutingSync(token: string, verifyHelper: (t: string, iss: string) => unknown) {
    // ok: js.jwt-unverified
    const meta = decodeJwt(token);
    const iss = meta.iss as string;
    return verifyHelper(token, iss);
  }

  async safeSubpathRoutingAwait(token: string, verifyHelper: (t: string, tid: string) => Promise<unknown>) {
    // ok: js.jwt-unverified
    const meta = parseJwt(token);
    const tid = meta.tid as string;
    const verified = await verifyHelper(token, tid);
    return verified;
  }

  // Bypasses of pre-verification routing for ES default import and subpath jose/util/decode_jwt.
  async unsafeDefaultRoutingReturn(token: string, verifyHelper: (t: string, iss: string) => Promise<unknown>) {
    // ruleid: js.jwt-unverified
    const claims = j.decode(token) as { iss: string };
    const iss = claims.iss;
    await verifyHelper(token, iss);
    return claims;
  }

  async unsafeDefaultRoutingNonRoutingProp(token: string, verifyHelper: (t: string, iss: string) => Promise<unknown>) {
    // ruleid: js.jwt-unverified
    const claims = j.decode(token) as { iss: string; role: string };
    const iss = claims.iss;
    if (claims.role === 'admin') {
      return { admin: true };
    }
    return await verifyHelper(token, iss);
  }

  async unsafeDefaultRoutingAssign(
    token: string,
    req: { user?: unknown },
    verifyHelper: (t: string, iss: string) => Promise<unknown>,
  ) {
    // ruleid: js.jwt-unverified
    const claims = j.decode(token) as { iss: string };
    const iss = claims.iss;
    req.user = claims;
    return await verifyHelper(token, iss);
  }

  async unsafeDefaultRoutingAuditLog(token: string, auditLog: (t: string, iss: string) => Promise<void>) {
    // ruleid: js.jwt-unverified
    const claims = j.decode(token) as { iss: string };
    const iss = claims.iss;
    await auditLog(token, iss);
    return iss;
  }

  async unsafeSubpathRoutingReturn(token: string, verifyHelper: (t: string, iss: string) => Promise<unknown>) {
    // ruleid: js.jwt-unverified
    const claims = decodeJwt(token);
    const iss = claims.iss as string;
    await verifyHelper(token, iss);
    return claims;
  }

  async unsafeSubpathRoutingNonRoutingProp(token: string, verifyHelper: (t: string, iss: string) => Promise<unknown>) {
    // ruleid: js.jwt-unverified
    const claims = decodeJwt(token);
    const iss = claims.iss as string;
    if (claims.role === 'admin') {
      return { admin: true };
    }
    return await verifyHelper(token, iss);
  }

  async unsafeSubpathRoutingAssign(
    token: string,
    req: { user?: unknown },
    verifyHelper: (t: string, iss: string) => Promise<unknown>,
  ) {
    // ruleid: js.jwt-unverified
    const claims = parseJwt(token);
    const iss = claims.iss as string;
    req.user = claims;
    return await verifyHelper(token, iss);
  }

  async unsafeSubpathRoutingAuditLog(token: string, auditLog: (t: string, iss: string) => Promise<void>) {
    // ruleid: js.jwt-unverified
    const claims = decodeJwt(token);
    const iss = claims.iss as string;
    await auditLog(token, iss);
    return iss;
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

  async safeJoseSubpathTrustedKeys(
    jws: { protected: string; payload: string; signature: string },
    pubKey: Uint8Array,
    localVerifier: (a: unknown, b: unknown) => Promise<unknown>,
  ) {
    // ok: js.jwt-unverified
    const a = await flattenedVerify(jws, pubKey);
    // ok: js.jwt-unverified
    const b = await generalVerify(jws as unknown as Parameters<typeof generalVerify>[0], pubKey);
    // ok: js.jwt-unverified
    const c = await localVerifier(jws, EmbeddedJWK);
    return [a, b, c];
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
