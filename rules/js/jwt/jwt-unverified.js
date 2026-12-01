const jwt = require('jsonwebtoken');
const { verify, decode } = require('jsonwebtoken');
const jose = require('jose');
const {
  UnsecuredJWT,
  EmbeddedJWK,
  jwtVerify,
  compactVerify,
  flattenedVerify,
  generalVerify,
  decodeJwt,
  decodeProtectedHeader,
} = require('jose');
const other = require('./other-jwt');

// jsonwebtoken: verify() explicitly allowing 'none' algorithm.
function unsafeAlgNone(token, secret) {
  // ruleid: js.jwt-unverified
  jwt.verify(token, secret, { algorithms: ['none'] });
  // ruleid: js.jwt-unverified
  jwt.verify(token, secret, { algorithms: ['HS256', 'none'] });
  // ruleid: js.jwt-unverified
  jwt.verify(token, secret, { algorithms: ['NONE'] });
  // ruleid: js.jwt-unverified
  verify(token, secret, { algorithms: ['none'] });
  // ruleid: js.jwt-unverified
  require('jsonwebtoken').verify(token, secret, { algorithms: ['none'] });

  // ruleid: js.jwt-unverified
  const opts = { algorithms: ['HS256', 'none'] };
  jwt.verify(token, secret, opts);

  // ruleid: js.jwt-unverified
  const algs = ['none'];
  jwt.verify(token, secret, { algorithms: algs });
}

// jsonwebtoken: decode() without a matching verify() on the same token in the same function.
function unsafeDecodePlain(token) {
  // ruleid: js.jwt-unverified
  return jwt.decode(token);
}

function unsafeDecodeComplete(token) {
  // ruleid: js.jwt-unverified
  const parsed = jwt.decode(token, { complete: true });
  return parsed.payload;
}

function unsafeDecodeDestructured(token) {
  // ruleid: js.jwt-unverified
  return decode(token);
}

function unsafeDecodeInlineRequire(token) {
  // ruleid: js.jwt-unverified
  return require('jsonwebtoken').decode(token);
}

function unsafeDecodeDifferentToken(token, otherToken, key) {
  // ruleid: js.jwt-unverified
  const claims = jwt.decode(token);
  jwt.verify(otherToken, key, { algorithms: ['RS256'] });
  return claims;
}

const unsafeDecodeArrow = (token) => {
  // ruleid: js.jwt-unverified
  return jwt.decode(token);
};

// jose: UnsecuredJWT.decode, EmbeddedJWK, and decodeJwt without jwtVerify/compactVerify.
async function unsafeJose(token, jws) {
  // ruleid: js.jwt-unverified
  jose.UnsecuredJWT.decode(token);
  // ruleid: js.jwt-unverified
  UnsecuredJWT.decode(token, { issuer: 'urn:example:issuer' });
  // ruleid: js.jwt-unverified
  await jose.jwtVerify(token, jose.EmbeddedJWK);
  // ruleid: js.jwt-unverified
  await jwtVerify(token, EmbeddedJWK, { issuer: 'urn:example:issuer' });
  // ruleid: js.jwt-unverified
  await jose.compactVerify(token, jose.EmbeddedJWK);
  // ruleid: js.jwt-unverified
  await compactVerify(token, EmbeddedJWK);
  // ruleid: js.jwt-unverified
  await jose.flattenedVerify(jws, jose.EmbeddedJWK);
  // ruleid: js.jwt-unverified
  await flattenedVerify(jws, EmbeddedJWK);
  // ruleid: js.jwt-unverified
  await jose.generalVerify(jws, jose.EmbeddedJWK);
  // ruleid: js.jwt-unverified
  await generalVerify(jws, EmbeddedJWK);
}

function unsafeJoseDecode(token) {
  // ruleid: js.jwt-unverified
  return jose.decodeJwt(token);
}

function unsafeJoseDecodeNamed(token) {
  // ruleid: js.jwt-unverified
  return decodeJwt(token);
}

async function unsafeJoseDecodeWrongToken(token, otherToken, jwks) {
  // ruleid: js.jwt-unverified
  const claims = decodeJwt(token);
  await jwtVerify(otherToken, jwks);
  return claims;
}

// Safe usage: proper signature verification, header inspection, decode followed by verify, look-alikes.
function safeJwtVerify(token, key) {
  // ok: js.jwt-unverified
  const a = jwt.verify(token, key, { algorithms: ['RS256'] });
  // ok: js.jwt-unverified
  const b = jwt.verify(token, key, { algorithms: ['HS256', 'HS384'] });
  // ok: js.jwt-unverified
  const c = jwt.verify(token, key);
  return [a, b, c];
}

function safeDecodeThenVerify(token, keyStore) {
  // ok: js.jwt-unverified
  const parsed = jwt.decode(token, { complete: true });
  const key = keyStore.get(parsed.header.kid);
  return jwt.verify(token, key, { algorithms: ['RS256'] });
}

function safeDecodeThenVerifyTry(token, keyStore) {
  let decoded;
  try {
    // ok: js.jwt-unverified
    decoded = decode(token, { complete: true });
  } catch {
    return null;
  }
  try {
    return verify(token, keyStore.get(decoded.header.kid), { algorithms: ['RS256'] });
  } catch {
    return null;
  }
}

const safeDecodeArrowThenVerify = (token, keyStore) => {
  // ok: js.jwt-unverified
  const header = jwt.decode(token, { complete: true })?.header;
  return jwt.verify(token, keyStore.get(header.kid), { algorithms: ['ES256'] });
};

// Top-level unnamed arrow callbacks (not inside any named function).
const topLevelJwtCallbacks = [
  (token, keyStore) => {
    // ok: js.jwt-unverified
    const header = jwt.decode(token, { complete: true })?.header;
    return jwt.verify(token, keyStore.get(header.kid), { algorithms: ['RS256'] });
  },
];

async function safeJose(token, jws, jwks, pubKey) {
  // ok: js.jwt-unverified
  const header = decodeProtectedHeader(token);
  // ok: js.jwt-unverified
  const h2 = jose.decodeProtectedHeader(token);
  // ok: js.jwt-unverified
  const verified = await jwtVerify(token, jwks, { algorithms: ['RS256'] });
  // ok: js.jwt-unverified
  const compact = await compactVerify(token, pubKey);
  // ok: js.jwt-unverified
  const flattened = await flattenedVerify(jws, pubKey);
  // ok: js.jwt-unverified
  const general = await generalVerify(jws, pubKey);
  return [header, h2, verified, compact, flattened, general];
}

async function safeJoseDecodeThenVerify(token, resolver) {
  // ok: js.jwt-unverified
  const claims = decodeJwt(token);
  const jwks = resolver(claims.aud);
  return await jwtVerify(token, jwks);
}

async function safeJoseDecodeThenCompactVerify(token, resolver) {
  // ok: js.jwt-unverified
  const claims = jose.decodeJwt(token);
  const key = resolver(claims.aud);
  return await jose.compactVerify(token, key);
}

// Pre-verification tenant/issuer/kid routing lookup before handing the token to a verifier helper.
async function safeRoutingLookupBeforeVerifier(idToken, verifyHelper) {
  // ok: js.jwt-unverified
  const meta = decodeJwt(idToken);
  const opts = { issuer: `https://login.example.com/${meta.tid}` };
  const verified = await verifyHelper(idToken, opts);
  return verified;
}

function safeRoutingLookupSyncReturn(idToken, verifyHelper) {
  // ok: js.jwt-unverified
  const meta = jose.decodeJwt(idToken);
  const issuer = meta.iss;
  return verifyHelper(idToken, issuer);
}

function safeJwtRoutingLookupBeforeVerifier(token, verifyHelper) {
  // ok: js.jwt-unverified
  const parsed = jwt.decode(token, { complete: true });
  const keyId = parsed.header.kid;
  return verifyHelper(token, keyId);
}

async function safeJwtRoutingLookupAwait(token, verifyHelper) {
  // ok: js.jwt-unverified
  const parsed = jwt.decode(token);
  const issuer = parsed.iss;
  const verified = await verifyHelper(token, issuer);
  return verified;
}

// Bypasses of the routing heuristic MUST still be reported:
// 1) returning the decoded object;
// 2) reading any non-routing property (e.g. claims.role, decoded.payload.isAdmin);
// 3) storing the decoded object onto a property or local variable;
// 4) passing the token to a logger/audit helper instead of a verifier.
async function unsafeReturnAfterRoutingRead(token, verifyHelper) {
  // ruleid: js.jwt-unverified
  const claims = decodeJwt(token);
  const issuer = claims.iss;
  await verifyHelper(token, issuer);
  return claims;
}

async function unsafeJwtReturnAfterRoutingRead(token, verifyHelper) {
  // ruleid: js.jwt-unverified
  const parsed = jwt.decode(token, { complete: true });
  const hdr = parsed.header;
  await verifyHelper(token, hdr);
  return parsed;
}

async function unsafeRoutingPlusRoleBypass(token, verifyHelper, auditLog) {
  // ruleid: js.jwt-unverified
  const claims = decodeJwt(token);
  const tenant = claims.iss;
  if (claims.role === 'admin') {
    auditLog(token, tenant);
    return { admin: true };
  }
  return await verifyHelper(token, tenant);
}

async function unsafeJwtRoutingPlusPayloadBypass(token, verifyHelper) {
  // ruleid: js.jwt-unverified
  const decoded = jwt.decode(token, { complete: true });
  const kid = decoded.header.kid;
  if (decoded.payload.isAdmin) {
    return { admin: true };
  }
  return await verifyHelper(token, kid);
}

async function unsafeRoutingAssignReqUser(token, req, verifyHelper) {
  // ruleid: js.jwt-unverified
  const claims = decodeJwt(token);
  const tenant = claims.iss;
  req.user = claims;
  return await verifyHelper(token, tenant);
}

async function unsafeJwtRoutingAssignVar(token, verifyHelper) {
  // ruleid: js.jwt-unverified
  const claims = jwt.decode(token);
  const tenant = claims.iss;
  const copy = claims;
  const res = await verifyHelper(token, tenant);
  return { res, copy };
}

async function unsafeRoutingOnlyAuditLog(token, auditLog) {
  // ruleid: js.jwt-unverified
  const claims = decodeJwt(token);
  const tenant = claims.iss;
  await auditLog(token, tenant);
  return tenant;
}

async function unsafeJwtRoutingOnlyAuditLog(token, auditLog) {
  // ruleid: js.jwt-unverified
  const claims = jwt.decode(token);
  const tenant = claims.iss;
  await auditLog(token, tenant);
  return tenant;
}

// Direct conditional return of unverified decode in a function that also calls verify().
function unsafeConditionalDirectReturn(token, key, skipVerify) {
  if (skipVerify) {
    // ruleid: js.jwt-unverified
    return jwt.decode(token);
  }
  return jwt.verify(token, key, { algorithms: ['RS256'] });
}

async function unsafeJoseConditionalDirectReturn(token, jwks, skipVerify) {
  if (skipVerify) {
    // ruleid: js.jwt-unverified
    return jose.decodeJwt(token);
  }
  return await jose.jwtVerify(token, jwks);
}

// Top-level unnamed async arrow callbacks for jose.
const topLevelJoseCallbacks = [
  async (token, resolver) => {
    // ok: js.jwt-unverified
    const claims = decodeJwt(token);
    return await jwtVerify(token, resolver(claims.iss));
  },
  async (token, resolver) => {
    // ok: js.jwt-unverified
    const claims = jose.decodeJwt(token);
    return await jose.compactVerify(token, resolver(claims.iss));
  },
];

async function safeLookAlikes(token, key) {
  // ok: js.jwt-unverified
  other.verify(token, key, { algorithms: ['none'] });
  // ok: js.jwt-unverified
  const otherAlgs = ['none'];
  other.verify(token, key, { algorithms: otherAlgs });
  // ok: js.jwt-unverified
  other.decode(token);
  // ok: js.jwt-unverified
  other.UnsecuredJWT.decode(token);
  // ok: js.jwt-unverified
  await other.jwtVerify(token, other.EmbeddedJWK);
  // ok: js.jwt-unverified
  await other.compactVerify(token, other.EmbeddedJWK);
  // ok: js.jwt-unverified
  await other.flattenedVerify(token, other.EmbeddedJWK);
  // ok: js.jwt-unverified
  await other.generalVerify(token, other.EmbeddedJWK);
  // ok: js.jwt-unverified
  other.decodeJwt(token);

  // Local helpers shadowing jose names without subpath imports stay quiet.
  const localVerifyOnly = () => {
    const jwtVerify = (_t, _k) => ({});
    const compactVerify = (_t, _k) => ({});
    const EmbeddedJWK = {};
    // ok: js.jwt-unverified
    jwtVerify(token, EmbeddedJWK);
    // ok: js.jwt-unverified
    compactVerify(token, EmbeddedJWK);
  };
  return localVerifyOnly();
}

function safeLocalDecodeLookAlike(token) {
  const decodeJwt = (_t) => ({});
  // ok: js.jwt-unverified
  return decodeJwt(token);
}

// Known limits:
// - Options built outside the function / imported from another module are not followed.
function limitExternalOpts(token, key, externalOpts) {
  // todoruleid: js.jwt-unverified
  return jwt.verify(token, key, externalOpts);
}

// - Multi-statement conditional unverified branch in the same function as verify() is missed.
function limitConditionalBranchVar(token, key, skipVerify) {
  if (skipVerify) {
    // todoruleid: js.jwt-unverified
    const claims = jwt.decode(token);
    return claims;
  }
  return jwt.verify(token, key, { algorithms: ['RS256'] });
}

// - Decoding only to read routing metadata (iss/tid/kid/alg/header) before awaiting/returning a
//   non-verifying helper whose name does not indicate logging is missed.
async function limitRoutingThenNonVerifier(token, processSession) {
  // todoruleid: js.jwt-unverified
  const meta = decodeJwt(token);
  const issuer = meta.iss;
  await processSession(token, issuer);
  return issuer;
}

// - Decoding in a helper when the caller verifies the token in another function is reported.
function limitCrossFunctionHelper(token) {
  // todook: js.jwt-unverified
  return jwt.decode(token);
}

function callerVerifies(token, key) {
  jwt.verify(token, key, { algorithms: ['RS256'] });
  return limitCrossFunctionHelper(token);
}

module.exports = {
  unsafeAlgNone,
  unsafeDecodePlain,
  unsafeDecodeComplete,
  unsafeDecodeDestructured,
  unsafeDecodeInlineRequire,
  unsafeDecodeDifferentToken,
  unsafeDecodeArrow,
  unsafeJose,
  unsafeJoseDecode,
  unsafeJoseDecodeNamed,
  unsafeJoseDecodeWrongToken,
  safeJwtVerify,
  safeDecodeThenVerify,
  safeDecodeThenVerifyTry,
  safeDecodeArrowThenVerify,
  safeJose,
  safeJoseDecodeThenVerify,
  safeJoseDecodeThenCompactVerify,
  safeLookAlikes,
  limitExternalOpts,
  callerVerifies,
};
