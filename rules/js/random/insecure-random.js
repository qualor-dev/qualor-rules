const crypto = require('node:crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

function unsafeSecurityVariables(session, user, res) {
  // ruleid: js.insecure-random
  const sessionToken = Math.random().toString(36).slice(2);
  // ruleid: js.insecure-random
  const csrfToken = (Math.random() + 1).toString(36).substring(2);
  // ruleid: js.insecure-random
  const apiKey = 'sk_' + Math.random().toString(36).slice(2);
  // ruleid: js.insecure-random
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  // ruleid: js.insecure-random
  const nonce = String(Math.floor(Math.random() * 1e9));
  // ruleid: js.insecure-random
  const salt = Math.random().toString(16).slice(2);
  // ruleid: js.insecure-random
  const resetCode = Math.floor(Math.random() * 999999);
  // ruleid: js.insecure-random
  const oauthState = Math.random().toString(36).slice(2);
  // ruleid: js.insecure-random
  const pkceVerifier = Math.random().toString(36).slice(2);

  let password = '';
  for (let i = 0; i < 16; i++) {
    // ruleid: js.insecure-random
    password += ALPHABET[Math.floor(Math.random() * ALPHABET.length)];
  }

  // ruleid: js.insecure-random
  session.secretKey = Math.random().toString(36).slice(2);
  // ruleid: js.insecure-random
  user.recoveryCode += ALPHABET[Math.floor(Math.random() * ALPHABET.length)];

  const payload = {
    // ruleid: js.insecure-random
    authToken: Math.random().toString(36).slice(2),
    // ruleid: js.insecure-random
    userPin: Math.floor(1000 + Math.random() * 9000),
    // ruleid: js.insecure-random
    'X-CSRF-Token': Math.random().toString(36).slice(2),
  };

  // Array.from and .map token/secret builders inside a non-security-named function.
  const builtToken = Array.from(
    { length: 32 },
    // ruleid: js.insecure-random
    () => ALPHABET[Math.floor(Math.random() * ALPHABET.length)],
  ).join('');

  const builtSecret = [...Array(32)]
    // ruleid: js.insecure-random
    .map(() => Math.floor(Math.random() * 16).toString(16))
    .join('');

  // ruleid: js.insecure-random
  res.cookie('session_id', Math.random().toString(36).slice(2));
  // ruleid: js.insecure-random
  res.cookie('csrfToken', Math.random().toString(16).slice(2));
  // ruleid: js.insecure-random
  res.setCookie('auth_token', Math.random().toString(36).slice(2));
  // ruleid: js.insecure-random
  res.cookies.set('session_id', Math.random().toString(36).slice(2));

  return {
    sessionToken,
    csrfToken,
    apiKey,
    otp,
    nonce,
    salt,
    resetCode,
    oauthState,
    pkceVerifier,
    password,
    payload,
    builtToken,
    builtSecret,
  };
}

function generatePassword(length) {
  let out = '';
  for (let i = 0; i < length; i++) {
    // ruleid: js.insecure-random
    out += ALPHABET.charAt(Math.floor(Math.random() * ALPHABET.length));
  }
  return out;
}

const createResetToken = () =>
  // ruleid: js.insecure-random
  Math.random().toString(36).slice(2);

function makeSessionId() {
  return Array.from({ length: 24 }, () =>
    // ruleid: js.insecure-random
    ALPHABET[Math.floor(Math.random() * ALPHABET.length)],
  ).join('');
}

function safeCryptoRandom(res) {
  // ok: js.insecure-random
  const sessionToken = crypto.randomBytes(32).toString('hex');
  // ok: js.insecure-random
  const otp = crypto.randomInt(100000, 1000000).toString();
  // ok: js.insecure-random
  const sessionId = crypto.randomUUID();
  const buf = new Uint8Array(16);
  // ok: js.insecure-random
  crypto.getRandomValues(buf);
  // ok: js.insecure-random
  res.cookie('session_id', sessionId);
  return { sessionToken, otp, sessionId, buf };
}

function safeNonSecurityMathRandom(baseMs, width, colors, items, res) {
  // Backoff jitter, canvas coordinates, colors, sampling, shuffles.
  // ok: js.insecure-random
  const retryDelay = baseMs + Math.random() * 250;
  // ok: js.insecure-random
  const x = Math.random() * width;
  // ok: js.insecure-random
  const color = colors[Math.floor(Math.random() * colors.length)];
  // ok: js.insecure-random
  const shouldSample = Math.random() < 0.1;
  // ok: js.insecure-random
  const shuffled = [...items].sort(() => Math.random() - 0.5);

  // Non-security names that contain substrings like key, code, state, pin, otp, id.
  // ok: js.insecure-random
  const reactKey = Math.random().toString(36).slice(2);
  // ok: js.insecure-random
  const cacheKey = Math.random().toString(36).slice(2);
  // ok: js.insecure-random
  const elementId = Math.random().toString(36).slice(2);
  // ok: js.insecure-random
  const appState = Math.random();
  // ok: js.insecure-random
  const spinAngle = Math.random() * 360;
  // ok: js.insecure-random
  const desktopWidth = Math.random() * 100;
  // ok: js.insecure-random
  const colorCode = Math.floor(Math.random() * 255);

  // Non-security cookie (A/B test bucket).
  // ok: js.insecure-random
  res.cookie('ab_variant', Math.random() < 0.5 ? 'a' : 'b');

  // Property named retryDelay on a security-named service object stays quiet.
  const tokenService = {
    retryDelay: 0,
    // ok: js.insecure-random
    nextJitter: () => Math.random() * 250,
  };
  // ok: js.insecure-random
  tokenService.retryDelay = Math.random() * 250;

  // Function reference passed to a backoff utility.
  // ok: js.insecure-random
  const opts = { random: Math.random };

  return {
    retryDelay,
    x,
    color,
    shouldSample,
    shuffled,
    reactKey,
    cacheKey,
    elementId,
    appState,
    spinAngle,
    desktopWidth,
    colorCode,
    opts,
  };
}

// Known limits:
// - A generic helper whose name carries no security keyword is not followed across call sites.
function randomHex(len) {
  let s = '';
  for (let i = 0; i < len; i++) {
    // todoruleid: js.insecure-random
    s += Math.floor(Math.random() * 16).toString(16);
  }
  return s;
}

function issueTokenViaHelper() {
  return randomHex(32);
}

module.exports = {
  unsafeSecurityVariables,
  generatePassword,
  createResetToken,
  makeSessionId,
  safeCryptoRandom,
  safeNonSecurityMathRandom,
  issueTokenViaHelper,
};
