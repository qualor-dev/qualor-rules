const express = require('express');
const cors = require('cors');
const corsMw = require('cors');
const fastifyCorsCjs = require('@fastify/cors');
const koaCorsCjs = require('@koa/cors');
const customMiddleware = require('./custom-middleware');

const ALLOWED_ORIGINS = ['https://app.example.com', 'https://admin.example.com'];

// --- Express `cors` middleware ---

function unsafeExpressCors() {
  const app = express();

  // Omitted origin defaults to '*'.
  // ruleid: js.cors-credentials
  app.use(cors({ credentials: true }));

  // Explicit wildcard origin with credentials.
  // ruleid: js.cors-credentials
  app.use(cors({ origin: '*', credentials: true }));

  // origin: true reflects any incoming Origin header.
  // ruleid: js.cors-credentials
  app.use(cors({ origin: true, credentials: true }));

  // Wildcard inside an origins array.
  // ruleid: js.cors-credentials
  app.use(cors({ origin: ['https://app.example.com', '*'], credentials: true }));

  // Match-all regex with credentials.
  // ruleid: js.cors-credentials
  app.use(cors({ origin: /.*/, credentials: true }));

  // Unconditional origin callback allowing every origin.
  app.use(
    // ruleid: js.cors-credentials
    cors({
      origin: (origin, cb) => cb(null, true),
      credentials: true,
    }),
  );

  app.use(
    // ruleid: js.cors-credentials
    cors({
      origin(origin, cb) {
        cb(null, true);
      },
      credentials: true,
    }),
  );

  app.use(
    // ruleid: js.cors-credentials
    cors({
      origin(origin, cb) {
        return cb(null, true);
      },
      credentials: true,
    }),
  );

  app.use(
    // ruleid: js.cors-credentials
    cors({
      origin: (origin, cb) => cb(null, origin),
      credentials: true,
    }),
  );

  app.use(
    // ruleid: js.cors-credentials
    cors({
      origin: (_origin, cb) => cb(null, '*'),
      credentials: true,
    }),
  );

  // Local options object passed to cors() and renamed CJS require('cors').
  // ruleid: js.cors-credentials
  const opts = { origin: true, credentials: true };
  app.use(cors(opts));
  // ruleid: js.cors-credentials
  app.use(corsMw({ credentials: true }));

  // Inline require('cors').
  // ruleid: js.cors-credentials
  app.use(require('cors')({ credentials: true }));

  // CommonJS @koa/cors (inline and variable) and @fastify/cors.
  // ruleid: js.cors-credentials
  app.use(koaCorsCjs({ credentials: true }));
  // ruleid: js.cors-credentials
  const koaOpts = { origin: '*', credentials: true };
  app.use(koaCorsCjs(koaOpts));
  // ruleid: js.cors-credentials
  app.register(fastifyCorsCjs, { credentials: true });

  return app;
}

function safeExpressCors() {
  const app = express();

  // Default or wildcard CORS without credentials.
  // ok: js.cors-credentials
  app.use(cors());
  // ok: js.cors-credentials
  app.use(cors({ origin: '*' }));
  // ok: js.cors-credentials
  app.use(cors({ origin: true }));
  // ok: js.cors-credentials
  app.use(cors({ origin: '*', credentials: false }));

  // Explicit allow-listed origins with credentials.
  // ok: js.cors-credentials
  app.use(cors({ origin: 'https://app.example.com', credentials: true }));
  // ok: js.cors-credentials
  app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
  // ok: js.cors-credentials
  app.use(cors({ origin: /\.example\.com$/, credentials: true }));
  app.use(
    // ok: js.cors-credentials
    cors({
      origin: (origin, cb) => {
        if (!origin || ALLOWED_ORIGINS.includes(origin)) {
          cb(null, true);
        } else {
          cb(new Error('Not allowed by CORS'));
        }
      },
      credentials: true,
    }),
  );

  // Options object mutated to restrict origin before passing to cors().
  // ok: js.cors-credentials
  const mutableOpts = { credentials: true };
  mutableOpts.origin = 'https://app.example.com';
  app.use(cors(mutableOpts));

  // Look-alike middleware with credentials: true is not CORS.
  // ok: js.cors-credentials
  app.use(customMiddleware({ credentials: true }));

  return app;
}

// --- Manual response headers (Express / Node http) ---

function unsafeManualHeaders(req, res) {
  // Literal wildcard with credentials (origin first).
  res.setHeader('Access-Control-Allow-Origin', '*');
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function unsafeManualHeadersReversed(req, res) {
  // Literal wildcard with credentials (credentials first, case-insensitive).
  // ruleid: js.cors-credentials
  res.header('access-control-allow-credentials', 'true');
  res.header('access-control-allow-origin', '*');
}

function unsafeManualReflectedOrigin(req, res) {
  // Direct reflection of req.headers.origin.
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function unsafeManualReflectedOriginReversed(req, res) {
  // Direct reflection (credentials first).
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
}

function unsafeManualReflectedLocalHeader(req, res) {
  const origin = req.headers.origin;
  res.setHeader('Access-Control-Allow-Origin', origin);
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function unsafeManualReflectedLocalHeaderReversed(req, res) {
  const origin = req.headers.origin;
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Origin', origin);
}

function unsafeManualReflectedGetReversed(req, res) {
  // ruleid: js.cors-credentials
  res.set('Access-Control-Allow-Credentials', 'true');
  res.set('Access-Control-Allow-Origin', req.get('origin'));
}

function unsafeManualReflectedVar(req, res) {
  const origin = req.get('origin');
  res.set('Access-Control-Allow-Origin', origin);
  // ruleid: js.cors-credentials
  res.set('Access-Control-Allow-Credentials', 'true');
}

function unsafeManualReflectedVarReversed(req, res) {
  const origin = req.get('origin');
  // ruleid: js.cors-credentials
  res.set('Access-Control-Allow-Credentials', 'true');
  res.set('Access-Control-Allow-Origin', origin);
}

function unsafeManualTruthinessOnly(req, res) {
  // Checking only that Origin is non-empty is not an allow-list check.
  const origin = req.headers.origin;
  if (origin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    // ruleid: js.cors-credentials
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
}

function unsafeManualTruthinessReversed(req, res) {
  const origin = req.headers.origin;
  if (origin) {
    // ruleid: js.cors-credentials
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
}

function unsafeManualTruthinessGet(req, res) {
  const origin = req.get('origin');
  if (origin) {
    res.set('Access-Control-Allow-Origin', origin);
    // ruleid: js.cors-credentials
    res.set('Access-Control-Allow-Credentials', 'true');
  }
}

function unsafeManualTruthinessGetReversed(req, res) {
  const origin = req.get('origin');
  if (origin) {
    // ruleid: js.cors-credentials
    res.set('Access-Control-Allow-Credentials', 'true');
    res.set('Access-Control-Allow-Origin', origin);
  }
}

function unsafeManualBracketAndFallback(req, res) {
  res.setHeader('Access-Control-Allow-Origin', req.headers['origin']);
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function unsafeManualFallbackOr(req, res) {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function unsafeManualFallbackNullish(req, res) {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function unsafeManualPreflightOptions(req, res) {
  if (req.method === 'OPTIONS') {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    // ruleid: js.cors-credentials
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    return res.end();
  }
}

function unsafeManualObjectHeaders(req, res) {
  // Object form of res.set() / res.writeHead().
  // ruleid: js.cors-credentials
  res.set({
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Credentials': 'true',
  });
  // ruleid: js.cors-credentials
  res.set({
    'Access-Control-Allow-Origin': req.headers.origin,
    'Access-Control-Allow-Credentials': 'true',
  });
  // ruleid: js.cors-credentials
  res.writeHead(200, {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Credentials': 'true',
  });
  // ruleid: js.cors-credentials
  res.writeHead(200, {
    'Access-Control-Allow-Origin': req.headers.origin,
    'Access-Control-Allow-Credentials': 'true',
  });
}

function safeManualObjectHeadersGuarded(req, res) {
  if (ALLOWED_ORIGINS.includes(req.headers.origin)) {
    // ok: js.cors-credentials
    res.set({
      'Access-Control-Allow-Origin': req.headers.origin,
      'Access-Control-Allow-Credentials': 'true',
    });
  }
}

function safeManualWriteHeadEarlyReturn(req, res) {
  if (!ALLOWED_ORIGINS.includes(req.headers.origin)) {
    return res.end();
  }
  // ok: js.cors-credentials
  res.writeHead(200, {
    'Access-Control-Allow-Origin': req.headers.origin,
    'Access-Control-Allow-Credentials': 'true',
  });
}

function safeManualWildcardOnly(req, res) {
  // Wildcard without credentials.
  // ok: js.cors-credentials
  res.setHeader('Access-Control-Allow-Origin', '*');
}

function safeManualFixedOrigin(req, res) {
  // Fixed origin with credentials.
  res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
  // ok: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function safeManualAllowListed(req, res) {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    // ok: js.cors-credentials
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
}

function safeManualEarlyReturn(req, res) {
  const origin = req.get('origin');
  if (!origin || !ALLOWED_ORIGINS.includes(origin)) {
    return res.status(403).end();
  }
  res.setHeader('Access-Control-Allow-Origin', origin);
  // ok: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function safeManualNestedCheck(req, res) {
  const origin = req.headers.origin;
  if (origin) {
    if (ALLOWED_ORIGINS.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      // ok: js.cors-credentials
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
  }
}

function safeManualTruthinessEarlyReturn(req, res) {
  const origin = req.headers.origin;
  if (origin) {
    if (!ALLOWED_ORIGINS.includes(origin)) {
      return res.status(403).end();
    }
    res.setHeader('Access-Control-Allow-Origin', origin);
    // ok: js.cors-credentials
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
}

// --- Known limits ---

function alwaysAllowOrigin(_origin, cb) {
  cb(null, true);
}

function knownLimits(req, res, externalCorsOpts) {
  const app = express();
  // Named callback function returning true is not followed.
  app.use(
    // todoruleid: js.cors-credentials
    cors({
      origin: alwaysAllowOrigin,
      credentials: true,
    }),
  );
  // Options built in another function or module are not followed.
  // todoruleid: js.cors-credentials
  app.use(cors(externalCorsOpts));

  // Separate middleware setting Allow-Origin and Allow-Credentials in different functions.
  // todoruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  return app;
}

module.exports = {
  unsafeExpressCors,
  safeExpressCors,
  unsafeManualHeaders,
  unsafeManualHeadersReversed,
  unsafeManualReflectedOrigin,
  unsafeManualReflectedVar,
  unsafeManualTruthinessOnly,
  unsafeManualObjectHeaders,
  safeManualWildcardOnly,
  safeManualFixedOrigin,
  safeManualAllowListed,
  safeManualEarlyReturn,
  safeManualNestedCheck,
  knownLimits,
};
