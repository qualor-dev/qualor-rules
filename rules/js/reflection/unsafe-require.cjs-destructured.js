// Standalone CommonJS file (no ESM imports): verifies CJS destructured createRequire().
const express = require('express');
const { createRequire } = require('node:module');
const { createRequire: makeReq } = require('module');
let { createRequire: letReq } = require('node:module');
var { createRequire: varReq } = require('module');
const { createRequire: fakeCreate } = require('./fake-module');

const app = express();

app.get('/cjs-destructured', (req, res) => {
  const name = String(req.query.mod);

  // ruleid: js.unsafe-require
  createRequire(__filename)(name);
  const r1 = createRequire(__filename);
  // ruleid: js.unsafe-require
  r1(name);

  // ruleid: js.unsafe-require
  makeReq(__filename)(name);
  const r2 = makeReq(__filename);
  // ruleid: js.unsafe-require
  r2(name);

  // ruleid: js.unsafe-require
  letReq(__filename)(name);
  const r3 = letReq(__filename);
  // ruleid: js.unsafe-require
  r3(name);

  // ruleid: js.unsafe-require
  varReq(__filename)(name);
  const r4 = varReq(__filename);
  // ruleid: js.unsafe-require
  r4(name);

  // Safe: constant specifier or unrelated module's createRequire
  // ok: js.unsafe-require
  createRequire(__filename)('./plugins/fixed');
  // ok: js.unsafe-require
  r1('./plugins/fixed');
  // ok: js.unsafe-require
  fakeCreate(__filename)(name);
  const fakeR = fakeCreate(__filename);
  // ok: js.unsafe-require
  fakeR(name);

  res.end();
});

module.exports = { app };
