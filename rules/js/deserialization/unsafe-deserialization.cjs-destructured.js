// Standalone CommonJS file (no ESM imports): verifies CJS destructured unserialize() and parse().
const express = require('express');
const { unserialize } = require('node-serialize');
const { unserialize: cjsUnserialize } = require('node-serialize');
let { unserialize: letUnserialize } = require('node-serialize');
var { unserialize: varUnserialize } = require('node-serialize');
const { parse } = require('cryo');
const { parse: cjsCryoParse } = require('cryo');
let { parse: letCryoParse } = require('cryo');
var { parse: varCryoParse } = require('cryo');
const { unserialize: otherUnserialize } = require('./other-serializer');
const { parse: qsParse } = require('qs');

const app = express();

app.post('/cjs-destructured', (req, res) => {
  const payload = String(req.body.payload);

  // node-serialize destructured (shorthand and aliased, const/let/var)
  // ruleid: js.unsafe-deserialization
  unserialize(payload);
  // ruleid: js.unsafe-deserialization
  cjsUnserialize(payload);
  // ruleid: js.unsafe-deserialization
  letUnserialize(payload);
  // ruleid: js.unsafe-deserialization
  varUnserialize(payload);

  // cryo destructured (shorthand and aliased, const/let/var)
  // ruleid: js.unsafe-deserialization
  parse(payload);
  // ruleid: js.unsafe-deserialization
  cjsCryoParse(payload);
  // ruleid: js.unsafe-deserialization
  letCryoParse(payload);
  // ruleid: js.unsafe-deserialization
  varCryoParse(payload);

  // Safe: constant payloads and unrelated destructured imports
  // ok: js.unsafe-deserialization
  unserialize('{"ok":true}');
  // ok: js.unsafe-deserialization
  parse('{"root":0,"references":[]}');
  // ok: js.unsafe-deserialization
  otherUnserialize(payload);
  // ok: js.unsafe-deserialization
  qsParse(payload);

  res.end();
});

module.exports = { app };
