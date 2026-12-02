// Standalone CommonJS file (no ESM imports): verifies CJS destructured xpath and fontoxpath.
const express = require('express');
const { select, select1, selectWithResolver, evaluate, parse, useNamespaces } = require('xpath');
const { select: cjsSel, parse: cjsParse, useNamespaces: cjsUseNs } = require('xpath');
const { evaluateXPath, evaluateXPathToString: cjsEvalStr } = require('fontoxpath');
const { select: otherSelect } = require('./other-lib');
const { evaluateXPath: otherEval } = require('./other-xpath');

const app = express();

app.get('/cjs-xpath', (req, res) => {
  const user = String(req.query.user);
  const expr = `//users/user[@name='${user}']`;
  const doc = {};

  // ruleid: js.xpath-injection
  select(expr, doc);
  // ruleid: js.xpath-injection
  select1(expr, doc);
  // ruleid: js.xpath-injection
  cjsSel(expr, doc);
  // ruleid: js.xpath-injection
  select({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  select1({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  cjsSel({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  const badOpts = { expression: expr, node: doc };
  select(badOpts);
  // ruleid: js.xpath-injection
  const badOpts1 = { expression: expr, node: doc };
  select1(badOpts1);
  // ruleid: js.xpath-injection
  selectWithResolver(expr, doc, () => null);
  // ruleid: js.xpath-injection
  evaluate(expr, doc, null, 0, null);
  // ruleid: js.xpath-injection
  parse(expr);
  // ruleid: js.xpath-injection
  cjsParse(expr);
  // ruleid: js.xpath-injection
  useNamespaces({ bk: 'http://example.com/book' })(expr, doc);
  // ruleid: js.xpath-injection
  cjsUseNs({ bk: 'http://example.com/book' })(expr, doc);
  const nsSel = useNamespaces({ bk: 'http://example.com/book' });
  // ruleid: js.xpath-injection
  nsSel(expr, doc);
  const cjsNsSel = cjsUseNs({ bk: 'http://example.com/book' });
  // ruleid: js.xpath-injection
  cjsNsSel(expr, doc);

  // fontoxpath CJS destructured
  // ruleid: js.xpath-injection
  evaluateXPath(expr, doc);
  // ruleid: js.xpath-injection
  cjsEvalStr(expr, doc);

  // Safe: parameterised local options object and unrelated destructured look-alikes
  const safeOpts = { expression: '//users/user[@name=$n]', node: doc, variables: { n: user } };
  // ok: js.xpath-injection
  select({ expression: '//users/user[@name=$n]', node: doc, variables: { n: user } });
  // ok: js.xpath-injection
  select1({ expression: '//users/user[@name=$n]', node: doc, variables: { n: user } });
  // ok: js.xpath-injection
  select(safeOpts);
  // ok: js.xpath-injection
  select1(safeOpts);
  // ok: js.xpath-injection
  cjsSel(safeOpts);
  // ok: js.xpath-injection
  evaluateXPath('//users/user[@name=$n]', doc, null, { n: user });
  // ok: js.xpath-injection
  otherSelect(expr, doc);
  // ok: js.xpath-injection
  otherSelect({ expression: expr, node: doc });
  // ok: js.xpath-injection
  const badOtherOpts = { expression: expr, node: doc };
  otherSelect(badOtherOpts);
  // ok: js.xpath-injection
  otherEval(expr, doc);

  res.end();
});

module.exports = { app };
