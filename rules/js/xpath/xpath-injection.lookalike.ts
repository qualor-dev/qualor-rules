// Standalone file with NO 'xpath' or 'fontoxpath' imports: local objects named `xpath` or
// `fontoxpath` must stay quiet, while DOM `document.evaluate()` still fires.
import express, { Request as ExpressRequest, Response } from 'express';

declare const document: Document;
const app = express();

const xpath = {
  select: (expr: string, doc: unknown) => [expr, doc],
  select1: (expr: string, doc: unknown) => [expr, doc],
  selectWithResolver: (expr: string, doc: unknown) => [expr, doc],
  evaluate: (expr: string, doc: unknown) => [expr, doc],
  parse: (expr: string) => expr,
  useNamespaces: () => (expr: string) => expr,
};

const fontoxpath = {
  evaluateXPath: (expr: string, doc: unknown) => [expr, doc],
  evaluateXPathToString: (expr: string, doc: unknown) => String(expr) + String(doc),
};

app.get('/lookalike', (req: ExpressRequest, res: Response) => {
  const expr = String(req.query.q);
  const label = 'xpath and fontoxpath lookalike test';
  void label;

  // ok: js.xpath-injection
  xpath.select(expr, document);
  // ok: js.xpath-injection
  xpath.select1(expr, document);
  // ok: js.xpath-injection
  xpath.selectWithResolver(expr, document);
  // ok: js.xpath-injection
  xpath.evaluate(expr, document);
  // ok: js.xpath-injection
  xpath.parse(expr);
  // ok: js.xpath-injection
  xpath.useNamespaces()(expr);
  const sel = xpath.useNamespaces();
  // ok: js.xpath-injection
  sel(expr);

  // ok: js.xpath-injection
  fontoxpath.evaluateXPath(expr, document);
  // ok: js.xpath-injection
  fontoxpath.evaluateXPathToString(expr, document);

  // DOM XPath still fires without any library import
  // ruleid: js.xpath-injection
  document.evaluate(`//item[@id='${expr}']`, document, null, 0, null);

  res.end();
});
