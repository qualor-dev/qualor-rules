import http from 'node:http';
import express, { Request as ExpressRequest, Response } from 'express';
import Fastify from 'fastify';
import type { NextRequest } from 'next/server';
import {
  Body,
  Controller,
  Get,
  Headers,
  Param,
  ParseIntPipe,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import Koa, { Context, Next } from 'koa';
import Router from '@koa/router';
import xpath, {
  select,
  select1,
  selectWithResolver,
  evaluate,
  parse,
  useNamespaces,
} from 'xpath';
import * as xpathNs from 'xpath';
import fontoxpath, {
  evaluateXPath,
  evaluateXPathToString,
  evaluateXPathToNumber,
  evaluateXPathToNumbers,
  evaluateXPathToBoolean,
  evaluateXPathToNodes,
  evaluateXPathToFirstNode,
  evaluateXPathToStrings,
  evaluateXPathToMap,
  evaluateXPathToArray,
  evaluateXPathToAsyncIterator,
  evaluateXPath as aliasedEvalXPath,
} from 'fontoxpath';
import * as fontoxpathNs from 'fontoxpath';
import otherLib from './other-lib';
import { evaluateXPath as fakeEvalXPath } from './other-xpath';
import { getExternalXmlDoc } from './xml-helper';

declare const require: NodeRequire;
declare const document: Document;
declare const doc: Node;
declare const dom: { window: { document: Document } };
declare const page: { evaluate: (expr: string) => Promise<unknown> };
declare const nsResolver: (prefix: string) => string | null;

const app = express();
const fastify = Fastify();
const koaApp = new Koa();
const koaRouter = new Router();

// --- Constant allow-lists (untouched) ---
const QUERIES = {
  // comment inside table
  active: '//users/user[@active="true"]',
  admins: '//users/user[@role="admin"]',
};

const FROZEN_QUERIES = Object.freeze({
  a: '//items/item[@type="a"]',
  b: '//items/item[@type="b"]',
}) as const;

const QUERY_LIST = ['//books/book[1]', '//books/book[2]'];

const QUERY_MAP = new Map<string, string>([
  ['a', '//a'],
  ['b', '//b'],
]);

// --- Mutated tables (NOT valid allow-lists) ---
const MUT_OBJ_INDEX: Record<string, string> = { a: '//a' };
const MUT_OBJ_PROP: Record<string, string> = { a: '//a' };
const MUT_OBJ_ASSIGN: Record<string, string> = { a: '//a' };
const MUT_ARR_PUSH = ['//a'];
const MUT_ARR_UNSHIFT = ['//a'];
const MUT_ARR_SPLICE = ['//a'];
const MUT_MAP = new Map<string, string>([['a', '//a']]);

// --- Express: xpath (npm) in every import/require form ---
app.get('/express/xpath', (req: ExpressRequest, res: Response) => {
  const user = String(req.query.user);
  const expr = `//users/user[@name='${user}']`;

  // Default import
  // ruleid: js.xpath-injection
  xpath.select(expr, doc);
  // ruleid: js.xpath-injection
  xpath.select1(expr, doc);
  // ruleid: js.xpath-injection
  xpath.selectWithResolver(expr, doc, nsResolver);
  // ruleid: js.xpath-injection
  xpath.evaluate(expr, doc, null, 0, null);
  // ruleid: js.xpath-injection
  xpath.parse(expr);
  // ruleid: js.xpath-injection
  xpath.select({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  xpath.select1({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  xpath.useNamespaces({ bk: 'http://example.com/book' })(expr, doc);
  const nsSelect = xpath.useNamespaces({ bk: 'http://example.com/book' });
  // ruleid: js.xpath-injection
  nsSelect(expr, doc);

  // Namespace import
  // ruleid: js.xpath-injection
  xpathNs.select(expr, doc);

  // CJS require
  const cjsXpath = require('xpath');
  // ruleid: js.xpath-injection
  cjsXpath.select(expr, doc);

  // Named imports
  // ruleid: js.xpath-injection
  select(expr, doc);
  // ruleid: js.xpath-injection
  select1(expr, doc);
  // ruleid: js.xpath-injection
  select({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  select1({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  selectWithResolver(expr, doc, nsResolver);
  // ruleid: js.xpath-injection
  evaluate(expr, doc, null, 0, null);
  // ruleid: js.xpath-injection
  parse(expr);
  // ruleid: js.xpath-injection
  useNamespaces({ bk: 'http://example.com/book' })(expr, doc);
  const namedNsSelect = useNamespaces({ bk: 'http://example.com/book' });
  // ruleid: js.xpath-injection
  namedNsSelect(expr, doc);

  // Inline require('xpath')
  // ruleid: js.xpath-injection
  require('xpath').select(expr, doc);
  // ruleid: js.xpath-injection
  require('xpath').select1(expr, doc);
  // ruleid: js.xpath-injection
  require('xpath').select({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  require('xpath').select1({ expression: expr, node: doc });
  // ruleid: js.xpath-injection
  require('xpath').selectWithResolver(expr, doc, nsResolver);
  // ruleid: js.xpath-injection
  require('xpath').evaluate(expr, doc, null, 0, null);
  // ruleid: js.xpath-injection
  require('xpath').parse(expr);
  // ruleid: js.xpath-injection
  require('xpath').useNamespaces({ bk: 'http://example.com/book' })(expr, doc);
  const inlineNsSelect = require('xpath').useNamespaces({ bk: 'http://example.com/book' });
  // ruleid: js.xpath-injection
  inlineNsSelect(expr, doc);

  res.end();
});

// --- Express: fontoxpath in every import/require form ---
app.get('/express/fontoxpath', (req: ExpressRequest, res: Response) => {
  const user = String(req.query.user);
  const expr = `//users/user[@name='${user}']`;

  // ruleid: js.xpath-injection
  fontoxpath.evaluateXPath(expr, doc);
  // ruleid: js.xpath-injection
  fontoxpathNs.evaluateXPathToString(expr, doc);
  const cjsFx = require('fontoxpath');
  // ruleid: js.xpath-injection
  cjsFx.evaluateXPathToNodes(expr, doc);
  // ruleid: js.xpath-injection
  require('fontoxpath').evaluateXPathToBoolean(expr, doc);

  // Named + aliased imports covering all evaluateXPath* functions
  // ruleid: js.xpath-injection
  evaluateXPath(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToString(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToNumber(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToNumbers(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToBoolean(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToNodes(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToFirstNode(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToStrings(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToMap(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToArray(expr, doc);
  // ruleid: js.xpath-injection
  evaluateXPathToAsyncIterator(expr, doc);
  // ruleid: js.xpath-injection
  aliasedEvalXPath(expr, doc);

  res.end();
});

// --- Express: DOM document.evaluate(), createExpression(), XPathEvaluator, DOMParser ---
app.get('/express/dom', (req: ExpressRequest, res: Response) => {
  const expr = `//item[@id='${req.query.id}']`;

  // ruleid: js.xpath-injection
  document.evaluate(expr, document, null, 0, null);
  // ruleid: js.xpath-injection
  document.createExpression(expr, null);
  // ruleid: js.xpath-injection
  dom.window.document.evaluate(expr, dom.window.document, null, 0, null);
  // ruleid: js.xpath-injection
  dom.window.document.createExpression(expr, null);
  // ruleid: js.xpath-injection
  new XPathEvaluator().evaluate(expr, document, null, 0, null);
  // ruleid: js.xpath-injection
  new XPathEvaluator().createExpression(expr, null);

  const evaluator = new XPathEvaluator();
  // ruleid: js.xpath-injection
  evaluator.evaluate(expr, document, null, 0, null);
  // ruleid: js.xpath-injection
  evaluator.createExpression(expr, null);

  const xmlDoc = new DOMParser().parseFromString('<root/>', 'text/xml');
  // ruleid: js.xpath-injection
  xmlDoc.evaluate(expr, xmlDoc, null, 0, null);
  // ruleid: js.xpath-injection
  xmlDoc.createExpression(expr, null);

  res.end();
});

// --- Node http ---
http.createServer((req, res) => {
  // ruleid: js.xpath-injection
  xpath.select(`//route[@path='${req.url}']`, doc);
  // ok: js.xpath-injection
  xpath.parse('//route[@path=$p]').select({ node: doc, variables: { p: req.url } });
  res.end();
});

// --- Fastify ---
fastify.get('/fastify/:name', async (request, reply) => {
  // ruleid: js.xpath-injection
  const nodes = xpath.select(`//user[@name='${(request.params as any).name}']`, doc);
  // ok: js.xpath-injection
  const safeNodes = evaluateXPath('//user[@name=$n]', doc, null, { n: (request.params as any).name });
  return reply.send({ nodes, safeNodes });
});

fastify.get('/fastify/one', async (req) => {
  // ruleid: js.xpath-injection
  return evaluateXPathToString(`//user[@id='${(req.query as any).id}']`, doc);
});

// --- Next.js App Router ---
export async function GET(request: NextRequest, { params }: { params: { slug: string } }) {
  const q = request.nextUrl.searchParams.get('q') ?? '';
  // ruleid: js.xpath-injection
  const n1 = xpath.select(`//post[@title='${q}']`, doc);
  // ruleid: js.xpath-injection
  const n2 = evaluateXPath(`//post[@slug='${params.slug}']`, doc);
  // ok: js.xpath-injection
  const n3 = evaluateXPath('//post[@slug=$s]', doc, null, { s: params.slug });
  return Response.json({ n1, n2, n3 });
}

// --- NestJS ---
@Controller('xml')
export class XmlController {
  @Post('search')
  search(
    @Body('term') term: string,
    @Query('tag') tag: string,
    @Headers('x-ns') ns: string,
    @Param('limit', ParseIntPipe) limit: number,
    @Req() req: ExpressRequest,
  ) {
    // ruleid: js.xpath-injection
    xpath.select(`//doc[contains(., '${term}')]`, doc);
    // ruleid: js.xpath-injection
    evaluateXPath(`//doc[@tag='${tag}']`, doc);
    // ruleid: js.xpath-injection
    xpath.parse(`//doc[@ns='${ns}']`);
    // ruleid: js.xpath-injection
    document.evaluate(`//doc[@k='${req.cookies.k}']`, document, null, 0, null);
    // ok: js.xpath-injection
    xpath.select(`//doc[position() <= ${limit}]`, doc);
    return { ok: true };
  }
}

// --- Koa ---
koaApp.use(async (ctx: Context, next: Next) => {
  // ruleid: js.xpath-injection
  xpath.select(`//item[@q='${ctx.query.q}']`, doc);
  // ruleid: js.xpath-injection
  evaluateXPath(`//item[@name='${(ctx.request as any).body.name}']`, doc);
  await next();
  // ctx.body is response body, not request input
  // ok: js.xpath-injection
  xpath.select(`//audit[@out='${ctx.body}']`, doc);
});

koaRouter.get('/koa/:id', async (ctx) => {
  // ruleid: js.xpath-injection
  xpath.select1(`//item[@id='${ctx.params.id}']`, doc);
  // ok: js.xpath-injection
  xpath.parse('//item[@id=$id]').select1({ node: doc, variables: { id: ctx.params.id } });
});

// --- Safe (ok:) cases ---
app.get('/safe', async (req: ExpressRequest, res: Response) => {
  const user = String(req.query.user);
  const key = String(req.query.key);

  // Parameterised xpath.parse(CONST) with variables
  const compiled = xpath.parse('//users/user[@name=$name]');
  // ok: js.xpath-injection
  compiled.select({ node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  xpath.parse('//users/user[@name=$name]').select({ node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  xpath.parse('//users/user[@name=$name]').select1({ node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  xpath.parse('//users/user[@name=$name]').evaluateString({ node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  xpath.parse('//users/user[@name=$name]').evaluateBoolean({ node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  xpath.parse('//users/user[@name=$name]').evaluateNumber({ node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  xpath.parse('//users/user[@name=$name]').evaluateNodeSet({ node: doc, variables: { name: user } });

  // Parameterised xpath.select / select1 options object with constant expression + variables
  // ok: js.xpath-injection
  xpath.select({ expression: '//users/user[@name=$name]', node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  xpath.select1({ expression: '//users/user[@name=$name]', node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  select({ expression: '//users/user[@name=$name]', node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  select1({ expression: '//users/user[@name=$name]', node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  require('xpath').select({ expression: '//users/user[@name=$name]', node: doc, variables: { name: user } });
  // ok: js.xpath-injection
  require('xpath').select1({ expression: '//users/user[@name=$name]', node: doc, variables: { name: user } });

  // Parameterised fontoxpath with constant expression + variables in 4th arg
  // ok: js.xpath-injection
  evaluateXPath('//users/user[@name=$name]', doc, null, { name: user });
  // ok: js.xpath-injection
  evaluateXPathToString('//users/user[@name=$name]/email', doc, null, { name: user });
  // ok: js.xpath-injection
  fontoxpath.evaluateXPathToNodes('//users/user[@name=$name]', doc, null, { name: user });

  // Constants
  // ok: js.xpath-injection
  xpath.select('//users/user', doc);
  // ok: js.xpath-injection
  document.evaluate('//users/user', document, null, 0, null);
  // ok: js.xpath-injection
  new XPathEvaluator().evaluate('//users/user', document, null, 0, null);

  // Numeric conversions
  // ok: js.xpath-injection
  xpath.select(`//item[${Number.parseInt(user, 10)}]`, doc);
  // ok: js.xpath-injection
  xpath.select(`//item[@score > ${Number.parseFloat(user)}]`, doc);
  // ok: js.xpath-injection
  xpath.select(`//item[${parseInt(user, 10)}]`, doc);
  // ok: js.xpath-injection
  xpath.select(`//item[@score > ${parseFloat(user)}]`, doc);
  // ok: js.xpath-injection
  evaluateXPath(`//item[${Number(user)}]`, doc);

  // Constant allow-list lookups
  // ok: js.xpath-injection
  xpath.select(QUERIES[key as keyof typeof QUERIES], doc);
  // ok: js.xpath-injection
  xpath.select(FROZEN_QUERIES[key as keyof typeof FROZEN_QUERIES], doc);
  // ok: js.xpath-injection
  evaluateXPath(QUERY_LIST[req.query.i as unknown as number], doc);
  // ok: js.xpath-injection
  evaluateXPath(QUERY_MAP.get(key)!, doc);

  // Look-alikes (must stay quiet!)
  // ok: js.xpath-injection
  await page.evaluate(user);
  // ok: js.xpath-injection
  otherLib.select(user, doc);
  // ok: js.xpath-injection
  otherLib.select1(user, doc);
  // ok: js.xpath-injection
  otherLib.evaluate(user, doc);
  // ok: js.xpath-injection
  otherLib.createExpression(user, null);
  // ok: js.xpath-injection
  otherLib.parse(user);
  // ok: js.xpath-injection
  otherLib.evaluateXPath(user, doc);
  // ok: js.xpath-injection
  fakeEvalXPath(user, doc);
  // ok: js.xpath-injection
  require('./other-lib').select(user, doc);
  // ok: js.xpath-injection
  require('./other-lib').evaluateXPath(user, doc);

  res.end();
});

// --- Negative allow-list tests (MUST stay ruleid:) ---
app.get('/unsafe/allowlists', (req: ExpressRequest, res: Response) => {
  const q = String(req.query.q);

  // Fallback to request data
  // ruleid: js.xpath-injection
  xpath.select(QUERIES[q as keyof typeof QUERIES] || q, doc);

  // Sink nested inside allow-list key (verifies exact: true)
  // ruleid: js.xpath-injection
  const nested = QUERIES[String(xpath.select1(q, doc)) as keyof typeof QUERIES];
  void nested;

  // Mutated tables must NOT sanitize
  MUT_OBJ_INDEX['x'] = q;
  // ruleid: js.xpath-injection
  xpath.select(MUT_OBJ_INDEX[q], doc);

  MUT_OBJ_PROP.extra = q;
  // ruleid: js.xpath-injection
  xpath.select(MUT_OBJ_PROP[q], doc);

  Object.assign(MUT_OBJ_ASSIGN, { extra: q });
  // ruleid: js.xpath-injection
  xpath.select(MUT_OBJ_ASSIGN[q], doc);

  MUT_ARR_PUSH.push(q);
  // ruleid: js.xpath-injection
  evaluateXPath(MUT_ARR_PUSH[0], doc);

  MUT_ARR_UNSHIFT.unshift(q);
  // ruleid: js.xpath-injection
  evaluateXPath(MUT_ARR_UNSHIFT[0], doc);

  MUT_ARR_SPLICE.splice(0, 0, q);
  // ruleid: js.xpath-injection
  evaluateXPath(MUT_ARR_SPLICE[req.query.i as any], doc);

  MUT_MAP.set('x', q);
  // ruleid: js.xpath-injection
  evaluateXPath(MUT_MAP.get(q)!, doc);

  res.end();
});

// Non-handler function (ok:)
function helperNotHandler(input: { query: { q: string } }, out: { send: (v: unknown) => void }) {
  // ok: js.xpath-injection
  out.send(xpath.select(input.query.q, doc));
}

// --- Known limits (todo lines) ---

// Limit: an XML Document returned by an external helper is not tracked as a DOM XPath receiver.
app.get('/limit/external-doc', (req: ExpressRequest, res: Response) => {
  const xmlDoc = getExternalXmlDoc();
  // todoruleid: js.xpath-injection
  xmlDoc.evaluate(`//item[@id='${req.query.id}']`, xmlDoc, null, 0, null);
  res.end();
});

// Limit: a handler whose second parameter is not a recognised response name is not a source.
function customHandler(request: ExpressRequest, out: Response) {
  // todoruleid: js.xpath-injection
  xpath.select(`//user[@name='${request.query.u}']`, doc);
  out.end();
}

// Limit: a destructured parameter with a default value is not a source.
app.get('/limit/default-destr', ({ query = {} as any }: ExpressRequest, res: Response) => {
  // todoruleid: js.xpath-injection
  xpath.select(`//user[@name='${query.u}']`, doc);
  res.end();
});

// Limit: custom string escaping before interpolating into XPath is not recognised as a sanitizer.
app.get('/limit/custom-escape', (req: ExpressRequest, res: Response) => {
  const safe = String(req.query.u).replace(/'/g, '');
  // todook: js.xpath-injection
  xpath.select(`//user[@name='${safe}']`, doc);
  res.end();
});
