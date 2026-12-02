import http from 'node:http';
import path from 'node:path';
import nodeModule, { createRequire, createRequire as makeEsmReq } from 'node:module';
import * as moduleNs from 'node:module';
import fakeMod, { createRequire as fakeCreateRequire } from './fake-module';
import * as fakeModNs from './fake-module';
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
  ParseUUIDPipe,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import Koa, { Context, Next } from 'koa';
import Router from '@koa/router';

declare const require: NodeRequire;
declare const module: NodeModule;

const app = express();
const fastify = Fastify();
const koaApp = new Koa();
const koaRouter = new Router();

// --- Constant allow-lists (untouched) ---
const PLUGIN_MAP = {
  // comment inside table
  pdf: './plugins/pdf',
  csv: './plugins/csv',
};

const TYPED_PLUGINS: Record<string, string> = {
  xml: './plugins/xml',
  yaml: './plugins/yaml',
};

const FROZEN_PLUGINS = Object.freeze({
  json: './plugins/json',
  html: './plugins/html',
}) as const;

const PLUGIN_LIST = ['./plugins/a', './plugins/b'];

const MAP_PLUGINS = new Map<string, string>([
  ['v1', './plugins/v1'],
  ['v2', './plugins/v2'],
]);

const ALLOWED_NAMES = ['alpha', 'beta'] as const;
const ALLOWED_SET = new Set<string>(['gamma', 'delta']);

const LOADERS: Record<string, () => Promise<unknown>> = {
  a: () => import('./plugins/a'),
  b: () => import('./plugins/b'),
};

// --- Mutated tables (NOT valid allow-lists) ---
const MUT_OBJ_INDEX: Record<string, string> = { a: './plugins/a' };
const MUT_OBJ_PROP: Record<string, string> = { a: './plugins/a' };
const MUT_OBJ_ASSIGN: Record<string, string> = { a: './plugins/a' };
const MUT_ARR_PUSH = ['./plugins/a'];
const MUT_ARR_UNSHIFT = ['./plugins/a'];
const MUT_ARR_SPLICE = ['./plugins/a'];
const MUT_MAP = new Map<string, string>([['a', './plugins/a']]);
const MUT_SET = new Set<string>(['a']);
const MUT_ALLOW_PUSH = ['a'];
const MUT_ALLOW_UNSHIFT = ['a'];
const MUT_ALLOW_SPLICE = ['a'];
const MUT_ALLOW_INDEX = ['a'];

// --- Express: require(), module.require(), createRequire(), dynamic import() ---
app.get('/express/sinks/:plugin', async (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);

  // ruleid: js.unsafe-require
  require(req.query.mod as string);
  // ruleid: js.unsafe-require
  require(req.params.plugin);
  // ruleid: js.unsafe-require
  require('./plugins/' + name);
  // ruleid: js.unsafe-require
  require(`./plugins/${req.headers['x-plugin']}`);
  // ruleid: js.unsafe-require
  require(req.cookies.theme);

  // path.basename() alone still resolves bare node_modules specifiers, and '..' traverses up.
  // ruleid: js.unsafe-require
  require(path.basename(name));
  // ruleid: js.unsafe-require
  require('./plugins/' + path.basename(name));

  // module.require()
  // ruleid: js.unsafe-require
  module.require(name);

  // createRequire() inline and via variable (named import, default import, namespace, CJS)
  // ruleid: js.unsafe-require
  createRequire(import.meta.url)(name);
  const localReq = createRequire(import.meta.url);
  // ruleid: js.unsafe-require
  localReq(name);

  // ruleid: js.unsafe-require
  makeEsmReq(import.meta.url)(name);
  const aliasedEsmReq = makeEsmReq(import.meta.url);
  // ruleid: js.unsafe-require
  aliasedEsmReq(name);

  // ruleid: js.unsafe-require
  nodeModule.createRequire(import.meta.url)(name);
  const defReq = nodeModule.createRequire(import.meta.url);
  // ruleid: js.unsafe-require
  defReq(name);

  // ruleid: js.unsafe-require
  moduleNs.createRequire(import.meta.url)(name);
  const nsReq = moduleNs.createRequire(import.meta.url);
  // ruleid: js.unsafe-require
  nsReq(name);

  const cjsMod = require('node:module');
  // ruleid: js.unsafe-require
  cjsMod.createRequire(__filename)(name);
  const cjsReq = cjsMod.createRequire(__filename);
  // ruleid: js.unsafe-require
  cjsReq(name);

  // ruleid: js.unsafe-require
  require('module').createRequire(__filename)(name);
  const inlineCjsReq = require('module').createRequire(__filename);
  // ruleid: js.unsafe-require
  inlineCjsReq(name);

  const { createRequire: makeReq } = require('node:module');
  // ruleid: js.unsafe-require
  makeReq(__filename)(name);
  const destructReq = makeReq(__filename);
  // ruleid: js.unsafe-require
  destructReq(name);

  // Dynamic import()
  // ruleid: js.unsafe-require
  await import(name);
  // ruleid: js.unsafe-require
  await import(`./plugins/${req.params.plugin}`);
  // ruleid: js.unsafe-require
  await import(name, { with: { type: 'json' } });

  res.end();
});

// Express: body, destructuring, and container propagators (push, unshift, Map.set)
app.post('/express/body', async (req: ExpressRequest, res: Response) => {
  const { mod } = req.body;
  // ruleid: js.unsafe-require
  require(mod);

  const arr1: string[] = [];
  arr1.push(req.body.first);
  // ruleid: js.unsafe-require
  require(arr1[0]);

  const arr2: string[] = [];
  arr2.unshift(req.body.second);
  // ruleid: js.unsafe-require
  require(arr2[0]);

  const m = new Map<string, string>();
  m.set('k', req.body.third);
  // ruleid: js.unsafe-require
  require(m.get('k')!);

  res.end();
});

app.get('/express/destr', ({ query }: ExpressRequest, res: Response) => {
  // ruleid: js.unsafe-require
  require(String(query.mod));
  res.end();
});

// --- Node http ---
http.createServer(async (req, res) => {
  // ruleid: js.unsafe-require
  await import(`./handlers${req.url}`);
  // ok: js.unsafe-require
  await import('./handlers/health');
  res.end();
});

// --- Fastify ---
fastify.get('/fastify/:name', async (request, reply) => {
  // ruleid: js.unsafe-require
  await import(String((request.params as any).name));
  // ok: js.unsafe-require
  await import('./plugins/fixed');
  return reply.send({ ok: true });
});

fastify.get('/fastify-one', async (req) => {
  // ruleid: js.unsafe-require
  return import(String((req.query as any).mod));
});

fastify.route({
  method: 'POST',
  url: '/fastify-route',
  handler: async (req) => {
    // ruleid: js.unsafe-require
    return require(String((req.body as any).mod));
  },
});

// --- Next.js App Router ---
export async function GET(request: NextRequest, { params }: { params: { slug: string } }) {
  const mod = request.nextUrl.searchParams.get('mod') ?? '';
  // ruleid: js.unsafe-require
  await import(mod);
  // ruleid: js.unsafe-require
  await import(`./pages/${params.slug}`);
  // ok: js.unsafe-require
  await import('./pages/index');
  return Response.json({ ok: true });
}

export async function POST(request: NextRequest) {
  const data = await request.json();
  // ruleid: js.unsafe-require
  require(data.driver);
  return Response.json({ ok: true });
}

// --- NestJS ---
@Controller('plugins')
export class PluginsController {
  @Get(':id')
  async load(
    @Param('id') id: string,
    @Query('name') name: string,
    @Headers('x-driver') driver: string,
    @Param('num', ParseIntPipe) num: number,
    @Param('uuid', ParseUUIDPipe) uuid: string,
  ) {
    // ruleid: js.unsafe-require
    await import(`./plugins/${id}`);
    // ruleid: js.unsafe-require
    require(name);
    // ruleid: js.unsafe-require
    require(driver);
    // ok: js.unsafe-require
    await import(`./versions/v${num}`);
    // ok: js.unsafe-require
    await import(`./entries/${uuid}`);
    return { ok: true };
  }

  @Post('run')
  async run(@Body('adapter') adapter: string, @Req() req: ExpressRequest) {
    // ruleid: js.unsafe-require
    require(adapter);
    // ruleid: js.unsafe-require
    require(String(req.query.extra));
    return { ok: true };
  }
}

// --- Koa ---
koaApp.use(async (ctx: Context, next: Next) => {
  // ruleid: js.unsafe-require
  await import(String(ctx.query.plugin));
  // ruleid: js.unsafe-require
  require(String((ctx.request as any).body.mod));
  await next();
  // ctx.body is the response body, not untrusted request input
  // ok: js.unsafe-require
  require(String(ctx.body));
});

koaRouter.get('/koa/:plugin', async (ctx) => {
  // ruleid: js.unsafe-require
  await import(`./plugins/${ctx.params.plugin}`);
  // ok: js.unsafe-require
  await import('./plugins/default');
});

// --- Safe (ok:) cases ---
app.get('/safe', async (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  const idx = Number(req.query.idx);

  // Constant specifiers
  // ok: js.unsafe-require
  require('./plugins/pdf');
  // ok: js.unsafe-require
  module.require('./plugins/pdf');
  const safeCustomReq = createRequire(import.meta.url);
  // ok: js.unsafe-require
  safeCustomReq('./plugins/pdf');
  // ok: js.unsafe-require
  await import('./plugins/pdf');
  // ok: js.unsafe-require
  await import('./data.json', { with: { type: 'json' } });

  // require.resolve() only resolves path; does not load or execute module
  // ok: js.unsafe-require
  require.resolve(name);

  // Numeric conversions
  // ok: js.unsafe-require
  require('./v' + Number.parseInt(name, 10));
  // ok: js.unsafe-require
  require('./v' + Number.parseFloat(name));
  // ok: js.unsafe-require
  require('./v' + parseInt(name, 10));
  // ok: js.unsafe-require
  require('./v' + parseFloat(name));
  // ok: js.unsafe-require
  require('./v' + idx);

  // Constant allow-list lookups (object, typed object, frozen, array, Map, loader map)
  // ok: js.unsafe-require
  require(PLUGIN_MAP[name as keyof typeof PLUGIN_MAP]);
  // ok: js.unsafe-require
  require(TYPED_PLUGINS[name]);
  // ok: js.unsafe-require
  require(FROZEN_PLUGINS[name as keyof typeof FROZEN_PLUGINS]);
  // ok: js.unsafe-require
  require(PLUGIN_LIST[req.query.i as unknown as number]);
  // ok: js.unsafe-require
  require(MAP_PLUGINS.get(name)!);
  // ok: js.unsafe-require
  await LOADERS[name]?.();

  // Switch and if/ternary branches selecting constants
  let chosen = './plugins/default';
  switch (name) {
    case 'pdf':
      chosen = './plugins/pdf';
      break;
    case 'csv':
      chosen = './plugins/csv';
      break;
  }
  // ok: js.unsafe-require
  require(chosen);

  const ternaryMod = name === 'pdf' ? './plugins/pdf' : './plugins/csv';
  // ok: js.unsafe-require
  await import(ternaryMod);

  // Object.hasOwn / hasOwnProperty / includes / Set.has guards
  if (Object.hasOwn(PLUGIN_MAP, name)) {
    // ok: js.unsafe-require
    require(`./plugins/${name}`);
  }
  if (Object.prototype.hasOwnProperty.call(TYPED_PLUGINS, name)) {
    // ok: js.unsafe-require
    require(`./plugins/${name}`);
  }
  if (FROZEN_PLUGINS.hasOwnProperty(name)) {
    // ok: js.unsafe-require
    require(`./plugins/${name}`);
  }
  if (ALLOWED_NAMES.includes(name)) {
    // ok: js.unsafe-require
    await import(`./plugins/${name}`);
  }
  if (ALLOWED_SET.has(name)) {
    // ok: js.unsafe-require
    await import(`./plugins/${name}`);
  }

  // Look-alike method on non-module object and createRequire from non-module package
  const helper = { require: (x: string) => x };
  // ok: js.unsafe-require
  helper.require(name);
  // ok: js.unsafe-require
  fakeCreateRequire(import.meta.url)(name);
  // ok: js.unsafe-require
  fakeMod.createRequire(import.meta.url)(name);
  // ok: js.unsafe-require
  fakeModNs.createRequire(import.meta.url)(name);
  const cjsFakeMod = require('./fake-module');
  // ok: js.unsafe-require
  cjsFakeMod.createRequire(__filename)(name);
  // ok: js.unsafe-require
  require('./fake-module').createRequire(__filename)(name);
  const cjsFakeReq = require('./fake-module').createRequire(__filename);
  // ok: js.unsafe-require
  cjsFakeReq(name);

  res.end();
});

// Early-return and throw allow-list guards (ok:)
app.get('/safe/guard-hasown', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!Object.hasOwn(PLUGIN_MAP, name)) return res.status(400).end();
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-hasown-block', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!Object.prototype.hasOwnProperty.call(PLUGIN_MAP, name)) {
    return res.status(400).end();
  }
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-hasown-prop-ret', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!PLUGIN_MAP.hasOwnProperty(name)) return res.status(400).end();
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-hasown-throw', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!PLUGIN_MAP.hasOwnProperty(name)) throw new Error('invalid');
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-hasown-call-throw', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!Object.prototype.hasOwnProperty.call(PLUGIN_MAP, name)) throw new Error('invalid');
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-hasown-throw-block', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!Object.hasOwn(TYPED_PLUGINS, name)) {
    throw new Error('invalid');
  }
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-includes', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!ALLOWED_NAMES.includes(name)) return res.status(400).end();
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-includes-block', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!ALLOWED_NAMES.includes(name)) {
    return res.status(400).end();
  }
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-set-throw', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!ALLOWED_SET.has(name)) throw new Error('invalid');
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

app.get('/safe/guard-set-throw-block', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!ALLOWED_SET.has(name)) {
    throw new Error('invalid');
  }
  // ok: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});

// --- Negative sanitizer tests (MUST stay ruleid:) ---
app.get('/unsafe/allowlist-bypasses', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);

  // Fallback to request data
  // ruleid: js.unsafe-require
  require(PLUGIN_MAP[name as keyof typeof PLUGIN_MAP] || name);
  // ruleid: js.unsafe-require
  require(MAP_PLUGINS.get(name) ?? name);

  // Sink nested inside allow-list key (verifies exact: true on lookup sanitizer)
  // ruleid: js.unsafe-require
  const nested = PLUGIN_MAP[require(name) as keyof typeof PLUGIN_MAP];
  void nested;

  // Sinks nested inside numeric sanitizers (verifies exact: true on all 5 numeric sanitizers)
  // ruleid: js.unsafe-require
  void Number.parseInt(require(name), 10);
  // ruleid: js.unsafe-require
  void Number.parseFloat(require(name));
  // ruleid: js.unsafe-require
  void parseInt(require(name), 10);
  // ruleid: js.unsafe-require
  void parseFloat(require(name));
  // ruleid: js.unsafe-require
  void Number(require(name));

  // Sinks nested inside guard conditions (verifies identifier-only $KEY and exact: true)
  // ruleid: js.unsafe-require
  if (Object.hasOwn(PLUGIN_MAP, require(name))) {
    res.write('ok');
  }
  // ruleid: js.unsafe-require
  if (ALLOWED_NAMES.includes(require(name))) {
    res.write('ok');
  }
  // ruleid: js.unsafe-require
  if (ALLOWED_SET.has(require(name))) {
    res.write('ok');
  }

  // Mutated allow-lists must NOT sanitize
  MUT_OBJ_INDEX['x'] = name;
  // ruleid: js.unsafe-require
  require(MUT_OBJ_INDEX[name]);

  MUT_OBJ_PROP.extra = name;
  // ruleid: js.unsafe-require
  require(MUT_OBJ_PROP[name]);

  Object.assign(MUT_OBJ_ASSIGN, { extra: name });
  // ruleid: js.unsafe-require
  require(MUT_OBJ_ASSIGN[name]);

  MUT_ARR_PUSH.push(name);
  // ruleid: js.unsafe-require
  require(MUT_ARR_PUSH[0]);

  MUT_ARR_UNSHIFT.unshift(name);
  // ruleid: js.unsafe-require
  require(MUT_ARR_UNSHIFT[0]);

  MUT_ARR_SPLICE.splice(0, 0, name);
  // ruleid: js.unsafe-require
  require(MUT_ARR_SPLICE[req.query.i as any]);

  MUT_MAP.set('x', name);
  // ruleid: js.unsafe-require
  require(MUT_MAP.get(name)!);

  // Mutated guard lists/sets must NOT sanitize
  MUT_SET.add(name);
  if (MUT_SET.has(name)) {
    // ruleid: js.unsafe-require
    require(name);
  }
  MUT_ALLOW_PUSH.push(name);
  if (MUT_ALLOW_PUSH.includes(name)) {
    // ruleid: js.unsafe-require
    require(name);
  }
  MUT_ALLOW_UNSHIFT.unshift(name);
  if (MUT_ALLOW_UNSHIFT.includes(name)) {
    // ruleid: js.unsafe-require
    require(name);
  }
  MUT_ALLOW_SPLICE.splice(0, 0, name);
  if (MUT_ALLOW_SPLICE.includes(name)) {
    // ruleid: js.unsafe-require
    require(name);
  }
  MUT_ALLOW_INDEX[0] = name;
  if (MUT_ALLOW_INDEX.includes(name)) {
    // ruleid: js.unsafe-require
    require(name);
  }

  // Mutated objects inside Object.hasOwn must NOT sanitize
  if (Object.hasOwn(MUT_OBJ_INDEX, name)) {
    // ruleid: js.unsafe-require
    require(name);
  }
  if (Object.hasOwn(MUT_OBJ_PROP, name)) {
    // ruleid: js.unsafe-require
    require(name);
  }
  if (Object.hasOwn(MUT_OBJ_ASSIGN, name)) {
    // ruleid: js.unsafe-require
    require(name);
  }

  // Else branch of every guard is NOT safe
  if (Object.hasOwn(PLUGIN_MAP, name)) {
    // ok: js.unsafe-require
    require(`./plugins/${name}`);
  } else {
    // ruleid: js.unsafe-require
    require(name);
  }

  if (Object.prototype.hasOwnProperty.call(PLUGIN_MAP, name)) {
    // ok: js.unsafe-require
    require(`./plugins/${name}`);
  } else {
    // ruleid: js.unsafe-require
    require(name);
  }

  if (PLUGIN_MAP.hasOwnProperty(name)) {
    // ok: js.unsafe-require
    require(`./plugins/${name}`);
  } else {
    // ruleid: js.unsafe-require
    require(name);
  }

  if (ALLOWED_NAMES.includes(name)) {
    // ok: js.unsafe-require
    require(`./plugins/${name}`);
  } else {
    // ruleid: js.unsafe-require
    require(name);
  }

  // Inside failing early-return guard is NOT safe
  if (!Object.hasOwn(PLUGIN_MAP, name)) {
    // ruleid: js.unsafe-require
    require(name);
    return res.status(400).end();
  }

  // Reassignment inside then-branch of every guard is NOT safe
  if (Object.hasOwn(PLUGIN_MAP, name)) {
    name = String(req.query.other);
    // ruleid: js.unsafe-require
    require(name);
  }
  if (Object.prototype.hasOwnProperty.call(PLUGIN_MAP, name)) {
    name = String(req.query.other);
    // ruleid: js.unsafe-require
    require(name);
  }
  if (PLUGIN_MAP.hasOwnProperty(name)) {
    name = String(req.query.other);
    // ruleid: js.unsafe-require
    require(name);
  }
  if (ALLOWED_NAMES.includes(name)) {
    name = String(req.query.other);
    // ruleid: js.unsafe-require
    require(name);
  }

  // Untrusted object in Object.hasOwn is NOT safe
  if (Object.hasOwn(req.body, name)) {
    // ruleid: js.unsafe-require
    require(name);
  }

  // Non-literal const tables/arrays and non-membership methods (e.g. indexOf returns -1, truthy)
  const dynTable = { a: name };
  // ruleid: js.unsafe-require
  require(dynTable['a']);
  if (Object.hasOwn(dynTable, name)) {
    // ruleid: js.unsafe-require
    require(name);
  }
  const dynList = [name];
  if (dynList.includes(name)) {
    // ruleid: js.unsafe-require
    require(name);
  }
  if (ALLOWED_NAMES.indexOf(name)) {
    // ruleid: js.unsafe-require
    require(name);
  }

  res.end();
});

// Reassignment after each early-return / early-throw guard
app.get('/unsafe/reassign-after-guard', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);
  if (!ALLOWED_NAMES.includes(name)) return res.status(400).end();
  name = String(req.query.other);
  // ruleid: js.unsafe-require
  require(name);
  res.end();
});

app.get('/unsafe/reassign-after-set-throw', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);
  if (!ALLOWED_SET.has(name)) throw new Error('bad');
  name = String(req.query.other);
  // ruleid: js.unsafe-require
  require(name);
  res.end();
});

app.get('/unsafe/reassign-after-hasown-ret', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);
  if (!Object.hasOwn(PLUGIN_MAP, name)) return res.status(400).end();
  name = String(req.query.other);
  // ruleid: js.unsafe-require
  require(name);
  res.end();
});

app.get('/unsafe/reassign-after-call-ret', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);
  if (!Object.prototype.hasOwnProperty.call(PLUGIN_MAP, name)) return res.status(400).end();
  name = String(req.query.other);
  // ruleid: js.unsafe-require
  require(name);
  res.end();
});

app.get('/unsafe/reassign-after-prop-ret', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);
  if (!PLUGIN_MAP.hasOwnProperty(name)) return res.status(400).end();
  name = String(req.query.other);
  // ruleid: js.unsafe-require
  require(name);
  res.end();
});

app.get('/unsafe/reassign-after-hasown-throw', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);
  if (!Object.hasOwn(PLUGIN_MAP, name)) throw new Error('bad');
  name = String(req.query.other);
  // ruleid: js.unsafe-require
  require(name);
  res.end();
});

app.get('/unsafe/reassign-after-call-throw', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);
  if (!Object.prototype.hasOwnProperty.call(PLUGIN_MAP, name)) throw new Error('bad');
  name = String(req.query.other);
  // ruleid: js.unsafe-require
  require(name);
  res.end();
});

app.get('/unsafe/reassign-after-prop-throw', (req: ExpressRequest, res: Response) => {
  let name = String(req.query.name);
  if (!PLUGIN_MAP.hasOwnProperty(name)) throw new Error('bad');
  name = String(req.query.other);
  // ruleid: js.unsafe-require
  require(name);
  res.end();
});

// Non-handler function (ok:)
function helperNotHandler(input: { query: { mod: string } }, out: { write: (s: string) => void }) {
  // ok: js.unsafe-require
  const m = require('./plugins/static');
  out.write(String(m));
  void input;
}

// --- Known limits (todo lines) ---

// Limit: a handler whose second parameter is not a recognised response name is not a source.
function customHandler(request: ExpressRequest, out: Response) {
  // todoruleid: js.unsafe-require
  require(String(request.query.mod));
  out.end();
}

// Limit: a destructured parameter with a default value is not a source.
app.get('/limit/default-destr', ({ query = {} as any }: ExpressRequest, res: Response) => {
  // todoruleid: js.unsafe-require
  require(String(query.mod));
  res.end();
});

// Limit: direct equality guards are not recognised as sanitizers.
app.get('/limit/eq-guard', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (name === 'pdf' || name === 'csv') {
    // todook: js.unsafe-require
    require(`./plugins/${name}`);
  }
  res.end();
});

// Limit: multi-statement early-return guard blocks are not recognised as sanitizers.
app.get('/limit/multi-stmt-guard', (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  if (!Object.hasOwn(PLUGIN_MAP, name)) {
    res.status(400);
    return res.end();
  }
  // todook: js.unsafe-require
  require(`./plugins/${name}`);
  res.end();
});
