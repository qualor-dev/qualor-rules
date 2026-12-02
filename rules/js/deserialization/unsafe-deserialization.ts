import http from 'node:http';
import v8 from 'node:v8';
import crypto from 'node:crypto';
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
import serialize, { unserialize, unserialize as deserializeNs } from 'node-serialize';
import * as serializeNs from 'node-serialize';
import Cryo, { parse, parse as cryoParse } from 'cryo';
import * as cryoNs from 'cryo';
import YAML from 'yaml';
import qs from 'qs';
import otherSer, { unserialize as otherUnserialize } from './other-serializer';
import otherParser, { parse as otherParse } from './other-parser';

declare const require: NodeRequire;

const app = express();
const fastify = Fastify();
const koaApp = new Koa();
const koaRouter = new Router();

// --- Constant allow-lists (untouched) ---
const PRESETS = {
  // comment inside table
  basic: '{"role":"viewer"}',
  full: '{"role":"editor"}',
};

const FROZEN_PRESETS = Object.freeze({
  a: '{"a":1}',
  b: '{"b":2}',
}) as const;

const PRESET_LIST = ['{"a":1}', '{"b":2}'];

const PRESET_MAP = new Map<string, string>([
  ['a', '{"a":1}'],
  ['b', '{"b":2}'],
]);

// --- Mutated tables (NOT valid allow-lists) ---
const MUT_OBJ_INDEX: Record<string, string> = { a: '{"a":1}' };
const MUT_OBJ_PROP: Record<string, string> = { a: '{"a":1}' };
const MUT_OBJ_ASSIGN: Record<string, string> = { a: '{"a":1}' };
const MUT_ARR_PUSH = ['{"a":1}'];
const MUT_ARR_UNSHIFT = ['{"a":1}'];
const MUT_ARR_SPLICE = ['{"a":1}'];
const MUT_MAP = new Map<string, string>([['a', '{"a":1}']]);

// --- Express: node-serialize and cryo in every import/require form ---
app.post('/express/deserialize', (req: ExpressRequest, res: Response) => {
  const payload = String(req.body.payload);

  // node-serialize: default, namespace, named, aliased, CJS require, destructured, inline require
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(payload);
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(req.cookies.session);
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(String(req.query.state));
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(String(req.headers['x-state']));
  // ruleid: js.unsafe-deserialization
  serializeNs.unserialize(payload);
  // ruleid: js.unsafe-deserialization
  unserialize(payload);
  // ruleid: js.unsafe-deserialization
  deserializeNs(payload);

  const cjsSer = require('node-serialize');
  // ruleid: js.unsafe-deserialization
  cjsSer.unserialize(payload);
  const { unserialize: cjsUnserialize } = require('node-serialize');
  // ruleid: js.unsafe-deserialization
  cjsUnserialize(payload);
  // ruleid: js.unsafe-deserialization
  require('node-serialize').unserialize(payload);

  // cryo: default, namespace, named, aliased, CJS require, destructured, inline require
  // ruleid: js.unsafe-deserialization
  Cryo.parse(payload);
  // ruleid: js.unsafe-deserialization
  Cryo.parse(req.cookies.profile);
  // ruleid: js.unsafe-deserialization
  cryoNs.parse(payload);
  // ruleid: js.unsafe-deserialization
  parse(payload);
  // ruleid: js.unsafe-deserialization
  cryoParse(payload);

  const cjsCryo = require('cryo');
  // ruleid: js.unsafe-deserialization
  cjsCryo.parse(payload);
  const { parse: cjsCryoParse } = require('cryo');
  // ruleid: js.unsafe-deserialization
  cjsCryoParse(payload);
  // ruleid: js.unsafe-deserialization
  require('cryo').parse(payload);

  res.end();
});

app.post('/express/destr', ({ body }: ExpressRequest, res: Response) => {
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(body.raw);
  res.end();
});

// --- Node http ---
http.createServer((req, res) => {
  // ruleid: js.unsafe-deserialization
  Cryo.parse(String(req.headers['x-cryo']));
  // ok: js.unsafe-deserialization
  JSON.parse(String(req.headers['x-json']));
  res.end();
});

// --- Fastify ---
fastify.post('/fastify/load', async (request, reply) => {
  // ruleid: js.unsafe-deserialization
  const obj = serialize.unserialize(String((request.body as any).data));
  // ok: js.unsafe-deserialization
  const safeObj = JSON.parse(String((request.body as any).data));
  return reply.send({ obj, safeObj });
});

fastify.get('/fastify/one', async (req) => {
  // ruleid: js.unsafe-deserialization
  return Cryo.parse(String((req.query as any).blob));
});

// --- Next.js App Router ---
export async function POST(request: NextRequest) {
  const raw = await request.text();
  // ruleid: js.unsafe-deserialization
  const val = serialize.unserialize(raw);
  // ok: js.unsafe-deserialization
  const safeVal = JSON.parse(raw);
  return Response.json({ val, safeVal });
}

export async function GET(request: NextRequest, { params }: { params: { token: string } }) {
  // ruleid: js.unsafe-deserialization
  const val = Cryo.parse(params.token);
  // ok: js.unsafe-deserialization
  const safeVal = JSON.parse(params.token);
  return Response.json({ val, safeVal });
}

// --- NestJS ---
@Controller('state')
export class StateController {
  @Post('restore')
  restore(
    @Body('serialized') serialized: string,
    @Query('blob') blob: string,
    @Headers('x-state') headerState: string,
    @Param('ver', ParseIntPipe) ver: number,
    @Req() req: ExpressRequest,
  ) {
    // ruleid: js.unsafe-deserialization
    serialize.unserialize(serialized);
    // ruleid: js.unsafe-deserialization
    Cryo.parse(blob);
    // ruleid: js.unsafe-deserialization
    unserialize(headerState);
    // ruleid: js.unsafe-deserialization
    parse(String(req.cookies.state));
    // ok: js.unsafe-deserialization
    serialize.unserialize(`{"ver":${ver}}`);
    return { ok: true };
  }
}

// --- Koa ---
koaApp.use(async (ctx: Context, next: Next) => {
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(String((ctx.request as any).body.data));
  // ruleid: js.unsafe-deserialization
  Cryo.parse(String(ctx.cookies.get('blob')));
  await next();
  // ctx.body is the response body, not request input
  // ok: js.unsafe-deserialization
  serialize.unserialize(String(ctx.body));
});

koaRouter.post('/koa/load', async (ctx) => {
  // ruleid: js.unsafe-deserialization
  Cryo.parse(String(ctx.query.state));
  // ok: js.unsafe-deserialization
  JSON.parse(String(ctx.query.state));
});

// --- Safe (ok:) cases ---
app.post('/safe', (req: ExpressRequest, res: Response) => {
  const raw = String(req.body.payload);
  const key = String(req.query.preset);

  // Data-only JSON.parse() and v8.deserialize() (structured clone, no code execution)
  // ok: js.unsafe-deserialization
  JSON.parse(raw);
  // ok: js.unsafe-deserialization
  JSON.parse(req.cookies.session);
  // ok: js.unsafe-deserialization
  v8.deserialize(Buffer.from(raw, 'base64'));

  // Constants
  // ok: js.unsafe-deserialization
  serialize.unserialize('{"ok":true}');
  // ok: js.unsafe-deserialization
  Cryo.parse('{"root":0,"references":[]}');

  // Numeric conversions
  // ok: js.unsafe-deserialization
  serialize.unserialize('{"n":' + Number.parseInt(raw, 10) + '}');
  // ok: js.unsafe-deserialization
  serialize.unserialize('{"n":' + Number.parseFloat(raw) + '}');
  // ok: js.unsafe-deserialization
  serialize.unserialize('{"n":' + parseInt(raw, 10) + '}');
  // ok: js.unsafe-deserialization
  serialize.unserialize('{"n":' + parseFloat(raw) + '}');
  // ok: js.unsafe-deserialization
  Cryo.parse('{"n":' + Number(raw) + '}');

  // Constant allow-list lookups
  // ok: js.unsafe-deserialization
  serialize.unserialize(PRESETS[key as keyof typeof PRESETS]);
  // ok: js.unsafe-deserialization
  serialize.unserialize(FROZEN_PRESETS[key as keyof typeof FROZEN_PRESETS]);
  // ok: js.unsafe-deserialization
  Cryo.parse(PRESET_LIST[req.query.i as unknown as number]);
  // ok: js.unsafe-deserialization
  Cryo.parse(PRESET_MAP.get(key)!);

  // Unrelated .parse() and .unserialize() look-alikes
  // ok: js.unsafe-deserialization
  YAML.parse(raw);
  // ok: js.unsafe-deserialization
  qs.parse(raw);
  // ok: js.unsafe-deserialization
  URL.parse(raw);
  // ok: js.unsafe-deserialization
  otherParser.parse(raw);
  // ok: js.unsafe-deserialization
  otherParse(raw);
  // ok: js.unsafe-deserialization
  otherSer.unserialize(raw);
  // ok: js.unsafe-deserialization
  otherUnserialize(raw);
  // ok: js.unsafe-deserialization
  require('./other-parser').parse(raw);
  // ok: js.unsafe-deserialization
  require('./other-serializer').unserialize(raw);

  res.end();
});

// --- Negative allow-list tests (MUST stay ruleid:) ---
app.post('/unsafe/allowlists', (req: ExpressRequest, res: Response) => {
  const raw = String(req.body.payload);

  // Fallback to request data
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(PRESETS[raw as keyof typeof PRESETS] || raw);

  // Sink nested inside allow-list key (verifies exact: true)
  // ruleid: js.unsafe-deserialization
  const nested = PRESETS[serialize.unserialize(raw) as keyof typeof PRESETS];
  void nested;

  // Sinks nested inside numeric sanitizers (verifies exact: true on all 5 numeric sanitizers)
  // ruleid: js.unsafe-deserialization
  void Number.parseInt(serialize.unserialize(raw), 10);
  // ruleid: js.unsafe-deserialization
  void Number.parseFloat(serialize.unserialize(raw));
  // ruleid: js.unsafe-deserialization
  void parseInt(serialize.unserialize(raw), 10);
  // ruleid: js.unsafe-deserialization
  void parseFloat(serialize.unserialize(raw));
  // ruleid: js.unsafe-deserialization
  void Number(serialize.unserialize(raw));

  // Non-literal const table is NOT a valid allow-list
  const dynTable = { a: raw };
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(dynTable['a']);

  // Mutated tables must NOT sanitize
  MUT_OBJ_INDEX['x'] = raw;
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(MUT_OBJ_INDEX[raw]);

  MUT_OBJ_PROP.extra = raw;
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(MUT_OBJ_PROP[raw]);

  Object.assign(MUT_OBJ_ASSIGN, { extra: raw });
  // ruleid: js.unsafe-deserialization
  serialize.unserialize(MUT_OBJ_ASSIGN[raw]);

  MUT_ARR_PUSH.push(raw);
  // ruleid: js.unsafe-deserialization
  Cryo.parse(MUT_ARR_PUSH[0]);

  MUT_ARR_UNSHIFT.unshift(raw);
  // ruleid: js.unsafe-deserialization
  Cryo.parse(MUT_ARR_UNSHIFT[0]);

  MUT_ARR_SPLICE.splice(0, 0, raw);
  // ruleid: js.unsafe-deserialization
  Cryo.parse(MUT_ARR_SPLICE[req.query.i as any]);

  MUT_MAP.set('x', raw);
  // ruleid: js.unsafe-deserialization
  Cryo.parse(MUT_MAP.get(raw)!);

  res.end();
});

// Non-handler function (ok:)
function helperNotHandler(input: { body: string }, out: { send: (v: unknown) => void }) {
  // ok: js.unsafe-deserialization
  const parsed = serialize.unserialize(input.body);
  out.send(parsed);
}

// --- Known limits (todo lines) ---

// Limit: a handler whose second parameter is not a recognised response name is not a source.
function customHandler(request: ExpressRequest, out: Response) {
  // todoruleid: js.unsafe-deserialization
  serialize.unserialize(String(request.body.raw));
  out.end();
}

// Limit: a destructured parameter with a default value is not a source.
app.get('/limit/default-destr', ({ query = {} as any }: ExpressRequest, res: Response) => {
  // todoruleid: js.unsafe-deserialization
  Cryo.parse(String(query.blob));
  res.end();
});

// Limit: HMAC verification before deserializing is not recognised as a sanitizer.
app.post('/limit/hmac', (req: ExpressRequest, res: Response) => {
  const raw = String(req.body.payload);
  const sig = Buffer.from(String(req.headers['x-sig']), 'hex');
  const expected = crypto.createHmac('sha256', 'secret').update(raw).digest();
  if (sig.length === expected.length && crypto.timingSafeEqual(sig, expected)) {
    // todook: js.unsafe-deserialization
    serialize.unserialize(raw);
  }
  res.end();
});
