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
import ldapts, { Client, Filter, FilterParser, escapeFilter } from 'ldapts';
import * as ldaptsNs from 'ldapts';
import ldapjs, {
  createClient,
  parseFilter,
  EqualityFilter,
  SubstringFilter,
  PresenceFilter,
  GreaterThanEqualsFilter,
  LessThanEqualsFilter,
  ApproximateFilter,
  ExtensibleFilter,
  AndFilter,
  OrFilter,
  NotFilter,
} from 'ldapjs';
import * as ldapjsNs from 'ldapjs';
import otherLib from './other-lib';

declare const require: NodeRequire;
declare const injectedClient: {
  search: (base: string, opts?: any, cb?: any) => Promise<any>;
  searchPaginated: (base: string, opts?: any) => AsyncIterable<any>;
};
declare const searchEngine: { search: (q: string, opts: { index: string }) => Promise<any> };

const app = express();
const fastify = Fastify();
const koaApp = new Koa();
const koaRouter = new Router();

const BASE_DN = 'dc=example,dc=com';

// --- Constant allow-lists (untouched) ---
const BASE_DNS = {
  // comment inside table
  us: 'ou=us,dc=example,dc=com',
  eu: 'ou=eu,dc=example,dc=com',
};

const FROZEN_FILTERS = Object.freeze({
  active: '(status=active)',
  admins: '(role=admin)',
}) as const;

const FILTER_LIST = ['(objectClass=person)', '(objectClass=group)'];

const BASE_DN_MAP = new Map<string, string>([
  ['us', 'ou=us,dc=example,dc=com'],
  ['eu', 'ou=eu,dc=example,dc=com'],
]);

// --- Mutated tables (NOT valid allow-lists) ---
const MUT_OBJ_INDEX: Record<string, string> = { us: 'ou=us,dc=example,dc=com' };
const MUT_OBJ_PROP: Record<string, string> = { us: 'ou=us,dc=example,dc=com' };
const MUT_OBJ_ASSIGN: Record<string, string> = { us: 'ou=us,dc=example,dc=com' };
const MUT_ARR_PUSH = ['(objectClass=person)'];
const MUT_ARR_UNSHIFT = ['(objectClass=person)'];
const MUT_ARR_SPLICE = ['(objectClass=person)'];
const MUT_MAP = new Map<string, string>([['us', 'ou=us,dc=example,dc=com']]);

// --- Express: ldapts and ldapjs filter & baseDN sinks ---
app.get('/express/ldap', async (req: ExpressRequest, res: Response) => {
  const user = String(req.query.user);
  const ou = String(req.query.ou);
  const filter = `(uid=${user})`;
  const baseDn = `ou=${ou},dc=example,dc=com`;

  // ldapts: Client.search and Client.searchPaginated (inline options and variable options)
  const client = new Client({ url: 'ldap://localhost:1389' });
  // ruleid: js.ldap-injection
  await client.search(BASE_DN, { filter });
  // ruleid: js.ldap-injection
  for await (const page of client.searchPaginated(BASE_DN, { filter })) {
    void page;
  }

  const opts1 = { filter, scope: 'sub' as const };
  // ruleid: js.ldap-injection
  await client.search(BASE_DN, opts1);
  // ruleid: js.ldap-injection
  for await (const page of client.searchPaginated(BASE_DN, opts1)) {
    void page;
  }

  // ldapts: baseDN injection (both with filter option and on bound Client)
  // ruleid: js.ldap-injection
  await injectedClient.search(baseDn, { filter: '(objectClass=person)' });
  // ruleid: js.ldap-injection
  for await (const page of injectedClient.searchPaginated(baseDn, { filter: '(objectClass=person)' })) {
    void page;
  }
  // ruleid: js.ldap-injection
  await client.search(baseDn);
  // ruleid: js.ldap-injection
  for await (const page of client.searchPaginated(baseDn)) {
    void page;
  }
  const nsClient = new ldapts.Client({ url: 'ldap://localhost:1389' });
  // ruleid: js.ldap-injection
  await nsClient.search(baseDn);

  // Filter escaping (RFC 4515) must NOT sanitize baseDN (RFC 4514)!
  const filterEscapedOu = escapeFilter`ou=${ou},dc=example,dc=com`;
  // ruleid: js.ldap-injection
  await client.search(filterEscapedOu, { filter: '(objectClass=person)' });
  // ruleid: js.ldap-injection
  await client.search(`ou=${Filter.escape(ou)},dc=example,dc=com`, { filter: '(objectClass=person)' });

  // ldapts FilterParser.parseString
  // ruleid: js.ldap-injection
  FilterParser.parseString(filter);
  // ruleid: js.ldap-injection
  ldapts.FilterParser.parseString(filter);
  // ruleid: js.ldap-injection
  ldaptsNs.FilterParser.parseString(filter);
  const cjsLdapts = require('ldapts');
  // ruleid: js.ldap-injection
  cjsLdapts.FilterParser.parseString(filter);
  // ruleid: js.ldap-injection
  require('ldapts').FilterParser.parseString(filter);

  // ldapjs: client.search and parseFilter in every import/require form
  const ljsClient = ldapjs.createClient({ url: 'ldap://127.0.0.1:389' });
  // ruleid: js.ldap-injection
  ljsClient.search(BASE_DN, { filter, scope: 'sub' }, () => {});
  // ruleid: js.ldap-injection
  ljsClient.search(baseDn, {}, () => {});

  const namedClient = createClient({ url: 'ldap://127.0.0.1:389' });
  // ruleid: js.ldap-injection
  namedClient.search(baseDn, {}, () => {});

  // ruleid: js.ldap-injection
  parseFilter(filter);
  // ruleid: js.ldap-injection
  ldapjs.parseFilter(filter);
  // ruleid: js.ldap-injection
  ldapjsNs.parseFilter(filter);
  const cjsLdapjs = require('ldapjs');
  // ruleid: js.ldap-injection
  cjsLdapjs.parseFilter(filter);
  // ruleid: js.ldap-injection
  require('ldapjs').parseFilter(filter);

  // Nested sink inside structured filter constructor (verifies exact: true on FILTER_ESC)
  // ruleid: js.ldap-injection
  const nestedFilter = new NotFilter({ filter: parseFilter(filter) });
  void nestedFilter;

  res.end();
});

// --- Node http ---
http.createServer(async (req, res) => {
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(mail=${req.headers['x-mail']})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: escapeFilter`(mail=${req.headers['x-mail']})` });
  res.end();
});

// --- Fastify ---
fastify.get('/fastify/:uid', async (request, reply) => {
  const uid = String((request.params as any).uid);
  // ruleid: js.ldap-injection
  const found = await injectedClient.search(BASE_DN, { filter: `(uid=${uid})` });
  // ok: js.ldap-injection
  const safe = await injectedClient.search(BASE_DN, { filter: escapeFilter`(uid=${uid})` });
  return reply.send({ found, safe });
});

fastify.get('/fastify/one', async (req) => {
  // ruleid: js.ldap-injection
  return parseFilter(`(cn=${(req.query as any).cn})`);
});

// --- Next.js App Router ---
export async function GET(request: NextRequest, { params }: { params: { uid: string } }) {
  const cn = request.nextUrl.searchParams.get('cn') ?? '';
  // ruleid: js.ldap-injection
  const r1 = await injectedClient.search(BASE_DN, { filter: `(cn=${cn})` });
  // ruleid: js.ldap-injection
  const r2 = await injectedClient.search(BASE_DN, { filter: `(uid=${params.uid})` });
  // ok: js.ldap-injection
  const r3 = await injectedClient.search(BASE_DN, { filter: escapeFilter`(uid=${params.uid})` });
  return Response.json({ r1, r2, r3 });
}

// --- NestJS ---
@Controller('directory')
export class DirectoryController {
  @Post('lookup')
  async lookup(
    @Body('username') username: string,
    @Query('dept') dept: string,
    @Headers('x-org') org: string,
    @Param('gid', ParseIntPipe) gid: number,
    @Req() req: ExpressRequest,
  ) {
    // ruleid: js.ldap-injection
    await injectedClient.search(BASE_DN, { filter: `(uid=${username})` });
    // ruleid: js.ldap-injection
    await injectedClient.search(`ou=${dept},dc=example,dc=com`, { filter: '(objectClass=person)' });
    // ruleid: js.ldap-injection
    parseFilter(`(o=${org})`);
    // ruleid: js.ldap-injection
    await injectedClient.search(BASE_DN, { filter: `(sid=${req.cookies.sid})` });
    // ok: js.ldap-injection
    await injectedClient.search(BASE_DN, { filter: `(gidNumber=${gid})` });
    return { ok: true };
  }
}

// --- Koa ---
koaApp.use(async (ctx: Context, next: Next) => {
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${ctx.query.uid})` });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(mail=${(ctx.request as any).body.mail})` });
  await next();
  // ctx.body is response body, not request input
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(audit=${ctx.body})` });
});

koaRouter.get('/koa/:uid', async (ctx) => {
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${ctx.params.uid})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: escapeFilter`(uid=${ctx.params.uid})` });
});

// --- Safe (ok:) cases ---
app.get('/safe', async (req: ExpressRequest, res: Response) => {
  const user = String(req.query.user);
  const region = String(req.query.region);

  // ldapts escapeFilter (tagged template & function form, named & qualified)
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: escapeFilter`(uid=${user})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: ldapts.escapeFilter`(uid=${user})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${escapeFilter(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${ldapts.escapeFilter(user)})` });

  // ldapts Filter.escape()
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${Filter.escape(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${ldapts.Filter.escape(user)})` });

  // Structured filter classes (ldapjs / ldapts)
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ldapjs.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ldapts.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new SubstringFilter({ attribute: 'cn', initial: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new PresenceFilter({ attribute: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new GreaterThanEqualsFilter({ attribute: 'age', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new LessThanEqualsFilter({ attribute: 'age', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ApproximateFilter({ attribute: 'cn', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, {
    filter: new AndFilter({
      filters: [
        new EqualityFilter({ attribute: 'objectClass', value: 'person' }),
        new EqualityFilter({ attribute: 'uid', value: user }),
      ],
    }),
  });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, {
    filter: new OrFilter({ filters: [new EqualityFilter({ attribute: 'uid', value: user })] }),
  });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, {
    filter: new NotFilter({ filter: new EqualityFilter({ attribute: 'uid', value: user }) }),
  });

  // Constants (including options variable with constant filter)
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: '(objectClass=person)' });
  const safeOpts = { filter: '(objectClass=person)', scope: user };
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, safeOpts);

  // Numeric conversions
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uidNumber=${Number.parseInt(user, 10)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(score=${Number.parseFloat(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uidNumber=${parseInt(user, 10)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(score=${parseFloat(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uidNumber=${Number(user)})` });

  // Constant allow-list lookups (baseDN and filter)
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DNS[region as keyof typeof BASE_DNS], { filter: '(objectClass=person)' });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: FROZEN_FILTERS[region as keyof typeof FROZEN_FILTERS] });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: FILTER_LIST[req.query.i as unknown as number] });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN_MAP.get(region)!, { filter: '(objectClass=person)' });

  // Look-alikes (must stay quiet!)
  // ok: js.ldap-injection
  const idx = 'hello world'.search(user);
  void idx;
  // ok: js.ldap-injection
  await searchEngine.search(user, { index: 'users' });
  // ok: js.ldap-injection
  otherLib.parseFilter(user);
  // ok: js.ldap-injection
  otherLib.FilterParser.parseString(user);

  res.end();
});

// --- Negative allow-list tests (MUST stay ruleid:) ---
app.get('/unsafe/allowlists', async (req: ExpressRequest, res: Response) => {
  const k = String(req.query.k);

  // Fallback to request data
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DNS[k as keyof typeof BASE_DNS] || k, { filter: '(objectClass=person)' });

  // Sink nested inside allow-list key (verifies exact: true)
  // ruleid: js.ldap-injection
  const nested = BASE_DNS[String(parseFilter(k)) as keyof typeof BASE_DNS];
  void nested;

  // Mutated tables must NOT sanitize
  MUT_OBJ_INDEX['x'] = k;
  // ruleid: js.ldap-injection
  await injectedClient.search(MUT_OBJ_INDEX[k], { filter: '(objectClass=person)' });

  MUT_OBJ_PROP.extra = k;
  // ruleid: js.ldap-injection
  await injectedClient.search(MUT_OBJ_PROP[k], { filter: '(objectClass=person)' });

  Object.assign(MUT_OBJ_ASSIGN, { extra: k });
  // ruleid: js.ldap-injection
  await injectedClient.search(MUT_OBJ_ASSIGN[k], { filter: '(objectClass=person)' });

  MUT_ARR_PUSH.push(k);
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: MUT_ARR_PUSH[0] });

  MUT_ARR_UNSHIFT.unshift(k);
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: MUT_ARR_UNSHIFT[0] });

  MUT_ARR_SPLICE.splice(0, 0, k);
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: MUT_ARR_SPLICE[req.query.i as any] });

  MUT_MAP.set('x', k);
  // ruleid: js.ldap-injection
  await injectedClient.search(MUT_MAP.get(k)!, { filter: '(objectClass=person)' });

  res.end();
});

// Non-handler function (ok:)
async function helperNotHandler(input: { query: { f: string } }, out: { send: (v: unknown) => void }) {
  // ok: js.ldap-injection
  out.send(await injectedClient.search(BASE_DN, { filter: input.query.f }));
}

// --- Known limits (todo lines) ---

// Limit: combining an escaped value and a raw request value in one filter merges labels.
app.get('/limit/mixed-filter', async (req: ExpressRequest, res: Response) => {
  const safeUser = Filter.escape(String(req.query.user));
  const rawRole = String(req.query.role);
  // todoruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(&(uid=${safeUser})(role=${rawRole}))` });
  res.end();
});

// Limit: custom RFC 4514 DN escaping is not recognised as a sanitizer for baseDN.
app.get('/limit/custom-dn-escape', async (req: ExpressRequest, res: Response) => {
  const safeOu = String(req.query.ou).replace(/[,+"\\<>;#=]/g, '\\$&');
  // todook: js.ldap-injection
  await injectedClient.search(`ou=${safeOu},dc=example,dc=com`, { filter: '(objectClass=person)' });
  res.end();
});

// Limit: a handler whose second parameter is not a recognised response name is not a source.
function customHandler(request: ExpressRequest, out: Response) {
  // todoruleid: js.ldap-injection
  parseFilter(`(uid=${request.query.u})`);
  out.end();
}

// Limit: a destructured parameter with a default value is not a source.
app.get('/limit/default-destr', ({ query = {} as any }: ExpressRequest, res: Response) => {
  // todoruleid: js.ldap-injection
  parseFilter(`(uid=${query.u})`);
  res.end();
});
