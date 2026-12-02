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
import { Client, Filter, FilterParser, escapeFilter } from 'ldapts';
import lts from 'ldapts';
import * as ldapts from 'ldapts';
import {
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
import ljs from 'ldapjs';
import * as ldapjs from 'ldapjs';
import otherLib from './other-lib';

declare const require: NodeRequire;
declare const injectedClient: {
  search: (base: string, opts?: any, cb?: any) => Promise<any>;
  searchPaginated: (base: string, opts?: any) => AsyncIterable<any>;
  add: (dn: string, entry: any) => Promise<void>;
  del: (dn: string) => Promise<void>;
  modify: (dn: string, change: any) => Promise<void>;
  modifyDN: (dn: string, newDn: string) => Promise<void>;
  compare: (dn: string, attr: string, val: string) => Promise<boolean>;
};
declare const searchEngine: { search: (q: string, opts: { index: string }) => Promise<any> };
declare function getFilter(): string;

const ALLOWED_OUS = ['engineering', 'support'] as const;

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

  // ruleid: js.ldap-injection
  const opts1 = { filter, scope: 'sub' as const };
  await client.search(BASE_DN, opts1);
  // ruleid: js.ldap-injection
  const opts2 = { filter, scope: 'sub' as const };
  for await (const page of client.searchPaginated(BASE_DN, opts2)) {
    void page;
  }
  // ruleid: js.ldap-injection
  const opts3 = { filter, scope: 'sub' as const };
  const pagIter = client.searchPaginated(BASE_DN, opts3);
  void pagIter;

  // ldapts: baseDN injection (inline filter, local options variable, and bound Client)
  // ruleid: js.ldap-injection
  await injectedClient.search(baseDn, { filter: '(objectClass=person)' });
  // ruleid: js.ldap-injection
  for await (const page of injectedClient.searchPaginated(baseDn, { filter: '(objectClass=person)' })) {
    void page;
  }
  const constFilterOpts = { filter: '(objectClass=person)' };
  // ruleid: js.ldap-injection
  await injectedClient.search(baseDn, constFilterOpts);
  // ruleid: js.ldap-injection
  for await (const page of injectedClient.searchPaginated(baseDn, constFilterOpts)) {
    void page;
  }
  // ruleid: js.ldap-injection
  const dnPagIter = injectedClient.searchPaginated(baseDn, constFilterOpts);
  void dnPagIter;
  // ruleid: js.ldap-injection
  await client.search(baseDn);
  // ruleid: js.ldap-injection
  for await (const page of client.searchPaginated(baseDn)) {
    void page;
  }
  // ldapts DN modification / comparison operations on bound Client
  // ruleid: js.ldap-injection
  await client.add(baseDn, { cn: 'alice' });
  // ruleid: js.ldap-injection
  await client.del(baseDn);
  // ruleid: js.ldap-injection
  await client.modify(baseDn, {});
  // ruleid: js.ldap-injection
  await client.modifyDN(baseDn, 'cn=fixed,dc=example,dc=com');
  // ruleid: js.ldap-injection
  await client.modifyDN('cn=fixed,dc=example,dc=com', baseDn);
  // ruleid: js.ldap-injection
  await client.compare(baseDn, 'cn', 'alice');

  const nsClient = new ldapts.Client({ url: 'ldap://localhost:1389' });
  // ruleid: js.ldap-injection
  await nsClient.search(baseDn);
  const renamedLtsClient = new lts.Client({ url: 'ldap://localhost:1389' });
  // ruleid: js.ldap-injection
  await renamedLtsClient.search(baseDn);
  const inlineLtsClient = new (require('ldapts')).Client({ url: 'ldap://localhost:1389' });
  // ruleid: js.ldap-injection
  await inlineLtsClient.search(baseDn);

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
  lts.FilterParser.parseString(filter);
  const cjsLdapts = require('ldapts');
  // ruleid: js.ldap-injection
  cjsLdapts.FilterParser.parseString(filter);
  // ruleid: js.ldap-injection
  require('ldapts').FilterParser.parseString(filter);

  // ldapjs: client.search, DN ops, and parseFilter in every import/require form
  const ljsClient = ldapjs.createClient({ url: 'ldap://127.0.0.1:389' });
  // ruleid: js.ldap-injection
  ljsClient.search(BASE_DN, { filter, scope: 'sub' }, () => {});
  // ruleid: js.ldap-injection
  ljsClient.search(baseDn, {}, () => {});
  // ruleid: js.ldap-injection
  ljsClient.del(baseDn, () => {});

  const renamedLjsClient = ljs.createClient({ url: 'ldap://127.0.0.1:389' });
  // ruleid: js.ldap-injection
  renamedLjsClient.search(baseDn, {}, () => {});
  const inlineLjsClient = require('ldapjs').createClient({ url: 'ldap://127.0.0.1:389' });
  // ruleid: js.ldap-injection
  inlineLjsClient.search(baseDn, {}, () => {});

  const namedClient = createClient({ url: 'ldap://127.0.0.1:389' });
  // ruleid: js.ldap-injection
  namedClient.search(baseDn, {}, () => {});

  // ruleid: js.ldap-injection
  parseFilter(filter);
  // ruleid: js.ldap-injection
  ldapjs.parseFilter(filter);
  // ruleid: js.ldap-injection
  ljs.parseFilter(filter);
  const cjsLdapjs = require('ldapjs');
  // ruleid: js.ldap-injection
  cjsLdapjs.parseFilter(filter);
  // ruleid: js.ldap-injection
  require('ldapjs').parseFilter(filter);

  // Tainted attribute / matchType / rule in structured filter classes is NOT value-escaped!
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new EqualityFilter({ attribute: user, value: 'fixed' }) });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new SubstringFilter({ attribute: user, initial: 'a' }) });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new PresenceFilter({ attribute: user }) });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: user, value: 'fixed' }) });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: 'cn', rule: user, value: 'fixed' }) });
  await injectedClient.search(BASE_DN, {
    // ruleid: js.ldap-injection
    filter: new AndFilter({ filters: [new EqualityFilter({ attribute: user, value: 'fixed' })] }),
  });

  // Nested sinks inside FILTER_ESC call and constructor forms (verifies exact: true)
  // ruleid: js.ldap-injection
  void Filter.escape(String(parseFilter(filter)));
  // ruleid: js.ldap-injection
  const nestedFilter = new EqualityFilter({ attribute: 'uid', value: String(parseFilter(filter)) });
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

  // ldapts escapeFilter (tagged template & function form, named, qualified, renamed default, inline require)
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: escapeFilter`(uid=${user})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: ldapts.escapeFilter`(uid=${user})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: lts.escapeFilter`(uid=${user})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: require('ldapts').escapeFilter`(uid=${user})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${escapeFilter(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${ldapts.escapeFilter(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${lts.escapeFilter(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${require('ldapts').escapeFilter(user)})` });

  // ldapts Filter.escape()
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${Filter.escape(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${ldapts.Filter.escape(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${lts.Filter.escape(user)})` });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${require('ldapts').Filter.escape(user)})` });

  // Structured filter classes with constant attribute/matchType (ldapjs / ldapts / renamed default)
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ldapjs.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ljs.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ldapts.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new lts.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new SubstringFilter({ attribute: 'cn', initial: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new PresenceFilter({ attribute: 'mail' }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new GreaterThanEqualsFilter({ attribute: 'age', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new LessThanEqualsFilter({ attribute: 'age', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ApproximateFilter({ attribute: 'cn', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: 'cn', rule: '2.5.13.5', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ldapts.ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ldapts.ExtensibleFilter({ matchType: 'cn', rule: '2.5.13.5', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ljs.ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new lts.ExtensibleFilter({ matchType: 'cn', value: user }) });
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

  // Constants and safe local options objects (other tainted keys like scope/attributes must not fire)
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: '(objectClass=person)' });
  const safeOpts = { filter: '(objectClass=person)', scope: user };
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, safeOpts);
  const safeHelperOpts = { filter: getFilter(), attributes: [String(req.query.a)] };
  // ok: js.ldap-injection
  await injectedClient.search(BASE_DN, safeHelperOpts);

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
  const bag = new Set<string>();
  // ok: js.ldap-injection
  bag.add(user);
  // ok: js.ldap-injection
  await injectedClient.add(user, {});
  // ok: js.ldap-injection
  await injectedClient.del(user);
  // ok: js.ldap-injection
  await injectedClient.modify(user, {});
  // ok: js.ldap-injection
  await injectedClient.modifyDN(user, user);
  // ok: js.ldap-injection
  await injectedClient.modifyDN('cn=fixed,dc=example,dc=com', user);
  // ok: js.ldap-injection
  await injectedClient.compare(user, 'cn', 'a');
  // Unrelated escapeFilter/Filter.escape/Filter classes and non-escaping Filter base must NOT sanitize
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${otherLib.escapeFilter(user)})` });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: otherLib.escapeFilter`(uid=${user})` });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: `(uid=${otherLib.Filter.escape(user)})` });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new otherLib.EqualityFilter({ attribute: 'uid', value: user }) });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new otherLib.ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ldapjs.Filter({ attribute: 'uid', value: user }) });
  // ruleid: js.ldap-injection
  await injectedClient.search(BASE_DN, { filter: new ljs.Filter({ attribute: 'uid', value: user }) });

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

  // Sinks nested inside numeric sanitizers (verifies exact: true on all 5 numeric sanitizers)
  // ruleid: js.ldap-injection
  void Number.parseInt(String(parseFilter(k)), 10);
  // ruleid: js.ldap-injection
  void Number.parseFloat(String(parseFilter(k)));
  // ruleid: js.ldap-injection
  void parseInt(String(parseFilter(k)), 10);
  // ruleid: js.ldap-injection
  void parseFloat(String(parseFilter(k)));
  // ruleid: js.ldap-injection
  void Number(parseFilter(k));

  // Non-literal const table is NOT a valid allow-list
  const dynTable = { a: k };
  // ruleid: js.ldap-injection
  await injectedClient.search(dynTable['a'], { filter: '(objectClass=person)' });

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

// Limit: a sink nested inside an escapeFilter tagged template interpolation is missed.
app.get('/limit/tagged-nested-sink', (req: ExpressRequest, res: Response) => {
  const filter = `(uid=${req.query.u})`;
  // todoruleid: js.ldap-injection
  const nested = escapeFilter`(uid=${parseFilter(filter)})`;
  void nested;
  res.end();
});

// Limit: client.bind(dn, password) is not flagged because AD/LDAP binds accept plain UPNs.
app.post('/limit/bind-dn', async (req: ExpressRequest, res: Response) => {
  const client = new Client({ url: 'ldap://localhost:1389' });
  // todoruleid: js.ldap-injection
  await client.bind(`uid=${req.body.user},dc=example,dc=com`, String(req.body.password));
  res.end();
});

// Limit: custom RFC 4514 DN escaping is not recognised as a sanitizer for baseDN.
app.get('/limit/custom-dn-escape', async (req: ExpressRequest, res: Response) => {
  const safeOu = String(req.query.ou).replace(/[,+"\\<>;#=]/g, '\\$&');
  // todook: js.ldap-injection
  await injectedClient.search(`ou=${safeOu},dc=example,dc=com`, { filter: '(objectClass=person)' });
  res.end();
});

// Limit: allow-list membership checks (Array.includes / Object.hasOwn / Set.has) are not sanitizers.
app.get('/limit/membership-guard', async (req: ExpressRequest, res: Response) => {
  const ou = String(req.query.ou);
  if (ALLOWED_OUS.includes(ou as any)) {
    // todook: js.ldap-injection
    await injectedClient.search(`ou=${ou},dc=example,dc=com`, { filter: '(objectClass=person)' });
  }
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
