import http from 'node:http';
import express, { Request as ExpressRequest, Response } from 'express';
import Fastify, { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { NextRequest } from 'next/server';
import { headers } from 'next/headers';
import Koa, { Context } from 'koa';
import Router from '@koa/router';
import {
  Body,
  Controller,
  Get,
  Headers,
  Logger as NestLogger,
  Param,
  ParseBoolPipe,
  ParseIntPipe,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
  Request,
  UploadedFile,
} from '@nestjs/common';
import winston, { createLogger, format, transports } from 'winston';
import createPino, { pino as makePinoEsm } from 'pino';
import { externalLogger } from './external-logger';

const app = express();
const fastify = Fastify({ logger: true });
const koaApp = new Koa();
const koaRouter = new Router();

const winstonLogger = createLogger({
  level: 'info',
  format: format.combine(format.splat(), format.simple()),
  transports: [new transports.Console()],
});
const winstonChild = winstonLogger.child({ service: 'accounts' });
const winstonInlineChild = winston.createLogger({}).child({ service: 'inline' });

const pinoLogger = createPino();
const pinoNamedEsm = makePinoEsm();
const pinoChild = pinoLogger.child({ service: 'accounts' });
const pinoInlineChild = createPino().child({ service: 'inline' });
const fastifyChild = fastify.log.child({ module: 'pino' });

// ---------------------------------------------------------------------------
// 1. Node.js console.* (Express & Node http)
// ---------------------------------------------------------------------------
app.get('/console/:id', (req: ExpressRequest, res: Response) => {
  const user = String(req.query.user ?? '');
  const id = req.params.id;
  const agent = req.get('User-Agent') ?? '';

  // ruleid: js.log-injection
  console.log('Login attempt for ' + user);
  // ruleid: js.log-injection
  console.info(`Viewing record ${id}`);
  // ruleid: js.log-injection
  console.warn('Suspicious agent:', agent);
  // ruleid: js.log-injection
  console.error('Failed path: %s', req.originalUrl);
  // ruleid: js.log-injection
  console.debug(req.cookies.session);
  // ruleid: js.log-injection
  console.trace(`Trace for ${req.headers['x-trace']}`);
  // ruleid: js.log-injection
  globalThis.console.log('Global log:', user);
  // ruleid: js.log-injection
  globalThis.console.info('Global info:', user);
  // ruleid: js.log-injection
  globalThis.console.warn('Global warn:', user);
  // ruleid: js.log-injection
  globalThis.console.error('Global error:', user);
  // ruleid: js.log-injection
  globalThis.console.debug('Global debug:', user);
  // ruleid: js.log-injection
  globalThis.console.trace('Global trace:', user);

  // Safe single-specifier JSON / numeric util.format specifiers on console.*
  // ok: js.log-injection
  console.log('user=%j', user);
  // ok: js.log-injection
  console.info('count=%d', req.query.count);
  // ok: js.log-injection
  console.warn('page=%i', req.query.page);
  // ok: js.log-injection
  console.error('ratio=%f', req.query.ratio);
  // ok: js.log-injection
  globalThis.console.log('payload=%j', user);

  // Extra argument after %j is printed raw by util.format()!
  // ruleid: js.log-injection
  console.log('user=%j', 'ok', user);
  // ruleid: js.log-injection
  globalThis.console.log('user=%j', 'ok', user);

  // Array / Map propagators into console.log
  const parts: string[] = ['event'];
  parts.push(user);
  // ruleid: js.log-injection
  console.log(parts.join(' '));

  const front: string[] = [];
  front.unshift(id);
  // ruleid: js.log-injection
  console.log(front.join(':'));

  const bag = new Map<string, string>();
  bag.set('user', user);
  // ruleid: js.log-injection
  console.log(bag.get('user'));

  // Constant message
  // ok: js.log-injection
  console.log('Health check ok');

  res.end();
});

http.createServer((req, res) => {
  // ruleid: js.log-injection
  console.log('Incoming request URL:', req.url);
  // ok: js.log-injection
  console.log('Incoming request URL:', encodeURI(req.url ?? ''));
  res.end('ok');
});

// ---------------------------------------------------------------------------
// 2. Winston (default logger, createLogger, child, structured meta vs message)
// ---------------------------------------------------------------------------
app.post('/winston', (req: ExpressRequest, res: Response) => {
  const user = String(req.body.user ?? '');
  const action = String(req.query.action ?? '');

  // ruleid: js.log-injection
  winston.error('Error for ' + user);
  // ruleid: js.log-injection
  winston.warn(`Warn for ${user}`);
  // ruleid: js.log-injection
  winston.info(user);
  // ruleid: js.log-injection
  winston.http(`HTTP ${action}`);
  // ruleid: js.log-injection
  winston.verbose(`Verbose ${user}`);
  // ruleid: js.log-injection
  winston.debug(`Debug ${user}`);
  // ruleid: js.log-injection
  winston.silly(`Silly ${user}`);
  // ruleid: js.log-injection
  winston.log('info', `Action ${action}`);
  // ruleid: js.log-injection
  winston.log({ level: 'warn', message: `Alert ${user}` });

  // ruleid: js.log-injection
  winstonLogger.error(`User error: ${user}`);
  // ruleid: js.log-injection
  winstonLogger.warn('User %s failed', user);
  // ruleid: js.log-injection
  winstonLogger.info(action);
  // ruleid: js.log-injection
  winstonLogger.http(`Path ${req.path}`);
  // ruleid: js.log-injection
  winstonLogger.verbose(user);
  // ruleid: js.log-injection
  winstonLogger.debug(user);
  // ruleid: js.log-injection
  winstonLogger.silly(user);
  // ruleid: js.log-injection
  winstonLogger.log('info', `User ${user}`);
  // ruleid: js.log-injection
  winstonLogger.log('warn', 'User %s did %s', user, 'login');
  // ruleid: js.log-injection
  winstonLogger.log({ level: 'info', message: user });
  // ruleid: js.log-injection
  winstonLogger.info({ message: `Notice ${user}` });
  // ruleid: js.log-injection
  winstonChild.info(`Child log ${user}`);
  // ruleid: js.log-injection
  winstonChild.log('info', `Child generic ${user}`);
  // ruleid: js.log-injection
  winstonInlineChild.info(`Inline child ${user}`);
  // ruleid: js.log-injection
  winston.createLogger().info(`Inline ${user}`);

  // Structured metadata objects in Winston are serialized as JSON (safe) when message is constant.
  // ok: js.log-injection
  winstonLogger.info('Login failed', { user });
  // ok: js.log-injection
  winstonLogger.warn('Action recorded', { user, action });
  // ok: js.log-injection
  winstonLogger.log('info', 'Login failed', { user });
  // ok: js.log-injection
  winstonLogger.log({ level: 'info', message: 'Login failed', user });
  // ok: js.log-injection
  winstonLogger.info({ user });
  // ok: js.log-injection
  winston.info('Login failed', { user });
  // ok: js.log-injection
  winston.log({ level: 'info', message: 'Login failed', user });
  // ok: js.log-injection
  winstonChild.info('Child metadata', { user });
  // ok: js.log-injection
  winstonLogger.log('info', { user });
  // Local metadata object variables in Winston stay ok when not carrying a tainted message.
  const wMeta = { user };
  // ok: js.log-injection
  winstonLogger.info('Login failed', wMeta);
  // ok: js.log-injection
  winstonLogger.log('info', 'Login failed', wMeta);
  // ok: js.log-injection
  winstonLogger.log('info', wMeta);
  // ok: js.log-injection
  winstonLogger.info(wMeta);
  // Safe single-specifier JSON / numeric formats on Winston
  // ok: js.log-injection
  winstonLogger.info('user=%j', user);
  // ok: js.log-injection
  winstonLogger.info('count=%d', user);
  // ok: js.log-injection
  winstonLogger.log('info', 'user=%j', user);
  // Extra argument after %j is NOT safe
  // ruleid: js.log-injection
  winstonLogger.info('user=%j', 'done', user);
  // ruleid: js.log-injection
  winstonLogger.log('info', 'user=%j', 'done', user);
  // 2-arg log(level, { message }) and local entry { level, message }
  // ruleid: js.log-injection
  winstonLogger.log('info', { message: user });
  // ok: js.log-injection
  winstonLogger.log('info', { message: 'done', user });
  const wEntry = { level: 'info', message: user };
  // ruleid: js.log-injection
  winstonLogger.log(wEntry);
  const wSafeEntry = { level: 'info', message: 'done', user };
  // ok: js.log-injection
  winstonLogger.log(wSafeEntry);
  // Non-log methods on Winston logger must stay quiet.
  // ok: js.log-injection
  winstonLogger.add(user as unknown as never);
  // ok: js.log-injection
  winstonLogger.on('data', user as unknown as () => void);
  // ok: js.log-injection
  winstonLogger.child({ message: user });
  // ok: js.log-injection
  winstonLogger.child(wEntry);

  // Tainted message with structured meta STILL fires!
  // ruleid: js.log-injection
  winstonLogger.info(`Login failed for ${user}`, { ok: false });

  // Splat string arg alongside trailing meta STILL fires!
  // ruleid: js.log-injection
  winstonLogger.info('Login %s', user, { ok: false });

  res.end();
});

// ---------------------------------------------------------------------------
// 3. Pino & Fastify (mergingObject vs string message / interpolation)
// ---------------------------------------------------------------------------
fastify.get('/pino/:slug', async (request: FastifyRequest, reply: FastifyReply) => {
  const slug = String((request.params as Record<string, string>).slug);
  const q = String((request.query as Record<string, string>).q ?? '');

  // Pino direct & child logger: string message / interpolation values are hotspots.
  // ruleid: js.log-injection
  pinoLogger.trace(`Trace ${slug}`);
  // ruleid: js.log-injection
  pinoLogger.debug(`Debug ${slug}`);
  // ruleid: js.log-injection
  pinoLogger.info(slug);
  // ruleid: js.log-injection
  pinoLogger.warn(`Warn ${q}`);
  // ruleid: js.log-injection
  pinoLogger.error('Failed for %s', slug);
  // ruleid: js.log-injection
  pinoLogger.fatal(`Fatal ${q}`);
  // ruleid: js.log-injection
  pinoLogger.info({ ok: true }, `Login ${slug}`);
  // ruleid: js.log-injection
  pinoLogger.info({ ok: true }, 'Login %s', slug);
  // ruleid: js.log-injection
  pinoLogger.info({ msg: slug });
  // ruleid: js.log-injection
  pinoChild.info(`Child ${slug}`);
  // ruleid: js.log-injection
  pinoInlineChild.info(`Inline child ${slug}`);
  // ruleid: js.log-injection
  createPino().info(`Inline ${slug}`);
  // ruleid: js.log-injection
  pinoNamedEsm.info(`Named ESM ${slug}`);
  // ruleid: js.log-injection
  makePinoEsm().warn(`Inline named ESM ${slug}`);
  // ruleid: js.log-injection
  pinoLogger.info(`Prefix ${slug}`, 'detail');

  // Fastify built-in Pino loggers: fastify.log, request.log, child loggers, and aliases
  // ruleid: js.log-injection
  fastify.log.info(`Fastify slug=${slug}`);
  // ruleid: js.log-injection
  fastify.log.error({ route: '/pino' }, `Bad query ${q}`);
  // ruleid: js.log-injection
  fastifyChild.warn(`Fastify child ${q}`);
  // ok: js.log-injection
  fastifyChild.warn({ q }, 'Fastify child structured');
  // ruleid: js.log-injection
  request.log.warn(`Request slug=${slug}`);
  // ruleid: js.log-injection
  request.log.info({ route: '/pino' }, 'Query %s', q);
  // ruleid: js.log-injection
  request.log.error('Lookup failed for %s', slug);
  // ruleid: js.log-injection
  request.log.child({ route: '/pino' }).error(`Inline req child ${slug}`);
  const reqChild = request.log.child({ route: '/pino' });
  // ruleid: js.log-injection
  reqChild.info(`Req child ${slug}`);
  // ok: js.log-injection
  reqChild.info({ slug }, 'Req child structured');
  const reqLogAlias = request.log;
  // ruleid: js.log-injection
  reqLogAlias.info(`Alias ${slug}`);
  // ok: js.log-injection
  reqLogAlias.info({ slug }, 'Alias structured');
  const { log } = request;
  // ruleid: js.log-injection
  log.warn(`Destructured ${q}`);
  // ok: js.log-injection
  log.warn({ q }, 'Destructured structured');
  const { log: destructLog } = request;
  // ruleid: js.log-injection
  destructLog.error(`Renamed destructured ${slug}`);

  // Non-Fastify 2-param callback or non-route `.get()`/`.run()` must stay quiet even with `.log`!
  const withService = (
    svc: { log: { info: (m: string) => void; child: (o: object) => { info: (m: string) => void } } },
    _cfg: object,
  ) => {
    // ok: js.log-injection
    svc.log.info(`Non-fastify svc ${slug}`);
    // ok: js.log-injection
    svc.log.child({ k: 1 }).info(`Non-fastify svc inline child ${slug}`);
    const sc = svc.log.child({ k: 1 });
    // ok: js.log-injection
    sc.info(`Non-fastify svc child ${slug}`);
    const sl = svc.log;
    // ok: js.log-injection
    sl.info(`Non-fastify svc alias ${slug}`);
    const { log: sl2 } = svc;
    // ok: js.log-injection
    sl2.info(`Non-fastify svc destructured ${slug}`);
  };
  withService({ log: { info: () => {}, child: () => ({ info: () => {} }) } }, {});
  const fakeRouter = {
    run: (_p: string, fn: (svc: { log: { info: (m: string) => void } }) => void) =>
      fn({ log: { info: () => {} } }),
    get: (_p: string, fn: (svc: { log: { info: (m: string) => void } }) => void) =>
      fn({ log: { info: () => {} } }),
  };
  fakeRouter.run('/not-http-verb', (svc) => {
    // ok: js.log-injection
    svc.log.info(`Not a route method ${slug}`);
  });
  fakeRouter.get('relative-not-path', (svc) => {
    // ok: js.log-injection
    svc.log.info(`Not a route path ${slug}`);
  });

  // SAFE structured JSON mergingObject in Pino / Fastify with constant message!
  // ok: js.log-injection
  pinoLogger.info({ slug, q }, 'Handled pino route');
  // ok: js.log-injection
  pinoLogger.info({ slug });
  // ok: js.log-injection
  pinoChild.warn({ q }, 'Query warning');
  // ok: js.log-injection
  fastify.log.info({ slug }, 'Fastify structured log');
  // ok: js.log-injection
  request.log.info({ slug, q }, 'Request structured log');
  // ok: js.log-injection
  request.log.error({ slug });

  // Structured object built in a local variable passed as mergingObject with constant message
  const logContext = { slug, q };
  // ok: js.log-injection
  pinoLogger.info(logContext, 'Context logged safely');
  // ok: js.log-injection
  request.log.info(logContext, 'Request context logged safely');
  // ok: js.log-injection
  pinoLogger.info(logContext);

  // Tainted message / interpolation after local mergingObject variable STILL fires!
  // ruleid: js.log-injection
  pinoLogger.info(logContext, `Handled ${slug}`);
  // ruleid: js.log-injection
  pinoLogger.info(logContext, 'Handled %s', slug);

  // Safe numeric/JSON single format specifiers in Pino
  // ok: js.log-injection
  pinoLogger.info('id=%d', q);
  // ok: js.log-injection
  pinoLogger.info({ ok: true }, 'payload=%j', q);
  // ok: js.log-injection
  pinoLogger.info(logContext, 'id=%d', q);

  // Non-log Pino methods and non-Fastify `.log` objects must stay quiet.
  // ok: js.log-injection
  pinoLogger.isLevelEnabled(slug);
  // ok: js.log-injection
  pinoLogger.child({ slug });
  const audit = { log: { info: (_m: string) => {} } };
  // ok: js.log-injection
  audit.log.info(slug);

  reply.send({ ok: true });
});

// Fastify 1-parameter route handler & plugin with typed FastifyInstance
fastify.post('/items', async (req) => {
  const name = String((req.body as Record<string, string>).name ?? '');
  // ruleid: js.log-injection
  req.log.info(`Creating item ${name}`);
  // ok: js.log-injection
  req.log.info({ name }, 'Creating item');
  return { ok: true };
});

export async function registerFastifyPlugin(instance: FastifyInstance) {
  instance.get('/plugin', async (req) => {
    const tag = String((req.query as Record<string, string>).tag ?? '');
    // ruleid: js.log-injection
    instance.log.info(`Plugin tag=${tag}`);
    // ok: js.log-injection
    instance.log.info({ tag }, 'Plugin tag');
    return { ok: true };
  });
}

fastify.register(async (scoped: FastifyInstance) => {
  scoped.route({
    method: 'GET',
    url: '/routed',
    handler: async (req) => {
      const term = String((req.query as Record<string, string>).term ?? '');
      // ruleid: js.log-injection
      scoped.log.warn(`Scoped ${term}`);
      // ruleid: js.log-injection
      req.log.error(`Routed ${term}`);
      return { ok: true };
    },
  });
});

function namedFastifyHandler(request: FastifyRequest, reply: FastifyReply) {
  const val = String((request.query as Record<string, string>).val ?? '');
  // ruleid: js.log-injection
  request.log.info(`Named handler ${val}`);
  reply.send({ ok: true });
}

// ---------------------------------------------------------------------------
// 4. Next.js App Router & Pages Router
// ---------------------------------------------------------------------------
export async function GET(request: NextRequest, { params }: { params: { slug: string } }) {
  const search = request.nextUrl.searchParams.get('q') ?? '';
  // ruleid: js.log-injection
  console.log(`Search ${search} on ${params.slug}`);
  // ok: js.log-injection
  console.log('Search', JSON.stringify(search));
  // ok: js.log-injection
  pinoLogger.info({ search, slug: params.slug }, 'App router search');
  return new Response('ok');
}

export async function POST(request: NextRequest) {
  const body = await request.json();
  // ruleid: js.log-injection
  winstonLogger.info(`Submitted ${body.title}`);
  // ok: js.log-injection
  winstonLogger.info('Submitted', { title: body.title });
  return new Response('ok');
}

export function pagesHandler(req: ExpressRequest, res: Response) {
  // ruleid: js.log-injection
  console.warn(`Pages query ${req.query.term}`);
  res.end();
}

// ---------------------------------------------------------------------------
// 5. NestJS Controller & NestJS Logger
// ---------------------------------------------------------------------------
@Controller('orders')
export class OrdersController {
  private readonly logger = new NestLogger(OrdersController.name);
  private readonly tracker = { warn: (_m: string) => {} };

  @Get(':id')
  findOne(
    @Param('id') id: string,
    @Query('filter') filter: string,
    @Headers('x-client') client: string,
    @Param('num', ParseIntPipe) num: number,
    @Query('active', ParseBoolPipe) active: boolean,
    @Param('uuid', ParseUUIDPipe) uuid: string,
  ) {
    // ruleid: js.log-injection
    this.logger.log(`Finding order ${id}`);
    // ok: js.log-injection
    this.tracker.warn(`Non-logger field ${id}`);
    // ruleid: js.log-injection
    this.logger.warn(`Filter ${filter}`);
    // ruleid: js.log-injection
    this.logger.error(`Client error ${client}`);
    // ruleid: js.log-injection
    this.logger.debug(`Debug order ${id}`);
    // ruleid: js.log-injection
    this.logger.verbose(`Verbose ${filter}`);
    // ruleid: js.log-injection
    this.logger.fatal(`Fatal ${id}`);

    // Static NestJS Logger methods and local instance
    // ruleid: js.log-injection
    NestLogger.log(`Static log ${id}`);
    // ruleid: js.log-injection
    NestLogger.error(`Static error ${filter}`);
    const localLogger = new NestLogger('Local');
    // ruleid: js.log-injection
    localLogger.warn(`Local warn ${client}`);
    // ruleid: js.log-injection
    new NestLogger('Inline').warn(`Inline aliased ${id}`);

    // Scalar Parse*Pipe parameters are clean
    // ok: js.log-injection
    this.logger.log(`Numeric order ${num} active=${active} uuid=${uuid}`);
    // ok: js.log-injection
    this.logger.log('Order lookup completed');
    // ok: js.log-injection
    this.logger.log(`Sanitized ${id.replace(/[\r\n]+/g, ' ')}`);
    // Non-log method on NestJS Logger must stay quiet.
    // ok: js.log-injection
    NestLogger.overrideLogger(id as unknown as false);
  }

  @Post()
  create(
    @Body() body: { note: string },
    @UploadedFile() file: { originalname: string },
    @Req() req: ExpressRequest,
    @Request() rawReq: ExpressRequest,
  ) {
    // ruleid: js.log-injection
    this.logger.log(`Note: ${body.note}`);
    // ruleid: js.log-injection
    console.info(`Uploaded ${file.originalname}`);
    // ruleid: js.log-injection
    console.log(`Req query ${req.query.q}`);
    // ruleid: js.log-injection
    console.log(`Raw req ${rawReq.headers['x-origin']}`);
  }
}

@Controller('injected')
export class InjectedLoggerController {
  private readonly assignedLogger: NestLogger;

  constructor(
    private readonly logger: NestLogger,
    injected: NestLogger,
  ) {
    this.assignedLogger = injected;
  }

  @Get(':code')
  check(@Param('code') code: string) {
    // ruleid: js.log-injection
    this.logger.warn(`Code ${code}`);
    // ruleid: js.log-injection
    this.assignedLogger.error(`Assigned aliased ${code}`);
    // ok: js.log-injection
    this.logger.warn(`Code ${encodeURIComponent(code)}`);
  }
}

// ---------------------------------------------------------------------------
// 6. Koa (middleware, @koa/router, app.use, typed Context)
// ---------------------------------------------------------------------------
koaApp.use(async (ctx, next) => {
  // ruleid: js.log-injection
  console.log(`Koa path ${ctx.path}`);
  // ruleid: js.log-injection
  pinoLogger.info(`Koa query ${ctx.query.q}`);
  // ok: js.log-injection
  pinoLogger.info({ path: ctx.path }, 'Koa request');
  await next();
});

koaRouter.get('/koa/:name', async (ctx) => {
  // ruleid: js.log-injection
  winstonLogger.info(`Koa param ${ctx.params.name}`);
  // ok: js.log-injection
  winstonLogger.info('Koa param', { name: ctx.params.name });
});

koaApp.use((ctx) => {
  // ruleid: js.log-injection
  console.warn(`Koa header ${ctx.get('X-User')}`);
});

function handleKoaContext(ctx: Context) {
  // ruleid: js.log-injection
  console.error(`Koa url ${ctx.originalUrl}`);
}

// ---------------------------------------------------------------------------
// 7. Sanitizers, Bypasses, Nested Sinks (exact: true), Allow-lists
// ---------------------------------------------------------------------------
const SAFE_ACTIONS = Object.freeze({
  create: 'CREATE_ITEM',
  delete: 'DELETE_ITEM',
});

const SAFE_MODES = ['fast', 'slow'] as const;
const SAFE_ROLES = new Set(['viewer', 'editor']);
const SAFE_MAP = new Map<string, string>([
  ['a', 'ALPHA'],
  ['b', 'BETA'],
]);

const MUTATED_TABLE: Record<string, string> = { a: 'ALPHA' };

app.get('/sanitizers', (req: ExpressRequest, res: Response) => {
  const raw = String(req.query.v ?? '');

  // Safe CR/LF regex replacements
  // ok: js.log-injection
  console.log(raw.replace(/[\r\n]/g, ''));
  // ok: js.log-injection
  console.log(raw.replace(/[\r\n]+/g, ' '));
  // ok: js.log-injection
  console.log(raw.replace(/[\n\r]/g, '_'));
  // ok: js.log-injection
  console.log(raw.replaceAll(/[\r\n]+/g, ' '));
  // ok: js.log-injection
  console.log(raw.replace(/[\r\n]/g, '\\n'));
  // ok: js.log-injection
  console.log(raw.replace(/[\r\n]/g, '$$'));
  // ok: js.log-injection
  console.log(raw.replace(/\s+/g, ' '));
  // ok: js.log-injection
  console.log(raw.replace(/\r|\n/g, ''));
  // ok: js.log-injection
  console.log(raw.replace(/\n|\r/g, ' '));
  // ok: js.log-injection
  console.log(raw.replace(/\r\n|\r|\n/g, ' '));
  // ok: js.log-injection
  console.log(raw.replace(/(?:\r\n|\r|\n)+/g, ' '));
  // ok: js.log-injection
  console.log(raw.replace(/[\x00-\x1f]/g, ''));
  // ok: js.log-injection
  console.log(raw.replace(/[\u0000-\u001f]/g, ''));
  // ok: js.log-injection
  console.log(raw.replace(/[^a-zA-Z0-9._-]/g, ''));
  // ok: js.log-injection
  console.log(raw.replace(/[^\w.-]/g, ''));
  // ok: js.log-injection
  console.log(raw.replace(/[^\x20-\x7e]/g, ''));
  // ok: js.log-injection
  console.log(raw.replace(/[^a-zA-Z0-9._\]]/g, ''));

  // Safe chained CR+LF replacements
  // ok: js.log-injection
  console.log(raw.replaceAll('\r', '').replaceAll('\n', ''));
  // ok: js.log-injection
  console.log(raw.replaceAll('\n', '').replaceAll('\r', ''));
  // ok: js.log-injection
  console.log(raw.replace(/\r/g, '').replace(/\n/g, ''));
  // ok: js.log-injection
  console.log(raw.replace(/\n/g, '').replace(/\r/g, ''));
  // ok: js.log-injection
  console.log(raw.replaceAll('\r', ' ').replace(/\n/g, ' '));
  // ok: js.log-injection
  console.log(raw.replace(/\n/g, ' ').replaceAll('\r', ' '));
  // ok: js.log-injection
  console.log(raw.replaceAll('\n', ' ').replace(/\r/g, ' '));
  // ok: js.log-injection
  console.log(raw.replace(/\r/g, ' ').replaceAll('\n', ' '));

  // Safe encoders and scalar conversions
  // ok: js.log-injection
  console.log(JSON.stringify(raw));
  // ok: js.log-injection
  console.log(encodeURIComponent(raw));
  // ok: js.log-injection
  console.log(encodeURI(raw));
  // ok: js.log-injection
  console.log(Number(raw));
  // ok: js.log-injection
  console.log(parseInt(raw, 10));
  // ok: js.log-injection
  console.log(parseFloat(raw));
  // ok: js.log-injection
  console.log(Number.parseInt(raw, 10));
  // ok: js.log-injection
  console.log(Number.parseFloat(raw));
  // ok: js.log-injection
  console.log(Boolean(raw));
  // ok: js.log-injection
  console.log(Math.abs(raw as unknown as number));
  // ok: js.log-injection
  console.log(Math.floor(raw as unknown as number));
  // ok: js.log-injection
  console.log(Buffer.from(raw).toString('base64'));
  // ok: js.log-injection
  console.log(Buffer.from(raw, 'utf8').toString('base64url'));
  // ok: js.log-injection
  console.log(Buffer.from(raw).toString('hex'));

  // Unsafe Buffer.toString encodings MUST STILL FIRE!
  // ruleid: js.log-injection
  console.log(Buffer.from(raw).toString('utf8'));
  // ruleid: js.log-injection
  console.log(Buffer.from(raw).toString());

  // CR/LF bypasses MUST STILL FIRE!
  // ruleid: js.log-injection
  console.log(raw.replace(/\n/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/\r/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/\r?\n/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/\r\n/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[\r\n]/, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[\r\n]/gy, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[\r\n]/g, '\n'));
  // ruleid: js.log-injection
  console.log(raw.replace(/[\r\n]/g, '\r'));
  // ruleid: js.log-injection
  console.log(raw.replace(/[\r\n]/g, '$&'));
  // ruleid: js.log-injection
  console.log(raw.replace(/([\r\n])/g, '$1'));
  // ruleid: js.log-injection
  console.log(raw.replace(/[\r\n]/g, "$'"));
  // ruleid: js.log-injection
  console.log(raw.replace(/[\r\n]/g, `$` + `{x}`));
  // ruleid: js.log-injection
  console.log(raw.replace(/[\r\n]/g, String(req.query.sep)));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^\x00-\x1f]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^\W]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^\D]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^\S]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^\t-~]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^a-z\n]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^a-z\r]/g, ''));
  // Unescaped `]` closing a negated class early MUST STILL FIRE!
  // ruleid: js.log-injection
  console.log(raw.replace(/[^a]foo[b]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^a][^b]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replace(/[^a-z]+[0-9]/g, ''));
  // ruleid: js.log-injection
  console.log(raw.replaceAll('\n', ''));
  // ruleid: js.log-injection
  console.log(raw.replaceAll('\r', ''));
  // ruleid: js.log-injection
  console.log(raw.replace('\r', '').replace('\n', ''));
  // ruleid: js.log-injection
  console.log(raw.replaceAll('\r', '').replaceAll('\n', '$&'));
  // ruleid: js.log-injection
  console.log(raw.replaceAll('\r', '\r').replaceAll('\n', ''));

  // Nested sinks inside sanitizers MUST STILL FIRE (exact: true check)!
  // ruleid: js.log-injection
  JSON.stringify(console.log(raw));
  // ruleid: js.log-injection
  encodeURIComponent(String(console.log(raw)));
  // ruleid: js.log-injection
  encodeURI(String(console.log(raw)));
  // ruleid: js.log-injection
  Number(console.log(raw));
  // ruleid: js.log-injection
  parseInt(String(console.log(raw)), 10);
  // ruleid: js.log-injection
  parseFloat(String(console.log(raw)));
  // ruleid: js.log-injection
  Number.parseInt(String(console.log(raw)), 10);
  // ruleid: js.log-injection
  Number.parseFloat(String(console.log(raw)));
  // ruleid: js.log-injection
  Boolean(console.log(raw));
  // ruleid: js.log-injection
  Math.abs(console.log(raw) as unknown as number);
  // ruleid: js.log-injection
  Buffer.from(String(console.log(raw))).toString('hex');
  // ruleid: js.log-injection
  String(console.log(raw)).replace(/[\r\n]+/g, '');
  // ruleid: js.log-injection
  String(console.log(raw)).replaceAll('\r', '').replaceAll('\n', '');
  // ruleid: js.log-injection
  String(console.log(raw)).replace(/\r/g, '').replace(/\n/g, '');
  // ruleid: js.log-injection
  String(console.log(raw)).replaceAll('\r', '').replace(/\n/g, '');
  // ruleid: js.log-injection
  String(console.log(raw)).replaceAll('\n', '').replace(/\r/g, '');

  // Allow-lists
  const actionKey = String(req.query.action ?? '');
  // ok: js.log-injection
  console.log(SAFE_ACTIONS[actionKey as keyof typeof SAFE_ACTIONS]);
  // ok: js.log-injection
  console.log(SAFE_MAP.get(actionKey));
  // ok: js.log-injection
  console.log(actionKey === 'active' ? 'ACTIVE' : 'INACTIVE');

  // Allow-list with untrusted fallback MUST STILL FIRE!
  // ruleid: js.log-injection
  console.log(SAFE_ACTIONS[actionKey as keyof typeof SAFE_ACTIONS] || raw);
  // ruleid: js.log-injection
  console.log(SAFE_MAP.get(actionKey) ?? raw);

  // Mutated table is NOT a safe allow-list!
  MUTATED_TABLE[actionKey] = raw;
  // ruleid: js.log-injection
  console.log(MUTATED_TABLE[actionKey]);

  // Tainted object indexed by request key STILL FIRES!
  // ruleid: js.log-injection
  console.log(req.headers[actionKey]);
  // A lookup in a clean array keyed by request data is safe.
  // ok: js.log-injection
  console.log(SAFE_MODES[Number(actionKey)]);

  res.end();
});

app.get('/allowlist-guard', (req: ExpressRequest, res: Response) => {
  let mode = String(req.query.mode ?? '');
  if (!SAFE_MODES.includes(mode as (typeof SAFE_MODES)[number])) return res.status(400).end();
  // Membership-check allow-list guard is not recognised (Known limit).
  // todook: js.log-injection
  console.log(`Selected mode ${mode}`);

  mode = String(req.query.override ?? '');
  // ruleid: js.log-injection
  console.log(`Overridden mode ${mode}`);
  res.end();
});

app.get('/allowlist-set-guard', (req: ExpressRequest, res: Response) => {
  const role = String(req.query.role ?? '');
  if (!SAFE_ROLES.has(role)) throw new Error('bad role');
  // Membership-check allow-list guard is not recognised (Known limit).
  // todook: js.log-injection
  console.log(`Selected role ${role}`);
  res.end();
});

// ---------------------------------------------------------------------------
// 8. Look-alikes & Non-handlers
// ---------------------------------------------------------------------------
app.get('/lookalikes', (req: ExpressRequest, res: Response) => {
  const val = String(req.query.val ?? '');
  const tracker = { info: (_m: string) => {}, warn: (_m: string) => {}, error: (_m: string) => {} };
  const metrics = { log: (_m: string) => {}, debug: (_m: string) => {} };

  // ok: js.log-injection
  Math.log(val as unknown as number);
  // ok: js.log-injection
  tracker.info(val);
  // ok: js.log-injection
  tracker.warn(val);
  // ok: js.log-injection
  tracker.error(val);
  // ok: js.log-injection
  metrics.log(val);
  // ok: js.log-injection
  metrics.debug(val);
  res.end();
});

function notAnHttpHandler(req: { query: { name: string } }, out: { write: (s: string) => void }) {
  // todoruleid: js.log-injection
  console.log(req.query.name);
  out.write('ok');
}

// ---------------------------------------------------------------------------
// 9. Known limits
// ---------------------------------------------------------------------------
app.get('/limits', (req: ExpressRequest, res: Response) => {
  const raw = String(req.query.x ?? '');
  // Cross-file imported logger without local winston/pino/NestJS binding is missed.
  // todoruleid: js.log-injection
  externalLogger.info(`External ${raw}`);

  // Two-statement sequential CR then LF stripping is not tracked across reassignments.
  let cleaned = raw.replaceAll('\r', '');
  cleaned = cleaned.replaceAll('\n', '');
  // todook: js.log-injection
  console.log(cleaned);

  res.end();
});

// Destructured parameter with default value (shared JS source block limit)
app.get('/destructured-default', ({ query = {} as Record<string, string> }, res) => {
  // todoruleid: js.log-injection
  console.log(query.name);
  res.end();
});

// Next.js next/headers helper (shared JS source block limit)
export async function nextHeadersHelper() {
  const h = await headers();
  // todoruleid: js.log-injection
  console.log(h.get('x-user'));
}

// NestJS destructured parameter decorator (shared JS source block limit)
@Controller('destructured-nest')
export class DestructuredNestController {
  @Post()
  submit(@Body() { name }: { name: string }) {
    // todoruleid: js.log-injection
    console.log(name);
  }
}

export { handleKoaContext, namedFastifyHandler, notAnHttpHandler };
