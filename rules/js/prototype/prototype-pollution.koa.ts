import Koa, { Context } from 'koa';
import Router from '@koa/router';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const app = new Koa();
const router = new Router();

const settings: Record<string, any> = {};
const counters: Record<string, any> = {};
const ALLOWED = new Set(['ui', 'mail']);

router.post('/settings', async (ctx) => {
  const { section, key, value } = ctx.request.body;
  // ruleid: js.prototype-pollution
  settings[section][key] = value;
  ctx.body = { ok: true };
});

router.post('/settings/:section/:key', async (ctx) => {
  // ruleid: js.prototype-pollution
  settings[ctx.params.section][ctx.params.key] = ctx.request.body.value;
  ctx.body = { ok: true };
});

router.get('/count', async (ctx) => {
  const bucket = String(ctx.query.bucket);
  // ruleid: js.prototype-pollution
  counters[bucket].total = (counters[bucket].total || 0) + 1;
  ctx.body = counters;
});

app.use(async (ctx, next) => {
  const section = ctx.get('X-Section');
  const group = ctx.cookies.get('group') || 'default';
  // ruleid: js.prototype-pollution
  settings[section].enabled = true;
  // ruleid: js.prototype-pollution
  counters[group].hits++;
  await next();
});

async function updateTyped(ctx: Context) {
  const { query } = ctx;
  // ruleid: js.prototype-pollution
  counters[String(query.bucket)].total = 1;
}

router.post('/safe', async (ctx) => {
  const { section, key, value } = ctx.request.body;
  const store: Record<string, any> = Object.create(null);
  // ok: js.prototype-pollution
  store[section][key] = value;
  if (ALLOWED.has(section)) {
    // ok: js.prototype-pollution
    settings[section][key] = value;
  }
  ctx.body = { section: 'ui' };
  // ok: js.prototype-pollution
  settings[(ctx.body as any).section].enabled = true;
});

function nonKoaHelper(ctx: { query: { bucket: string } }) {
  // ok: js.prototype-pollution
  counters[ctx.query.bucket].total = 1;
}
