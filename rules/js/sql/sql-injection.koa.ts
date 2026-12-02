import Koa, { Context, ParameterizedContext, Next } from 'koa';
import Router from '@koa/router';
import { Pool } from 'pg';

const app = new Koa();
const router = new Router();
const pool = new Pool();

// Koa middleware `(ctx, next)` with all Koa request accessors.
app.use(async (ctx: Context, next: Next) => {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE q = '" + ctx.query.q + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE qs = '" + ctx.querystring + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE s = '" + ctx.search + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE id = '" + ctx.params.id + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE name = '" + (ctx.request as any).body.name + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE raw = '" + (ctx.request as any).rawBody + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rq = '" + ctx.request.query.q + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rqs = '" + ctx.request.querystring + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rs = '" + ctx.request.search + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rh = '" + ctx.request.headers['x-id'] + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rh2 = '" + ctx.request.header['x-id'] + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rg = '" + ctx.request.get('X-Tenant') + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE ru = '" + ctx.request.url + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rou = '" + ctx.request.originalUrl + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rp = '" + ctx.request.path + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE rhr = '" + ctx.request.href + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE h = '" + ctx.headers['x-id'] + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE h2 = '" + ctx.header['x-id'] + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE g = '" + ctx.get('X-Tenant') + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE sid = '" + ctx.cookies.get('sid') + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE u = '" + ctx.url + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE ou = '" + ctx.originalUrl + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE p = '" + ctx.path + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE hr = '" + ctx.href + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE nr = '" + ctx.req.url + "'");
  // Safe: parameterised query, numeric conversion, and ctx.body (response body, not request).
  // ok: js.sql-injection
  await pool.query('SELECT * FROM items WHERE q = $1', [ctx.query.q]);
  // ok: js.sql-injection
  await pool.query('SELECT * FROM items WHERE id = ' + Number(ctx.params.id));
  await next();
  // ok: js.sql-injection
  await pool.query("SELECT * FROM audit WHERE payload = '" + String(ctx.body) + "'");
});

// Koa 1-parameter app.use() handler.
app.use(async (ctx) => {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE tag = '" + ctx.query.tag + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM items WHERE title = '" + (ctx.request as any).body.title + "'");
  // ok: js.sql-injection
  await pool.query('SELECT * FROM items WHERE tag = $1', [ctx.query.tag]);
});

// @koa/router handlers: shorthand, del(), named route, and destructuring.
router.get('/orders/:id', async (ctx) => {
  // ruleid: js.sql-injection
  await pool.query(`SELECT * FROM orders WHERE id = '${ctx.params.id}'`);
  // ok: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE out = '" + String(ctx.body) + "'");
});

router.del('/orders/:id', async (ctx) => {
  // ruleid: js.sql-injection
  await pool.query(`DELETE FROM orders WHERE id = '${ctx.params.id}'`);
});

router.get('order-detail', '/orders/:id/detail', async (ctx) => {
  // ruleid: js.sql-injection
  await pool.query(`SELECT * FROM orders WHERE id = '${ctx.params.id}'`);
});

router.post('/orders/search', async (ctx, next) => {
  const { query, params, headers, request } = ctx;
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE q = '" + query.q + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE id = '" + params.id + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE h = '" + headers['x-org'] + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE b = '" + (request as any).body.name + "'");
  const { body: payload, rawBody } = ctx.request as any;
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE p = '" + payload.term + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE r = '" + rawBody + "'");
  const { query: { nested } } = ctx;
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE n = '" + nested + "'");
  await next();
});

router.post('/orders/destr', async ({ query, params, request, headers }: Context, next: Next) => {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE q = '" + query.q + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE id = '" + params.id + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE b = '" + (request as any).body.term + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE h = '" + headers['x-org'] + "'");
  await next();
});

async function namedKoaMiddleware(ctx: Context, next: Next) {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE q = '" + ctx.query.q + "'");
  await next();
}
async function namedKoaDestr({ query: q }, next) {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE q = '" + q.term + "'");
  await next();
}
async function namedKoaDestrTyped({ params }: Context, next: Next) {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE id = '" + params.id + "'");
  await next();
}
app.use(async ({ query }, next) => {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE q = '" + query.q + "'");
  await next();
});
app.use(namedKoaMiddleware);
app.use(namedKoaDestr);
app.use(namedKoaDestrTyped);

// Standalone typed Koa handlers.
export async function searchOrders(ctx: Context) {
  // ruleid: js.sql-injection
  return pool.query("SELECT * FROM orders WHERE q = '" + ctx.query.q + "'");
}

export const getOrder = async (ctx: ParameterizedContext) => {
  // ruleid: js.sql-injection
  return pool.query("SELECT * FROM orders WHERE id = '" + ctx.params.id + "'");
};

// 1-parameter destructured Koa router handlers (router.del, router.post({ request })).
router.del('/orders/destr/:id', async ({ params }) => {
  // ruleid: js.sql-injection
  await pool.query("DELETE FROM orders WHERE id = '" + params.id + "'");
});

router.post('/orders/destr-req', async ({ request }) => {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE b = '" + (request as any).body.name + "'");
});

// Known limit: 1-parameter Koa app.use() and standalone typed Context handlers that destructure
// the context in the parameter list (without `next` or a route path) are not sources.
app.use(async ({ query }) => {
  // todoruleid: js.sql-injection
  await pool.query("SELECT * FROM orders WHERE q = '" + query.q + "'");
});

export async function searchDestrTyped({ query }: Context) {
  // todoruleid: js.sql-injection
  return pool.query("SELECT * FROM orders WHERE q = '" + query.q + "'");
}

// Non-Koa ctx function even in a Koa file (wrong parameter type, not a route or middleware).
function renderCanvas(ctx: CanvasRenderingContext2D) {
  // ok: js.sql-injection
  return pool.query("SELECT * FROM canvas WHERE p = '" + (ctx as any).path + "'");
}

export { app, router, renderCanvas };
