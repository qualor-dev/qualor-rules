import Koa, { Context } from 'koa';
import Router from '@koa/router';
import _ from 'lodash';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const app = new Koa();
const router = new Router();

const ARTICLES = ['first post', 'second post'];
const ALLOWED = ['alpha', 'beta'] as const;

router.get('/search', async (ctx) => {
  // ruleid: js.regex-injection
  const re = new RegExp(String(ctx.query.q), 'i');
  ctx.body = ARTICLES.filter((a) => re.test(a));
});

router.get('/grep/:expr', async (ctx) => {
  // ruleid: js.regex-injection
  const re = RegExp(ctx.params.expr);
  ctx.body = ARTICLES.filter((a) => re.test(a));
});

router.post('/validate', async (ctx) => {
  const { rule, value } = ctx.request.body;
  // ruleid: js.regex-injection
  ctx.body = { ok: new RegExp(rule).test(value) };
});

app.use(async (ctx, next) => {
  const hdr = ctx.get('X-Filter');
  const term = ctx.cookies.get('term') || '';
  // ruleid: js.regex-injection
  const a = new RegExp(hdr);
  // ruleid: js.regex-injection
  const b = new RegExp(term, 'g');
  ctx.state.patterns = [a, b];
  await next();
});

async function searchTyped(ctx: Context) {
  const { query } = ctx;
  // ruleid: js.regex-injection
  ctx.body = new RegExp(String(query.q)).test('hello');
}

router.get('/safe', async (ctx) => {
  const q = String(ctx.query.q);
  // ok: js.regex-injection
  const a = new RegExp(_.escapeRegExp(q), 'i');
  if (!ALLOWED.includes(q as any)) return;
  // ok: js.regex-injection
  const b = new RegExp(q);
  ctx.body = 'static';
  // ok: js.regex-injection
  const c = new RegExp(String(ctx.body));
  ctx.body = [a.source, b.source, c.source];
});

function nonKoaHelper(ctx: { query: { q: string } }) {
  // ok: js.regex-injection
  return new RegExp(ctx.query.q);
}
