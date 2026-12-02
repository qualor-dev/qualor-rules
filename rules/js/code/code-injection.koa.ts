import Koa, { Context } from 'koa';
import Router from '@koa/router';
import vm from 'node:vm';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const app = new Koa();
const router = new Router();

const PRESETS: Record<string, string> = {
  double: 'x * 2',
  inc: 'x + 1',
};

router.get('/eval', async (ctx) => {
  // ruleid: js.code-injection
  ctx.body = { result: eval(String(ctx.query.expr)) };
});

router.get('/fn/:body', async (ctx) => {
  // ruleid: js.code-injection
  const fn = new Function('x', ctx.params.body);
  ctx.body = { result: fn(1) };
});

router.post('/vm', async (ctx) => {
  const { expr, script } = ctx.request.body;
  // ruleid: js.code-injection
  const a = vm.runInNewContext(expr, { x: 1 });
  // ruleid: js.code-injection
  const b = new vm.Script(script).runInNewContext({});
  ctx.body = { a, b };
});

app.use(async (ctx, next) => {
  const hdr = ctx.get('X-Expr');
  const cookie = ctx.cookies.get('code') || '';
  // ruleid: js.code-injection
  const a = Function(hdr)();
  // ruleid: js.code-injection
  const b = eval(cookie);
  ctx.state.out = [a, b];
  await next();
});

async function runTyped(ctx: Context) {
  const { query } = ctx;
  // ruleid: js.code-injection
  ctx.body = eval(String(query.expr));
}

router.get('/safe', async (ctx) => {
  const expr = String(ctx.query.expr);
  // ok: js.code-injection
  const a = vm.runInNewContext(PRESETS[expr] ?? PRESETS.inc, { x: 1 });
  // ok: js.code-injection
  const b = JSON.parse(expr);
  ctx.body = '1 + 1';
  // ok: js.code-injection
  const c = eval(String(ctx.body));
  // Node.js throws TypeError for a string callback in setTimeout.
  // ok: js.code-injection
  setTimeout(expr, 10);
  ctx.body = { a, b, c };
});

function nonKoaHelper(ctx: { query: { expr: string } }) {
  // ok: js.code-injection
  return eval(ctx.query.expr);
}
