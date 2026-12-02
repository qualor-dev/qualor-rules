import Koa, { Context } from 'koa';
import Router from '@koa/router';
import escapeHtml from 'escape-html';
import he from 'he';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const app = new Koa();
const router = new Router();

// Koa auto-sets text/html for strings starting with '<' / HTML markup on ctx.body.
router.get('/greet', async (ctx) => {
  // ruleid: js.xss
  ctx.body = `<h1>Hello ${ctx.query.name}</h1>`;
});

router.get('/card/:user', async (ctx) => {
  // ruleid: js.xss
  ctx.response.body = '<div class="card">' + ctx.params.user + '</div>';
});

router.post('/comment', async (ctx) => {
  const html = `<p>${ctx.request.body.text}</p>`;
  // ruleid: js.xss
  ctx.body = html;
});

// Explicit HTML content type on ctx.type / ctx.response.type / ctx.set / ctx.response.set.
router.get('/typed', async (ctx) => {
  ctx.type = 'html';
  // ruleid: js.xss
  ctx.body = String(ctx.query.q);
});

router.get('/typed-full', async (ctx) => {
  ctx.response.type = 'text/html; charset=utf-8';
  // ruleid: js.xss
  ctx.response.body = ctx.get('X-Message');
});

router.get('/set-header', async (ctx) => {
  ctx.set('Content-Type', 'text/html');
  // ruleid: js.xss
  ctx.body = ctx.cookies.get('banner') || '';
});

router.get('/set-header-obj', async (ctx) => {
  ctx.response.set('content-type', 'image/svg+xml');
  // ruleid: js.xss
  ctx.body = String(ctx.query.svg);
});

app.use(async (ctx, next) => {
  if (ctx.path === '/raw') {
    ctx.type = 'text/html';
    // ruleid: js.xss
    ctx.body = ctx.querystring;
    return;
  }
  await next();
});

async function renderTyped(ctx: Context) {
  const { query } = ctx;
  ctx.type = 'text/html';
  // ruleid: js.xss
  ctx.body = String(query.msg);
}

// Safe cases: JSON object/array, plain string without HTML type or HTML markup,
// explicit text/plain or application/json, Buffer, and HTML-escaped output.
router.get('/safe-json', async (ctx) => {
  // ok: js.xss
  ctx.body = { name: ctx.query.name };
});

router.get('/safe-array', async (ctx) => {
  // ok: js.xss
  ctx.body = [ctx.query.name];
});

router.get('/safe-plain-string', async (ctx) => {
  // Without an HTML content type or HTML tags, Koa sends strings as text/plain.
  // ok: js.xss
  ctx.body = String(ctx.query.name);
});

router.get('/safe-plain-concat', async (ctx) => {
  // ok: js.xss
  ctx.body = 'Hello ' + String(ctx.query.name);
});

router.get('/safe-explicit-text', async (ctx) => {
  ctx.type = 'text/plain';
  // ok: js.xss
  ctx.body = `<p>${ctx.query.name}</p>`;
});

router.get('/safe-explicit-json-header', async (ctx) => {
  ctx.set('Content-Type', 'application/json');
  // ok: js.xss
  ctx.body = `<p>${ctx.query.name}</p>`;
});

router.get('/safe-escaped', async (ctx) => {
  ctx.type = 'text/html';
  // ok: js.xss
  ctx.body = `<p>${escapeHtml(String(ctx.query.name))}</p>`;
});

router.get('/safe-he', async (ctx) => {
  // ok: js.xss
  ctx.body = `<h1>${he.escape(String(ctx.query.name))}</h1>`;
});

router.get('/safe-buffer', async (ctx) => {
  // ok: js.xss
  ctx.body = Buffer.from(String(ctx.query.name));
});

// Non-Koa helper with ctx.body is not a sink.
function setNonKoaBody(ctx: { query: { name: string }; body: string }) {
  // ok: js.xss
  ctx.body = `<p>${ctx.query.name}</p>`;
}
