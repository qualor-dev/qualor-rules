import Koa, { Context, ParameterizedContext, Next } from 'koa';
import Router from '@koa/router';
import axios from 'axios';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const app = new Koa();
const router = new Router();

app.use(async (ctx: Context, next: Next) => {
  // ruleid: js.ssrf
  await fetch(String(ctx.query.url));
  // ruleid: js.ssrf
  await axios.post(ctx.request.body.webhook, {});
  // ruleid: js.ssrf
  await fetch(String(ctx.get('X-Target')));
  // ok: js.ssrf
  await fetch('https://api.example.com/search?q=' + encodeURIComponent(String(ctx.query.url)));
  await next();
  // ok: js.ssrf
  await fetch(String(ctx.body));
});

app.use(async (ctx) => {
  // ruleid: js.ssrf
  await fetch(`https://${ctx.query.host}/health`);
});

router.get('/fetch/:host', async (ctx) => {
  // ruleid: js.ssrf
  await axios.get(`https://${ctx.params.host}/api`);
  // ok: js.ssrf
  await axios.get(`https://api.example.com/hosts/${ctx.params.host}`);
});

router.post('/fetch/destr', async ({ query, request }: Context, next: Next) => {
  // ruleid: js.ssrf
  await fetch(String(query.url));
  // ruleid: js.ssrf
  await axios.get(request.body.url);
  await next();
});

export async function callUpstream(ctx: ParameterizedContext) {
  // ruleid: js.ssrf
  return fetch(String(ctx.query.endpoint));
}

export { app, router };
