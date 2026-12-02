import Koa, { Context, ParameterizedContext, Next } from 'koa';
import Router from '@koa/router';
import { exec, execFile } from 'node:child_process';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const app = new Koa();
const router = new Router();

app.use(async (ctx: Context, next: Next) => {
  // ruleid: js.command-injection
  exec('nslookup ' + ctx.query.host);
  // ruleid: js.command-injection
  exec('echo ' + ctx.request.body.msg);
  // ruleid: js.command-injection
  exec('id ' + ctx.cookies.get('user'));
  // ruleid: js.command-injection
  exec('whois ' + ctx.get('X-Domain'));
  // ok: js.command-injection
  execFile('nslookup', [String(ctx.query.host)]);
  await next();
  // ok: js.command-injection
  exec('echo ' + String(ctx.body));
});

app.use(async (ctx) => {
  // ruleid: js.command-injection
  exec('stat ' + ctx.path);
});

router.get('/tools/:name', async (ctx) => {
  // ruleid: js.command-injection
  exec('which ' + ctx.params.name);
  // ok: js.command-injection
  execFile('which', [ctx.params.name]);
});

router.post('/tools/destr', async ({ query, request }: Context, next: Next) => {
  // ruleid: js.command-injection
  exec('ping -c 1 ' + query.host);
  // ruleid: js.command-injection
  exec('convert ' + request.body.file + ' out.png');
  await next();
});

export async function runDiagnostic(ctx: ParameterizedContext) {
  // ruleid: js.command-injection
  exec('dig ' + ctx.query.domain);
}

export { app, router };
