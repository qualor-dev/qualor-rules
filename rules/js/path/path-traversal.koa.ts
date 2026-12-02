import Koa, { Context, ParameterizedContext, Next } from 'koa';
import Router from '@koa/router';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const app = new Koa();
const router = new Router();
const ROOT = '/srv/uploads';

app.use(async (ctx: Context, next: Next) => {
  // ruleid: js.path-traversal
  await readFile(path.join(ROOT, String(ctx.query.file)));
  // ruleid: js.path-traversal
  await writeFile(path.join(ROOT, ctx.request.body.name), 'data');
  // ruleid: js.path-traversal
  await readFile(path.join(ROOT, String(ctx.cookies.get('doc'))));
  // ok: js.path-traversal
  await readFile(path.join(ROOT, path.basename(String(ctx.query.file))));
  await next();
  // ok: js.path-traversal
  await readFile(path.join(ROOT, String(ctx.body)));
});

app.use(async (ctx) => {
  // ruleid: js.path-traversal
  await readFile(path.join(ROOT, ctx.path));
});

router.get('/assets/:name', async (ctx) => {
  // ruleid: js.path-traversal
  await readFile(path.join(ROOT, ctx.params.name));
  // ok: js.path-traversal
  await readFile(path.join(ROOT, path.basename(ctx.params.name)));
});

router.post('/assets/destr', async ({ params, request }: Context, next: Next) => {
  // ruleid: js.path-traversal
  await readFile(path.join(ROOT, params.name));
  // ruleid: js.path-traversal
  await writeFile(path.join(ROOT, request.body.target), 'x');
  await next();
});

export async function loadAsset(ctx: ParameterizedContext) {
  // ruleid: js.path-traversal
  return readFile(path.join(ROOT, String(ctx.query.path)));
}

export { app, router };
