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

const DESTINATIONS: Record<string, string> = {
  home: '/dashboard',
  docs: '/docs',
};

router.get('/go', async (ctx) => {
  // ruleid: js.open-redirect
  ctx.redirect(String(ctx.query.next));
});

router.get('/resp-go', async (ctx) => {
  // ruleid: js.open-redirect
  ctx.response.redirect(String(ctx.query.next));
});

router.post('/login', async (ctx) => {
  // ruleid: js.open-redirect
  ctx.redirect(ctx.request.body.returnTo, '/');
});

router.get('/host', async (ctx) => {
  // ruleid: js.open-redirect
  ctx.redirect('https://' + String(ctx.query.host) + '/home');
});

router.get('/proto-rel', async (ctx) => {
  // ruleid: js.open-redirect
  ctx.redirect(`//${ctx.params.host}/home`);
});

router.get('/headers', async (ctx) => {
  // ruleid: js.open-redirect
  ctx.set('Location', ctx.get('X-Next'));
  // ruleid: js.open-redirect
  ctx.response.set('location', ctx.cookies.get('return_to') || '/');
  // ruleid: js.open-redirect
  ctx.set({ Location: String(ctx.query.to) });
});

app.use(async (ctx, next) => {
  if (ctx.path === '/bounce') {
    // ruleid: js.open-redirect
    ctx.redirect(String(ctx.query.url));
    return;
  }
  await next();
});

async function redirectTyped(ctx: Context) {
  const { query } = ctx;
  // ruleid: js.open-redirect
  ctx.redirect(String(query.next));
}

// Safe cases: fixed path prefix, fixed origin with separator, encodeURIComponent,
// allow-list lookup, constant relative path on ctx.href, literal 'back', non-Koa helper.
router.get('/safe/:slug', async (ctx) => {
  const slug = ctx.params.slug;
  // ok: js.open-redirect
  ctx.redirect('/articles/' + slug);
  // ok: js.open-redirect
  ctx.redirect('https://app.example.com/articles/' + slug);
  // ok: js.open-redirect
  ctx.redirect('/search?q=' + encodeURIComponent(String(ctx.query.q)));
  // ok: js.open-redirect
  ctx.redirect(DESTINATIONS[String(ctx.query.dest)] ?? '/');
  // ok: js.open-redirect
  ctx.redirect(new URL('/login', ctx.href).toString());
  // ok: js.open-redirect
  ctx.redirect('back');
  // Local `res` variable inside a Koa (ctx) handler must not be treated as a response sink.
  const res = { redirect: (_u: string) => {} };
  // ok: js.open-redirect
  res.redirect(String(ctx.query.next));
});

// Known limit: ctx.request.path stays a request source even inside a route with a fixed prefix.
router.get('/callback/:provider', async (ctx) => {
  // todook: js.open-redirect
  ctx.set('Location', ctx.request.path + '?done=1');
});

function nonKoaRedirect(ctx: { query: { next: string }; redirect: (u: string) => void }) {
  // ok: js.open-redirect
  ctx.redirect(ctx.query.next);
}
