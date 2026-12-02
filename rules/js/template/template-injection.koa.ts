import Koa, { Context } from 'koa';
import Router from '@koa/router';
import ejs from 'ejs';
import pug from 'pug';
import Handlebars from 'handlebars';
import nunjucks from 'nunjucks';
import _ from 'lodash';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const app = new Koa();
const router = new Router();

const VIEWS: Record<string, string> = {
  home: '<p>Home</p>',
  about: '<p>About</p>',
};

router.get('/preview', async (ctx) => {
  // ruleid: js.template-injection
  ctx.body = ejs.render(String(ctx.query.tpl), { user: 'guest' });
});

router.get('/card/:id', async (ctx) => {
  // ruleid: js.template-injection
  const fn = pug.compile(`h1 ${ctx.params.id}`);
  ctx.body = fn({});
});

router.post('/render', async (ctx) => {
  const { template, greeting } = ctx.request.body;
  // ruleid: js.template-injection
  const a = Handlebars.compile(template)({});
  // ruleid: js.template-injection
  const b = nunjucks.renderString(greeting, {});
  ctx.body = a + b;
});

router.post('/ejs-data', async (ctx) => {
  // ruleid: js.template-injection
  const a = ejs.render('<p><%= name %></p>', ctx.query);
  // ruleid: js.template-injection
  const b = ejs.render('<p><%= name %></p>', ctx.request.body);
  ctx.body = a + b;
});

app.use(async (ctx, next) => {
  const layout = ctx.cookies.get('layout') || '';
  const hdr = ctx.get('X-Template');
  // ruleid: js.template-injection
  const a = _.template(layout)({});
  // ruleid: js.template-injection
  const b = nunjucks.renderString(hdr, {});
  ctx.state.rendered = a + b;
  await next();
});

async function renderTyped(ctx: Context) {
  const { query } = ctx;
  // ruleid: js.template-injection
  ctx.body = ejs.compile(String(query.tpl))({});
}

router.get('/safe', async (ctx) => {
  ctx.body = '<p>static</p>';
  // ok: js.template-injection
  const a = ejs.render(String(ctx.body), {});
  // ok: js.template-injection
  const b = ejs.render('<p><%= name %></p>', { name: ctx.query.name });
  // ok: js.template-injection
  const c = ejs.render(VIEWS[String(ctx.query.view)] ?? VIEWS.home, {});
  ctx.body = a + b + c;
});

// Non-Koa helper with a ctx parameter is not a source.
function formatCard(ctx: { query: { tpl: string } }) {
  // ok: js.template-injection
  return ejs.render(ctx.query.tpl, {});
}
