import Koa, { Context, Next } from 'koa';
import Router from '@koa/router';
import { MongoClient } from 'mongodb';
import PostModel from '@/models/Post';

declare module 'koa' {
  interface Request {
    body: Record<string, any>;
    rawBody: string;
  }
}

const client = new MongoClient('mongodb://localhost:27017');
const posts = client.db('blog').collection('posts');
const app = new Koa();
const router = new Router();

app.use(async (ctx: Context, next: Next) => {
  const reqBody = ctx.request.body;
  // ruleid: js.nosql-injection
  await posts.findOne({ author: reqBody.author });
  // ruleid: js.nosql-injection
  await PostModel.find(reqBody.filter);
  // ok: js.nosql-injection
  await posts.findOne({ author: String(reqBody.author) });
  // ok: js.nosql-injection
  await posts.findOne({ author: { $eq: reqBody.author } });
  // Koa query string and params are strings (Koa's built-in query parser does not parse nested objects),
  // and ctx.body is the response body.
  // ok: js.nosql-injection
  await posts.findOne({ tag: ctx.query.tag, id: ctx.params.id });
  // ruleid: js.nosql-injection
  await posts.find({ $where: `this.tag == '${ctx.query.tag}'` }).toArray();
  // ruleid: js.nosql-injection
  await posts.find({ $where: `this.id == '${ctx.params.id}'` }).toArray();
  await next();
  // ok: js.nosql-injection
  await posts.findOne({ prev: ctx.body });
});

app.use(async (ctx) => {
  // ruleid: js.nosql-injection
  await posts.findOne({ email: ctx.request.body.email });
});

router.post('/posts/search', async (ctx) => {
  const { body } = ctx.request;
  // ruleid: js.nosql-injection
  await posts.findOne({ title: body.title });
  const { body: payload } = ctx.request;
  // ruleid: js.nosql-injection
  await posts.findOne({ slug: payload.slug });
  const { body: { nested } } = ctx.request;
  // ruleid: js.nosql-injection
  await posts.findOne({ nested });
  const { request: { body: nestedReqBody } } = ctx;
  // ruleid: js.nosql-injection
  await posts.findOne({ author: nestedReqBody.author });
  const { request: { body: { deep } } } = ctx;
  // ruleid: js.nosql-injection
  await posts.findOne({ deep });
  // ok: js.nosql-injection
  await posts.findOne({ out: ctx.body });
});

router.post('/posts/destr-nested', async (ctx) => {
  const { request: { body } } = ctx;
  // ruleid: js.nosql-injection
  await posts.findOne({ author: body.author });
});

router.get('/posts/:id', async (ctx) => {
  // ok: js.nosql-injection
  await posts.findOne({ id: ctx.params.id });
  // ruleid: js.nosql-injection
  await posts.find({ $where: `this.id == '${ctx.params.id}'` }).toArray();
});

export async function typedSearch(ctx: Context) {
  // ruleid: js.nosql-injection
  return posts.findOne({ author: ctx.request.body.author });
}

// Non-handler helpers destructuring ctx.request / ctx must not be treated as OBJ sources.
export async function helper4(ctx: { request: { body: { a: string } } }) {
  const { body } = ctx.request;
  // ok: js.nosql-injection
  return posts.findOne({ a: body.a });
}

export async function helper5(ctx: { request: { body: { a: string } } }) {
  const { body: payload } = ctx.request;
  // ok: js.nosql-injection
  return posts.findOne({ a: payload.a });
}

export async function helper6(ctx: { request: { body: { a: string } } }) {
  const { request: { body } } = ctx;
  // ok: js.nosql-injection
  return posts.findOne({ a: body.a });
}

export async function helper7(ctx: { request: { body: { a: string } } }) {
  const { request: { body: payload } } = ctx;
  // ok: js.nosql-injection
  return posts.findOne({ a: payload.a });
}

export async function helper8(ctx: { request: { body: { nested: string } } }) {
  const { body: { nested } } = ctx.request;
  // ok: js.nosql-injection
  return posts.findOne({ nested });
}

export async function helper9(ctx: { request: { body: { deep: string } } }) {
  const { request: { body: { deep } } } = ctx;
  // ok: js.nosql-injection
  return posts.findOne({ deep });
}

export { app, router };
