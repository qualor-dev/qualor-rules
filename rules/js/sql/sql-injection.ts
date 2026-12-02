import {
  All,
  Body,
  Controller,
  DefaultValuePipe,
  Delete,
  Get,
  Head,
  Headers,
  Options,
  Param,
  ParseBoolPipe,
  ParseDatePipe,
  ParseEnumPipe,
  ParseFloatPipe,
  ParseIntPipe,
  ParseUUIDPipe,
  Patch,
  Post,
  Put,
  Query,
  Req,
  Request,
  Sse,
  UploadedFile,
  UploadedFiles,
  UseGuards,
  ValidationPipe,
} from '@nestjs/common';
import type { NextRequest } from 'next/server';
import Fastify, { FastifyRequest } from 'fastify';
import { headers } from 'next/headers';
import express, { Request as ExpressRequest, Response } from 'express';
import { Pool } from 'pg';
import { DataSource } from 'typeorm';
import { PrismaClient } from '@prisma/client';
import knexFactory from 'knex';
import { db as shared } from './db';

const app = express();
const pool = new Pool();
const dataSource = new DataSource({ type: 'postgres' });

// TypeScript: typed Express handlers.
app.get('/accounts/:id', async (req: ExpressRequest, res: Response) => {
  // ruleid: js.sql-injection
  const found = await pool.query(`SELECT * FROM accounts WHERE id = '${req.params.id}'`);
  // ok: js.sql-injection
  const bound = await pool.query('SELECT * FROM accounts WHERE id = $1', [req.params.id]);
  res.json({ found: found.rows, bound: bound.rows });
});

// TypeORM: DataSource.query with parameters, and the query builder with named parameters.
app.get('/members', async (req: ExpressRequest, res: Response) => {
  const name = String(req.query.name);
  // ok: js.sql-injection
  await dataSource.query('SELECT * FROM members WHERE name = $1', [name]);
  // ok: js.sql-injection
  await dataSource.createQueryBuilder().select('m').from('members', 'm').where('m.name = :name', { name }).getMany();
  // ruleid: js.sql-injection
  await dataSource.query("SELECT * FROM members WHERE name = '" + name + "'");
  res.end();
});

// NestJS: controller parameter decorators, @Req()/@Request(), and scalar Parse*Pipe exclusions.
declare function Cookies(name?: string): ParameterDecorator;
declare function ApiTags(tag: string): ClassDecorator;
declare class AuthGuard {}
enum CatKind { Tabby = 'tabby', Siamese = 'siamese' }
class BaseNestController {}

@ApiTags('cats')
@UseGuards(AuthGuard)
@Controller('cats')
export class CatsController extends BaseNestController {
  @Get(':id')
  async findOne(@Param('id') id: string) {
    // ruleid: js.sql-injection
    return pool.query("SELECT * FROM cats WHERE id = '" + id + "'");
  }

  @Get('search')
  async search(
    @Param() allParams: Record<string, string>,
    @Query('name') name: string,
    @Query() query: Record<string, string>,
    @Headers('x-tenant') tenant: string,
    @Cookies('region') region: string,
    @Param('num', ParseIntPipe) num: number,
    @Param('num2', new ParseIntPipe()) num2: number,
    @Query('ratio', ParseFloatPipe) ratio: number,
    @Query('ratio2', new ParseFloatPipe()) ratio2: number,
    @Query('active', new DefaultValuePipe(false), ParseBoolPipe) active: boolean,
    @Query('active2', new ParseBoolPipe()) active2: boolean,
    @Param('uuid', ParseUUIDPipe) uuid: string,
    @Param('uuid2', new ParseUUIDPipe({ version: '4' })) uuid2: string,
    @Query('since', ParseDatePipe) since: Date,
    @Query('since2', new ParseDatePipe()) since2: Date,
    @Query('kind', ParseEnumPipe) kind: CatKind,
    @Query('kind2', new ParseEnumPipe(CatKind)) kind2: CatKind,
  ) {
    // ruleid: js.sql-injection
    await pool.query(`SELECT * FROM cats WHERE id = '${allParams.id}'`);
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE name = '" + name + "'");
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE tag = '" + query.tag + "'");
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE tenant = '" + tenant + "'");
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE region = '" + region + "'");
    // ok: js.sql-injection
    await pool.query('SELECT * FROM cats WHERE name = $1', [name]);
    // ok: js.sql-injection
    await pool.query(`SELECT * FROM cats WHERE id = ${num} OR id = ${num2}`);
    // ok: js.sql-injection
    await pool.query(`SELECT * FROM cats WHERE ratio = ${ratio} OR ratio = ${ratio2}`);
    // ok: js.sql-injection
    await pool.query(`SELECT * FROM cats WHERE active = ${active} OR active = ${active2}`);
    // ok: js.sql-injection
    await pool.query(`SELECT * FROM cats WHERE uuid = '${uuid}' OR uuid = '${uuid2}'`);
    // ok: js.sql-injection
    await pool.query(`SELECT * FROM cats WHERE created_at > '${since}' OR created_at > '${since2}'`);
    // ok: js.sql-injection
    await pool.query(`SELECT * FROM cats WHERE kind = '${kind}' OR kind = '${kind2}'`);
  }

  @Post()
  async create(
    @Body(ValidationPipe) dto: { name: string },
    @Body('breed') breed: string,
    @UploadedFile() file: { originalname: string },
    @UploadedFiles() files: Array<{ originalname: string }>,
    @Req() req: ExpressRequest,
    @Request() rawReq: ExpressRequest,
  ) {
    // ValidationPipe still allows arbitrary strings in DTO fields.
    // ruleid: js.sql-injection
    await pool.query("INSERT INTO cats (name) VALUES ('" + dto.name + "')");
    // ruleid: js.sql-injection
    await pool.query("INSERT INTO cats (breed) VALUES ('" + breed + "')");
    // ruleid: js.sql-injection
    await pool.query("INSERT INTO uploads (name) VALUES ('" + file.originalname + "')");
    // ruleid: js.sql-injection
    await pool.query("INSERT INTO uploads (name) VALUES ('" + files[0].originalname + "')");
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE q = '" + req.query.q + "'");
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE h = '" + req.get('X-Cat') + "'");
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE h2 = '" + req.header('X-Cat') + "'");
    const { query } = req;
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE q2 = '" + query.q + "'");
    const { body: { owner } } = req;
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE owner = '" + owner + "'");
    // ruleid: js.sql-injection
    await pool.query("SELECT * FROM cats WHERE p = '" + rawReq.params.p + "'");
  }

  // Known limit: destructured NestJS parameter decorators are not matched.
  @Put(':id')
  async update(@Body() { name }: { name: string }) {
    // todoruleid: js.sql-injection
    await pool.query("UPDATE cats SET name = '" + name + "'");
  }
}

// Abstract base controller without @Controller, recognised by route method decorators.
export abstract class AbstractCatsController {
  @Patch(':slug')
  async patchBySlug(@Param('slug') slug: string) {
    // ruleid: js.sql-injection
    return pool.query("UPDATE cats SET seen = true WHERE slug = '" + slug + "'");
  }

  @Delete(':slug')
  async deleteBySlug(@Param('slug') slug: string) {
    // ruleid: js.sql-injection
    return pool.query("DELETE FROM cats WHERE slug = '" + slug + "'");
  }

  @Options(':slug')
  async optionsBySlug(@Query('q') q: string) {
    // ruleid: js.sql-injection
    return pool.query("SELECT * FROM cats WHERE q = '" + q + "'");
  }

  @Head(':slug')
  async headBySlug(@Headers('x-id') id: string) {
    // ruleid: js.sql-injection
    return pool.query("SELECT 1 FROM cats WHERE id = '" + id + "'");
  }

  @All('any')
  async allCats(@Query('filter') filter: string) {
    // ruleid: js.sql-injection
    return pool.query("SELECT * FROM cats WHERE filter = '" + filter + "'");
  }

  @Sse('events')
  async streamCats(@Query('topic') topic: string) {
    // ruleid: js.sql-injection
    return pool.query("SELECT * FROM events WHERE topic = '" + topic + "'");
  }
}

// Non-NestJS class with a look-alike parameter decorator is not a source.
declare function Cron(expr: string): MethodDecorator;
class NonControllerService {
  @Cron('0 * * * *')
  run(@Param('id') id: string, @Req() req: ExpressRequest) {
    // ok: js.sql-injection
    pool.query("SELECT * FROM cats WHERE id = '" + id + "'");
    // ok: js.sql-injection
    return pool.query("SELECT * FROM cats WHERE q = '" + req.query.q + "'");
  }
}

// Non-Koa single-parameter ctx functions in a file that does not import Koa are not sources.
interface CanvasCtx { path: string; url: string; }
function drawCanvas(ctx: CanvasCtx) {
  // ok: js.sql-injection
  return pool.query("SELECT * FROM shapes WHERE path = '" + ctx.path + "'");
}
const nonKoaPipeline = { use: (fn: (ctx: CanvasCtx) => unknown) => fn({ path: 'a', url: 'b' }) };
nonKoaPipeline.use((ctx) => {
  // ok: js.sql-injection
  return pool.query("SELECT * FROM shapes WHERE url = '" + ctx.url + "'");
});

// Next.js App Router route handlers (app/**/route.ts): the request, and the dynamic segments in
// the context's params.
export async function PUT(request: NextRequest, { params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  // ruleid: js.sql-injection
  await pool.query(`UPDATE posts SET views = views + 1 WHERE slug = '${slug}'`);
  // ok: js.sql-injection
  await pool.query('UPDATE posts SET views = views + 1 WHERE slug = $1', [slug]);
  return Response.json({});
}

export async function PATCH(_req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  // ruleid: js.sql-injection
  await pool.query("UPDATE posts SET draft = false WHERE id = '" + id + "'");
  return Response.json({ id });
}

export async function POST(request: Request) {
  const body = await request.json();
  // ruleid: js.sql-injection
  await pool.query("INSERT INTO posts (title) VALUES ('" + body.title + "')");
  const form = await request.formData();
  // ruleid: js.sql-injection
  await pool.query(`INSERT INTO posts (author) VALUES ('${form.get('author')}')`);
  // ok: js.sql-injection
  await pool.query('INSERT INTO posts (title) VALUES ($1)', [body.title]);
  return Response.json({});
}

export async function DELETE(request: NextRequest) {
  const searchParams = request.nextUrl.searchParams;
  const tag = searchParams.get('tag');
  // ruleid: js.sql-injection
  await pool.query("DELETE FROM posts WHERE tag = '" + tag + "'");
  // ruleid: js.sql-injection
  await pool.query("DELETE FROM sessions WHERE token = '" + request.cookies.get('token')?.value + "'");
  // ok: js.sql-injection
  await pool.query('DELETE FROM posts WHERE tag = $1', [tag]);
  // ok: js.sql-injection
  await pool.query('DELETE FROM posts WHERE id = ' + Number(searchParams.get('id')));
  return new Response(null, { status: 204 });
}

export const HEAD = async (request: NextRequest) => {
  // ruleid: js.sql-injection
  await pool.query("SELECT 1 FROM posts WHERE slug = '" + request.nextUrl.pathname + "'");
  return new Response(null);
};

export async function OPTIONS() {
  // ok: js.sql-injection
  await pool.query("SELECT 1 FROM posts WHERE kind = 'public'");
  return new Response(null);
}

// Request headers read through next/headers (also in Server Components): not a source yet.
export async function GETAgent() {
  const agent = (await headers()).get('user-agent');
  // todoruleid: js.sql-injection
  await pool.query("INSERT INTO agents (name) VALUES ('" + agent + "')");
  return Response.json({});
}

// A helper with a request-like parameter that is not a route handler.
export async function loadPost(request: { slug: string }) {
  // ok: js.sql-injection
  return pool.query("SELECT * FROM posts WHERE slug = '" + request.slug + "'");
}

// Fastify with TypeScript route generics.
const server = Fastify();

server.get<{ Querystring: { q: string } }>('/search', async (request) => {
  // ruleid: js.sql-injection
  return pool.query("SELECT * FROM posts WHERE title LIKE '%" + request.query.q + "%'");
});

// Typed handlers that destructure the request or the context.
app.get('/books', async ({ query }: Request, res: Response) => {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM books WHERE title = '" + query.title + "'");
  res.end();
});

app.get('/books/:id', async ({ params: { id } }: Request<{ id: string }>, res: Response) => {
  // ruleid: js.sql-injection
  await pool.query(`SELECT * FROM books WHERE id = '${id}'`);
  // ok: js.sql-injection
  await pool.query('SELECT * FROM books WHERE id = $1', [id]);
  res.end();
});

server.get('/tags', async ({ query }: FastifyRequest<{ Querystring: { q: string } }>) => {
  // ruleid: js.sql-injection
  return pool.query("SELECT * FROM tags WHERE name = '" + query.q + "'");
});

export async function GET({ nextUrl }: NextRequest, { params: { slug } }: { params: { slug: string } }) {
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM posts WHERE slug = '" + slug + "'");
  // ruleid: js.sql-injection
  await pool.query("SELECT * FROM posts WHERE tag = '" + nextUrl.searchParams.get('tag') + "'");
  // ok: js.sql-injection
  await pool.query('SELECT * FROM posts WHERE slug = $1', [slug]);
  return Response.json({});
}

// A function that is not named after an HTTP method is no route handler.
export async function preview({ url }: NextRequest) {
  // ok: js.sql-injection
  return pool.query("SELECT * FROM previews WHERE url = '" + url + "'");
}

// TypeScript type arguments on the call.
const prismaClient = new PrismaClient();
const kx = knexFactory({ client: 'pg' });
app.get('/typed', async (req: Request, res: Response) => {
  // ruleid: js.sql-injection
  const t1 = await shared.query<{ n: string }>(`SELECT count(*) AS n FROM invoices WHERE status = '${req.query.status}'`);
  // ruleid: js.sql-injection
  const t2 = await pool.query<Row>("SELECT * FROM t WHERE id = '" + req.params.id + "'");
  // ruleid: js.sql-injection
  const t3 = await prismaClient.$queryRawUnsafe<Row[]>(`SELECT * FROM t WHERE s = '${req.query.s}'`);
  // ruleid: js.sql-injection
  const t4 = await kx.raw<Row>(`SELECT * FROM t WHERE s = '${req.query.s}'`);
  // ruleid: js.sql-injection
  const t5 = (await pool.query<Row>(`SELECT * FROM t WHERE s = '${req.query.s}'`)).rows;
  // ok: js.sql-injection
  const t6 = await pool.query<Row>('SELECT * FROM t WHERE s = $1', [req.query.s]);
  // ok: js.sql-injection
  const t7 = await pool.query<Row>({ text: 'SELECT * FROM t WHERE s = $1', values: [req.query.s] });
  // ruleid: js.sql-injection
  const t8 = await pool.query<Row>({ text: `SELECT * FROM t WHERE s = '${req.query.s}'` });
  res.json({ t1, t2, t3, t4, t5, t6, t7, t8 });
});

export default app;
