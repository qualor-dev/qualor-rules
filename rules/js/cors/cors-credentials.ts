import fastifyCors from '@fastify/cors';
import koaCors from '@koa/cors';
import { NestFactory } from '@nestjs/core';

declare class AppModule {}

const ALLOWED = new Set(['https://app.example.com']);

// --- @fastify/cors ---

export async function unsafeFastifyCors(fastify: any) {
  // Omitted origin defaults to '*'.
  // ruleid: js.cors-credentials
  await fastify.register(fastifyCors, { credentials: true });

  // Explicit wildcard or origin: true.
  // ruleid: js.cors-credentials
  await fastify.register(fastifyCors, { origin: '*', credentials: true });
  // ruleid: js.cors-credentials
  await fastify.register(fastifyCors, { origin: true, credentials: true });

  // Unconditional callback (callback and Promise/return forms).
  // ruleid: js.cors-credentials
  await fastify.register(fastifyCors, {
    origin: (_origin: string, cb: (err: Error | null, allow: boolean) => void) => cb(null, true),
    credentials: true,
  });
  // ruleid: js.cors-credentials
  await fastify.register(fastifyCors, {
    origin: async (_origin: string) => true,
    credentials: true,
  });
  // ruleid: js.cors-credentials
  await fastify.register(fastifyCors, {
    origin: (origin: string) => origin,
    credentials: true,
  });
  // ruleid: js.cors-credentials
  await fastify.register(fastifyCors, {
    origin: (_origin: string) => '*',
    credentials: true,
  });

  // Options object in a local variable.
  // ruleid: js.cors-credentials
  const fastifyOpts = { origin: '*', credentials: true };
  await fastify.register(fastifyCors, fastifyOpts);
}

export async function safeFastifyCors(fastify: any) {
  // ok: js.cors-credentials
  await fastify.register(fastifyCors);
  // ok: js.cors-credentials
  await fastify.register(fastifyCors, { origin: '*' });
  // ok: js.cors-credentials
  await fastify.register(fastifyCors, { origin: 'https://app.example.com', credentials: true });
  // ok: js.cors-credentials
  await fastify.register(fastifyCors, { origin: ['https://app.example.com'], credentials: true });
  await fastify.register(fastifyCors, {
    // ok: js.cors-credentials
    origin: (origin: string, cb: (err: Error | null, allow: boolean) => void) => {
      cb(null, ALLOWED.has(origin));
    },
    credentials: true,
  });
}

// --- @koa/cors ---

export function unsafeKoaCors(app: any) {
  // Omitted origin auto-reflects the request Origin header (or defaults to '*').
  // ruleid: js.cors-credentials
  app.use(koaCors({ credentials: true }));
  // ruleid: js.cors-credentials
  app.use(koaCors({ origin: '*', credentials: true }));
  // ruleid: js.cors-credentials
  app.use(koaCors({ origin: (ctx: any) => ctx.get('Origin'), credentials: true }));
  // ruleid: js.cors-credentials
  app.use(koaCors({ origin: (ctx: any) => ctx.headers.origin, credentials: true }));
  // ruleid: js.cors-credentials
  app.use(koaCors({ origin: (ctx: any) => ctx.header.origin, credentials: true }));
  // ruleid: js.cors-credentials
  app.use(koaCors({ origin: (ctx: any) => ctx.request.header.origin, credentials: true }));
  // ruleid: js.cors-credentials
  app.use(koaCors({ origin: (ctx: any) => ctx.request.headers.origin, credentials: true }));
  // ruleid: js.cors-credentials
  const koaOpts = { origin: true, credentials: true };
  app.use(koaCors(koaOpts));
}

export function safeKoaCors(app: any) {
  // ok: js.cors-credentials
  app.use(koaCors());
  // ok: js.cors-credentials
  app.use(koaCors({ origin: 'https://app.example.com', credentials: true }));
  app.use(
    // ok: js.cors-credentials
    koaCors({
      origin: (ctx: any) => {
        const o = ctx.get('Origin');
        return ALLOWED.has(o) ? o : '';
      },
      credentials: true,
    }),
  );
}

export function unsafeKoaManual(ctx: any) {
  ctx.set('Access-Control-Allow-Origin', ctx.get('origin'));
  // ruleid: js.cors-credentials
  ctx.set('Access-Control-Allow-Credentials', 'true');
}

export function safeKoaManual(ctx: any) {
  const origin = ctx.get('origin');
  if (ALLOWED.has(origin)) {
    ctx.set('Access-Control-Allow-Origin', origin);
    // ok: js.cors-credentials
    ctx.set('Access-Control-Allow-Credentials', 'true');
  }
}

// --- NestJS ---

export async function unsafeNestCors() {
  const app = await NestFactory.create(AppModule);
  // Omitted origin defaults to '*'.
  // ruleid: js.cors-credentials
  app.enableCors({ credentials: true });
  // ruleid: js.cors-credentials
  app.enableCors({ origin: '*', credentials: true });
  // ruleid: js.cors-credentials
  app.enableCors({ origin: true, credentials: true });
  // ruleid: js.cors-credentials
  app.enableCors({
    origin: (_o: string, cb: (e: Error | null, ok: boolean) => void) => cb(null, true),
    credentials: true,
  });

  // ruleid: js.cors-credentials
  const nestOpts = { origin: true, credentials: true };
  app.enableCors(nestOpts);

  await NestFactory.create(AppModule, {
    // ruleid: js.cors-credentials
    cors: { credentials: true },
  });
  await NestFactory.create(AppModule, {
    // ruleid: js.cors-credentials
    cors: { origin: true, credentials: true },
  });
  await NestFactory.create(AppModule, {
    // ruleid: js.cors-credentials
    cors: { origin: '*', credentials: true },
  });
  await NestFactory.create<any>(AppModule, {
    // ruleid: js.cors-credentials
    cors: { origin: true, credentials: true },
  });
}

export async function safeNestCors() {
  const app = await NestFactory.create(AppModule);
  // ok: js.cors-credentials
  app.enableCors();
  // ok: js.cors-credentials
  app.enableCors({ origin: '*' });
  // ok: js.cors-credentials
  app.enableCors({ origin: 'https://app.example.com', credentials: true });
  // ok: js.cors-credentials
  app.enableCors({ origin: ['https://app.example.com'], credentials: true });
  // ok: js.cors-credentials
  await NestFactory.create(AppModule, { cors: true });
  await NestFactory.create(AppModule, {
    // ok: js.cors-credentials
    cors: { origin: 'https://app.example.com', credentials: true },
  });
  await NestFactory.create(AppModule, {
    // ok: js.cors-credentials
    cors: { origin: '*', credentials: false },
  });
}
