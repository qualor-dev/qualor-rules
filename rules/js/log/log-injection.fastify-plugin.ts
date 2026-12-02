// File with named/type-only Fastify import (no default import): Fastify plugin logger still fires.
import type { FastifyInstance } from 'fastify';

export async function fastifyTypeOnlyPlugin(app: FastifyInstance) {
  app.get('/type-only', async (req) => {
    const q = String((req.query as Record<string, string>).q ?? '');
    // ruleid: js.log-injection
    app.log.info(`Type-only plugin ${q}`);
    // ok: js.log-injection
    app.log.info({ q }, 'Type-only plugin structured');
    return { done: true };
  });
}
