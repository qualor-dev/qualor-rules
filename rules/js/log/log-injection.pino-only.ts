// File importing ONLY 'pino' (NO 'fastify'): `$PAPP.log.*` on arbitrary objects or handlers must
// stay quiet while genuine `pino()` loggers still fire.
import pino from 'pino';

const logger = pino();

export function handler(
  req: {
    query: { q: string };
    log: { info: (m: string) => void; child: (o: object) => { info: (m: string) => void } };
  },
  reply: { send: (s: string) => void },
) {
  const q = req.query.q;
  // Without 'fastify' imported, req.log (direct, child, aliased, destructured) is not Fastify's logger.
  // ok: js.log-injection
  req.log.info(`Non-fastify req.log ${q}`);
  // ok: js.log-injection
  req.log.child({ k: 1 }).info(`Non-fastify req.log inline child ${q}`);
  const rc = req.log.child({ k: 1 });
  // ok: js.log-injection
  rc.info(`Non-fastify req.log child ${q}`);
  const rl = req.log;
  // ok: js.log-injection
  rl.info(`Non-fastify req.log alias ${q}`);
  const { log: rld } = req;
  // ok: js.log-injection
  rld.info(`Non-fastify req.log destructured ${q}`);

  const helper = (svc: { log: { info: (m: string) => void } }, _cfg: object) => {
    // ok: js.log-injection
    svc.log.info(`Helper svc.log ${q}`);
  };
  helper({ log: { info: () => {} } }, {});

  // Genuine pino logger still fires!
  // ruleid: js.log-injection
  logger.info(`Genuine pino ${q}`);
  // ok: js.log-injection
  logger.info({ q }, 'Genuine pino structured');

  reply.send('ok');
}
