const express = require('express');
const fastifyFactory = require('fastify');
const http = require('node:http');
const winston = require('winston');
const { createLogger } = require('winston');
const { createLogger: makeWinston } = require('winston');
const pino = require('pino');
const { pino: makePino } = require('pino');
const { Logger } = require('@nestjs/common');
const { Logger: NestCjsLogger } = require('@nestjs/common');

const app = express();
const fastify = fastifyFactory({ logger: true });

const logger1 = winston.createLogger({});
const logger2 = createLogger({});
const logger3 = makeWinston({});
const pLogger1 = pino();
const pLogger2 = makePino();
const pChildCjs = pLogger1.child({ mod: 'cjs' });

app.get('/cjs', (req, res) => {
  const user = req.query.user;
  const nestLocal1 = new Logger('CjsNest');
  const nestLocal2 = new NestCjsLogger('CjsNestAlias');

  // ruleid: js.log-injection
  console.log('CJS user:', user);
  // ruleid: js.log-injection
  winston.info(`Default winston ${user}`);
  // ruleid: js.log-injection
  logger1.warn(`Winston1 ${user}`);
  // ruleid: js.log-injection
  logger2.error(`Winston2 ${user}`);
  // ruleid: js.log-injection
  logger3.debug(`Winston3 ${user}`);
  // ruleid: js.log-injection
  pLogger1.info(`Pino1 ${user}`);
  // ruleid: js.log-injection
  pLogger2.warn(`Pino2 ${user}`);
  // ruleid: js.log-injection
  pChildCjs.error(`PinoChildCjs ${user}`);
  // ruleid: js.log-injection
  pino().info(`PinoInlineCjs ${user}`);
  // ruleid: js.log-injection
  Logger.log(`NestStaticCjs ${user}`);
  // ruleid: js.log-injection
  NestCjsLogger.warn(`NestStaticAliasCjs ${user}`);
  // ruleid: js.log-injection
  nestLocal1.info ? null : nestLocal1.error(`NestLocal1 ${user}`);
  // ruleid: js.log-injection
  nestLocal2.warn(`NestLocal2 ${user}`);

  // ok: js.log-injection
  logger2.info('CJS structured', { user });
  // ok: js.log-injection
  pLogger1.info({ user }, 'CJS pino structured');
  // ok: js.log-injection
  pLogger2.info({ user }, 'CJS named pino structured');
  // ok: js.log-injection
  console.log(user.replace(/[\r\n]+/g, ' '));

  res.end();
});

fastify.get('/cjs-fastify', async (request, reply) => {
  const q = request.query.q;
  // ruleid: js.log-injection
  fastify.log.info(`Fastify CJS ${q}`);
  // ruleid: js.log-injection
  request.log.warn(`Request CJS ${q}`);
  // ok: js.log-injection
  fastify.log.info({ q }, 'Fastify CJS structured');
  // ok: js.log-injection
  request.log.info({ q }, 'Request CJS structured');
  reply.send({ ok: true });
});

http.createServer((req, res) => {
  // ruleid: js.log-injection
  winston.http(`Node http ${req.url}`);
  // ok: js.log-injection
  winston.http('Node http', { url: req.url });
  res.end();
});
