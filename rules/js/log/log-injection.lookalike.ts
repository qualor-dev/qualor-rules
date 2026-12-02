// Standalone file with NO winston, pino, fastify, or @nestjs/common imports.
// Local look-alike classes/helpers named Logger, createLogger, or pino must stay quiet.
class Logger {
  constructor(private readonly tag: string) {}
  log(_msg: string) {}
  warn(_msg: string) {}
  error(_msg: string) {}
}

function createLogger() {
  return {
    info(_msg: string) {},
    warn(_msg: string) {},
    log(_lvl: string, _msg: string) {},
  };
}

function pino() {
  return {
    info(_msg: string) {},
    error(_msg: string) {},
  };
}

class CustomService {
  private readonly logger = new Logger('CustomService');

  handle(req: { query: { name: string } }, res: { end: () => void }) {
    const name = req.query.name;
    const localW = createLogger();
    const localP = pino();

    // ok: js.log-injection
    this.logger.log(`Local logger ${name}`);
    // ok: js.log-injection
    localW.info(`Local createLogger ${name}`);
    // ok: js.log-injection
    localW.log('info', `Local createLogger log ${name}`);
    // ok: js.log-injection
    localP.info(`Local pino ${name}`);
    // ok: js.log-injection
    Math.log(name as unknown as number);

    // Built-in console.* still fires without any logger library import.
    // ruleid: js.log-injection
    console.log(`Console in lookalike file ${name}`);
    res.end();
  }
}

export { CustomService };
