import { Controller, Get, Logger, Param } from '@nestjs/common';

// Unaliased `import { Logger } from '@nestjs/common'` (static, local, class field, constructor-injected).
@Controller('nest-unaliased')
export class UnaliasedLoggerController {
  private readonly logger = new Logger(UnaliasedLoggerController.name);
  private readonly other = { log: (_m: string) => {}, warn: (_m: string) => {} };

  @Get(':item')
  getItem(@Param('item') item: string) {
    // ruleid: js.log-injection
    this.logger.log(`Field log ${item}`);
    // ruleid: js.log-injection
    Logger.warn(`Static warn ${item}`);
    const local = new Logger('Local');
    // ruleid: js.log-injection
    local.error(`Local error ${item}`);
    // ruleid: js.log-injection
    new Logger('Inline').log(`Inline ${item}`);
    // ok: js.log-injection
    this.other.log(`Non-logger field ${item}`);
    // ok: js.log-injection
    this.other.warn(`Non-logger warn same method as static Logger.warn ${item}`);
    const helper = { warn: (_m: string) => {} };
    // ok: js.log-injection
    helper.warn(`Non-logger local warn ${item}`);
    // ok: js.log-injection
    this.logger.log(`Safe ${JSON.stringify(item)}`);
  }
}

@Controller('nest-ctor')
export class CtorUnaliasedLoggerController {
  private readonly assignedLogger: Logger;

  constructor(
    private readonly logger: Logger,
    injected: Logger,
  ) {
    this.assignedLogger = injected;
  }

  @Get(':tag')
  check(@Param('tag') tag: string) {
    // ruleid: js.log-injection
    this.logger.debug(`Ctor debug ${tag}`);
    // ruleid: js.log-injection
    this.assignedLogger.warn(`Ctor assigned ${tag}`);
    // ok: js.log-injection
    this.logger.debug(`Ctor safe ${tag.replace(/[\r\n]+/g, ' ')}`);
  }
}
