import {
  Body,
  Controller,
  Get,
  Headers,
  Param,
  ParseBoolPipe,
  ParseIntPipe,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
  UploadedFile,
  ValidationPipe,
} from '@nestjs/common';
import type { Request as ExpressRequest } from 'express';
import { exec, execFile, spawn } from 'node:child_process';

declare function Cookies(name?: string): ParameterDecorator;

@Controller('ops')
export class OpsController {
  @Get('logs/:service')
  getLogs(
    @Param('service') service: string,
    @Param('lines', ParseIntPipe) lines: number,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Query('filter') filter: string,
    @Query('verbose', ParseBoolPipe) verbose: boolean,
    @Headers('x-unit') unit: string,
    @Cookies('env') envName: string,
  ) {
    // ruleid: js.command-injection
    exec(`journalctl -u ${service}`);
    // ruleid: js.command-injection
    exec('grep ' + filter + ' /var/log/app.log');
    // ruleid: js.command-injection
    exec('systemctl status ' + unit);
    // ruleid: js.command-injection
    exec('env-check ' + envName);
    // Safe: argument array without shell, and scalar Parse*Pipe parameters.
    // ok: js.command-injection
    execFile('journalctl', ['-u', service]);
    // ok: js.command-injection
    exec(`journalctl -n ${lines} --unit=${id} --verbose=${verbose}`);
  }

  @Post('run')
  runJob(
    @Body(ValidationPipe) dto: { target: string },
    @UploadedFile() file: { originalname: string },
    @Req() req: ExpressRequest,
  ) {
    // ruleid: js.command-injection
    exec('convert ' + dto.target + ' out.png');
    // ruleid: js.command-injection
    exec('file ' + file.originalname);
    // ruleid: js.command-injection
    exec('ping -c 1 ' + req.query.host);
    // ok: js.command-injection
    spawn('convert', [dto.target, 'out.png']);
  }
}

class NonControllerRunner {
  run(@Param('cmd') cmd: string) {
    // ok: js.command-injection
    exec('echo ' + cmd);
  }
}
