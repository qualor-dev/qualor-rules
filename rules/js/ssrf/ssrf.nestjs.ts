import {
  Body,
  Controller,
  Get,
  Headers,
  Param,
  ParseIntPipe,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
  ValidationPipe,
} from '@nestjs/common';
import type { Request as ExpressRequest } from 'express';
import axios from 'axios';

declare function Cookies(name?: string): ParameterDecorator;

@Controller('proxy')
export class ProxyController {
  @Get(':host')
  async fetchRemote(
    @Param('host') host: string,
    @Param('id', ParseIntPipe) id: number,
    @Param('uuid', new ParseUUIDPipe()) uuid: string,
    @Query('url') url: string,
    @Headers('x-upstream') upstream: string,
    @Cookies('endpoint') endpoint: string,
  ) {
    // ruleid: js.ssrf
    await fetch(`https://${host}/status`);
    // ruleid: js.ssrf
    await fetch(url);
    // ruleid: js.ssrf
    await axios.get(upstream);
    // ruleid: js.ssrf
    await fetch(endpoint);
    // Safe: fixed origin with separator, scalar Parse*Pipe parameters.
    // ok: js.ssrf
    await fetch(`https://api.example.com/items/${encodeURIComponent(host)}`);
    // ok: js.ssrf
    await fetch(`https://api.example.com/items/${id}/${uuid}`);
  }

  @Post('webhook')
  async triggerWebhook(
    @Body(ValidationPipe) dto: { callbackUrl: string },
    @Req() req: ExpressRequest,
  ) {
    // ruleid: js.ssrf
    await axios.post(dto.callbackUrl, { ok: true });
    // ruleid: js.ssrf
    await fetch(String(req.query.target));
    // ok: js.ssrf
    await axios.post('https://hooks.example.com/events', { target: dto.callbackUrl });
  }
}

class NonControllerProxy {
  ping(@Query('url') url: string) {
    // ok: js.ssrf
    return fetch(url);
  }
}
