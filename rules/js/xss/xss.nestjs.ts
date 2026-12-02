import {
  Body,
  Controller,
  Get,
  Header,
  Headers,
  Param,
  ParseIntPipe,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
  Res,
  Response,
  ValidationPipe,
} from '@nestjs/common';
import escapeHtml from 'escape-html';
import he from 'he';

declare function Cookies(key?: string): ParameterDecorator;
interface CommentDto {
  bio: string;
  title: string;
}

@Controller('pages')
export class PagesController {
  // @Res() Express response sends strings as text/html by default.
  @Get('greet')
  greet(@Query('name') name: string, @Res() res: any) {
    // ruleid: js.xss
    res.send(`<h1>Hello ${name}</h1>`);
  }

  @Get('profile/:user')
  profile(@Param('user') user: string, @Response() res: any) {
    // ruleid: js.xss
    res.status(200).send(user);
  }

  @Post('bio')
  bio(@Body(ValidationPipe) dto: CommentDto, @Res() res: any) {
    // ruleid: js.xss
    res.type('text/html').send(`<p>${dto.bio}</p>`);
  }

  @Get('fastify-reply')
  fastifyReply(@Query('msg') msg: string, @Res() reply: any) {
    // ruleid: js.xss
    reply.type('text/html').send(msg);
  }

  @Get('fastify-header')
  fastifyHeader(@Query('msg') msg: string, @Res() reply: any) {
    reply.header('Content-Type', 'text/html; charset=utf-8');
    // ruleid: js.xss
    return reply.send(msg);
  }

  @Get('write-end')
  writeEnd(@Headers('x-banner') banner: string, @Cookies('note') note: string, @Res() res: any) {
    // ruleid: js.xss
    res.write(`<div>${banner}</div>`);
    res.setHeader('Content-Type', 'text/html');
    // ruleid: js.xss
    res.end(note);
  }

  // @Header('Content-Type', 'text/html') makes the controller method's return value HTML.
  @Get('raw-html')
  @Header('Content-Type', 'text/html; charset=utf-8')
  rawHtml(@Query('q') q: string) {
    // ruleid: js.xss
    return q;
  }

  @Get('svg')
  @Header('content-type', 'image/svg+xml')
  svg(@Param('label') label: string) {
    // ruleid: js.xss
    return `<svg><text>${label}</text></svg>`;
  }

  // Visibly HTML markup returned from a NestJS route handler (Express adapter defaults to text/html).
  @Get('card')
  card(@Query('title') title: string) {
    // ruleid: js.xss
    return `<h2>${title}</h2>`;
  }

  @Get('req-card')
  reqCard(@Req() req: any) {
    // ruleid: js.xss
    return '<div class="msg">' + req.query.msg + '</div>';
  }

  // Safe cases: JSON object/array/Buffer returns (even containing HTML strings),
  // plain string return without HTML Content-Type or markup, non-HTML Content-Type,
  // escaped HTML, and scalar Parse*Pipe parameters.
  @Get('json')
  json(@Query('name') name: string) {
    // ok: js.xss
    return { name };
  }

  @Get('json-html-prop')
  jsonHtmlProp(@Query('name') name: string) {
    // ok: js.xss
    return { html: `<p>${name}</p>` };
  }

  @Get('json-array-html')
  jsonArrayHtml(@Query('name') name: string) {
    // ok: js.xss
    return [`<p>${name}</p>`];
  }

  @Get('buffer-html')
  bufferHtml(@Query('name') name: string) {
    // ok: js.xss
    return Buffer.from(`<p>${name}</p>`);
  }

  @Get('json-var-html')
  jsonVarHtml(@Query('name') name: string) {
    const payload = { html: `<p>${name}</p>` };
    // ok: js.xss
    return payload;
  }

  @Get('array-var-html')
  arrayVarHtml(@Query('name') name: string) {
    const items = [`<p>${name}</p>`];
    // ok: js.xss
    return items;
  }

  @Get('buffer-var-html')
  bufferVarHtml(@Query('name') name: string) {
    const raw = Buffer.from(`<p>${name}</p>`);
    // ok: js.xss
    return raw;
  }

  @Get('header-json-var')
  @Header('Content-Type', 'text/html')
  headerJsonVar(@Query('name') name: string) {
    const payload = { name };
    // ok: js.xss
    return payload;
  }

  @Get('header-array-var')
  @Header('Content-Type', 'text/html')
  headerArrayVar(@Query('name') name: string) {
    const items = [name];
    // ok: js.xss
    return items;
  }

  @Get('header-buffer-var')
  @Header('Content-Type', 'text/html')
  headerBufferVar(@Query('name') name: string) {
    const raw = Buffer.from(name);
    // ok: js.xss
    return raw;
  }

  @Get('plain-return')
  plainReturn(@Query('name') name: string) {
    // ok: js.xss
    return name;
  }

  @Get('plain-header')
  @Header('Content-Type', 'text/plain')
  plainHeader(@Query('name') name: string) {
    // ok: js.xss
    return `<p>${name}</p>`;
  }

  @Get('safe-res/:id')
  safeRes(
    @Param('id', ParseIntPipe) id: number,
    @Query('uuid', new ParseUUIDPipe()) uuid: string,
    @Query('name') name: string,
    @Res() res: any,
  ) {
    // ok: js.xss
    res.send(`<h1>Item ${id} (${uuid})</h1>`);
    // ok: js.xss
    res.send(`<p>${escapeHtml(name)}</p>`);
    // ok: js.xss
    res.json({ name });
    // ok: js.xss
    res.send({ name });
    res.type('text/plain');
    // ok: js.xss
    res.send(`<p>${name}</p>`);
  }

  @Get('safe-fastify')
  safeFastify(@Query('name') name: string, @Res() reply: any) {
    // Fastify sends strings as text/plain unless an HTML content type is set.
    // ok: js.xss
    reply.send(name);
    // ok: js.xss
    reply.type('text/html').send(`<p>${he.escape(name)}</p>`);
  }
}
