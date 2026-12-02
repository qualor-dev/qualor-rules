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
  Request,
  ValidationPipe,
} from '@nestjs/common';
import _ from 'lodash';

declare function Cookies(key?: string): ParameterDecorator;
interface SearchDto {
  pattern: string;
  value: string;
}

const ARTICLES = ['first post', 'second post'];
const ALLOWED_PATTERNS = new Set(['alpha', 'beta']);

@Controller('search')
export class SearchController {
  @Get()
  search(@Query('q') q: string) {
    // ruleid: js.regex-injection
    const re = new RegExp(q, 'i');
    return ARTICLES.filter((a) => re.test(a));
  }

  @Get('grep/:expr')
  grep(@Param('expr') expr: string) {
    // ruleid: js.regex-injection
    const re = RegExp(expr);
    return ARTICLES.filter((a) => re.test(a));
  }

  @Post('validate')
  validate(@Body(ValidationPipe) dto: SearchDto) {
    // ruleid: js.regex-injection
    return new RegExp(dto.pattern).test(dto.value);
  }

  @Get('headers')
  fromHeaders(@Headers('x-pattern') hdr: string, @Cookies('term') term: string) {
    // ruleid: js.regex-injection
    const a = new RegExp(hdr);
    // ruleid: js.regex-injection
    const b = new RegExp(term, 'g');
    return { a: a.source, b: b.source };
  }

  @Get('req')
  fromReq(@Req() req: any, @Request() rawReq: any) {
    // ruleid: js.regex-injection
    const a = new RegExp(req.query.q);
    // ruleid: js.regex-injection
    const b = RegExp(rawReq.headers['x-filter']);
    return { a: a.source, b: b.source };
  }

  @Get('safe/:id')
  safe(
    @Param('id', ParseUUIDPipe) id: string,
    @Query('page', new ParseIntPipe()) page: number,
    @Query('q') q: string,
    @Query('allowed') allowed: string,
  ) {
    // ok: js.regex-injection
    const a = new RegExp(id);
    // ok: js.regex-injection
    const b = new RegExp(String(page));
    // ok: js.regex-injection
    const c = new RegExp(_.escapeRegExp(q), 'i');
    if (!ALLOWED_PATTERNS.has(allowed)) return [];
    // ok: js.regex-injection
    const d = new RegExp(allowed);
    return { a: a.source, b: b.source, c: c.source, d: d.source };
  }
}
