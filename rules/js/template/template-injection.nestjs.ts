import {
  Body,
  Controller,
  Get,
  Headers,
  Param,
  ParseEnumPipe,
  ParseIntPipe,
  Post,
  Query,
  Req,
  Request,
  ValidationPipe,
} from '@nestjs/common';
import ejs from 'ejs';
import pug from 'pug';
import Handlebars from 'handlebars';
import nunjucks from 'nunjucks';
import _ from 'lodash';

declare function Cookies(key?: string): ParameterDecorator;
enum Theme {
  Light = 'light',
  Dark = 'dark',
}
interface RenderDto {
  template: string;
  greeting: string;
}

const TEMPLATES: Record<string, string> = {
  welcome: '<p>Welcome, <%= user %></p>',
  bye: '<p>Goodbye, <%= user %></p>',
};

@Controller('templates')
export class TemplatesController {
  @Get('preview')
  preview(@Query('tpl') tpl: string) {
    // ruleid: js.template-injection
    return ejs.render(tpl, { user: 'guest' });
  }

  @Get('card/:id')
  card(@Param('id') id: string) {
    // ruleid: js.template-injection
    const fn = pug.compile(`h1 ${id}`);
    return fn({});
  }

  @Post('render')
  render(@Body(ValidationPipe) dto: RenderDto) {
    // ruleid: js.template-injection
    const fn = Handlebars.compile(dto.template);
    // ruleid: js.template-injection
    const out = nunjucks.renderString('Hello ' + dto.greeting, {});
    return fn({}) + out;
  }

  @Get('header')
  fromHeader(@Headers('x-template') tpl: string, @Cookies('layout') layout: string) {
    // ruleid: js.template-injection
    const a = _.template(tpl)({ x: 1 });
    // ruleid: js.template-injection
    const b = nunjucks.renderString(layout, {});
    return a + b;
  }

  @Post('req-ejs')
  fromReq(@Req() req: any, @Request() rawReq: any) {
    // ruleid: js.template-injection
    const a = ejs.render('<p><%= name %></p>', req.query);
    // ruleid: js.template-injection
    const b = ejs.compile(rawReq.body.tpl)({});
    return a + b;
  }

  @Get('safe/:num')
  safe(
    @Param('num', ParseIntPipe) num: number,
    @Query('theme', new ParseEnumPipe(Theme)) theme: Theme,
    @Query('name') name: string,
    @Query('key') key: string,
  ) {
    // ok: js.template-injection
    const a = ejs.render('<p>Item ' + num + '</p>', {});
    // ok: js.template-injection
    const b = pug.render('p ' + theme);
    // ok: js.template-injection
    const c = ejs.render('<p><%= name %></p>', { name });
    // ok: js.template-injection
    const d = ejs.render(TEMPLATES[key] ?? TEMPLATES.welcome, { user: name });
    return a + b + c + d;
  }
}
