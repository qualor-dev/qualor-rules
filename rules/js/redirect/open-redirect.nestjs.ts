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
  Redirect,
  Req,
  Res,
  Response,
  ValidationPipe,
} from '@nestjs/common';

declare function Cookies(key?: string): ParameterDecorator;
interface LoginDto {
  next: string;
  host: string;
}

const ROUTES: Record<string, string> = {
  home: '/dashboard',
  billing: '/settings/billing',
};

@Controller('auth')
export class AuthRedirectController {
  // @Redirect() controller methods override the redirect target by returning `{ url }`.
  @Get('go')
  @Redirect('https://app.example.com', 302)
  go(@Query('next') next: string) {
    // ruleid: js.open-redirect
    return { url: next };
  }

  @Post('continue')
  @Redirect()
  continueAfterLogin(@Body(ValidationPipe) dto: LoginDto) {
    // ruleid: js.open-redirect
    return { url: dto.next, statusCode: 303 };
  }

  @Get('host')
  @Redirect()
  byHost(@Query('host') host: string) {
    // ruleid: js.open-redirect
    return { url: `https://${host}/home` };
  }

  // @Res() / @Response() Express and Fastify redirect and Location header sinks.
  @Get('res-redirect')
  resRedirect(@Query('next') next: string, @Res() res: any) {
    // ruleid: js.open-redirect
    res.redirect(next);
  }

  @Get('res-status')
  resStatus(@Param('target') target: string, @Response() res: any) {
    // ruleid: js.open-redirect
    res.redirect(302, target);
  }

  @Get('res-headers')
  resHeaders(
    @Headers('x-next') next: string,
    @Cookies('return_to') ret: string,
    @Req() req: any,
    @Res() res: any,
  ) {
    // ruleid: js.open-redirect
    res.header('Location', next);
    // ruleid: js.open-redirect
    res.setHeader('Location', ret);
    // ruleid: js.open-redirect
    res.set({ Location: req.query.url });
  }

  @Get('fastify-redirect')
  fastifyRedirect(@Query('to') to: string, @Res() reply: any) {
    // ruleid: js.open-redirect
    reply.code(302).redirect(to);
  }

  // Safe cases: non-@Redirect JSON response with { url }, fixed path/origin, allow-list,
  // encodeURIComponent, and scalar Parse*Pipe parameters.
  @Get('json-url')
  jsonUrl(@Query('next') next: string) {
    // Not a @Redirect() route: returning `{ url }` sends JSON, not a redirect.
    // ok: js.open-redirect
    return { url: next };
  }

  @Get('safe-redirect/:id')
  @Redirect()
  safeRedirect(
    @Param('id', ParseUUIDPipe) id: string,
    @Query('page', new ParseIntPipe()) page: number,
    @Query('slug') slug: string,
    @Query('key') key: string,
  ) {
    if (key) {
      // ok: js.open-redirect
      return { url: ROUTES[key] ?? '/dashboard' };
    }
    if (slug) {
      // ok: js.open-redirect
      return { url: '/articles/' + slug };
    }
    // ok: js.open-redirect
    return { url: id + '?p=' + page };
  }

  @Get('safe-res')
  safeRes(@Query('slug') slug: string, @Query('key') key: string, @Res() res: any) {
    // ok: js.open-redirect
    res.redirect('/users/' + slug);
    // ok: js.open-redirect
    res.redirect('https://app.example.com/users/' + slug);
    // ok: js.open-redirect
    res.redirect(encodeURIComponent(slug));
    // ok: js.open-redirect
    res.redirect(ROUTES[key] ?? '/');
    const ctx = { redirect: (_u: string) => {} };
    // Local ctx variable inside a @Res() handler is not a Koa redirect sink.
    // ok: js.open-redirect
    ctx.redirect(slug);
  }

  // 1-parameter callbacks naming their item `res` or `response` are not HTTP response sinks.
  @Get('safe-callbacks')
  safeCallbacks(@Query('next') next: string) {
    const items = [{ location: (_u: string) => '' }];
    const list = [{ redirect: (_u: string) => {} }];
    // ok: js.open-redirect
    const mapped = items.map((res) => res.location(next));
    list.forEach((response) => {
      // ok: js.open-redirect
      response.redirect(next);
    });
    return mapped;
  }

  // Known limit: a route with a fixed leading path prefix still treats req.url as request data.
  @Get('media/:id')
  mediaRedirect(@Req() req: any, @Res() res: any) {
    const cleanPath = req.url.split('?', 2)[0];
    // todook: js.open-redirect
    res.redirect(cleanPath);
  }

  // Known limit: synchronous helper methods on an injected service propagate taint into @Redirect().
  constructor(private readonly helperService: { buildMobileRedirect: (u: string) => string }) {}

  @Get('mobile-callback')
  @Redirect()
  mobileCallback(@Req() req: any) {
    // todook: js.open-redirect
    return { url: this.helperService.buildMobileRedirect(req.url) };
  }
}
