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
import vm from 'node:vm';

declare function Cookies(key?: string): ParameterDecorator;
interface FormulaDto {
  expr: string;
  script: string;
}

const PRESETS: Record<string, string> = {
  double: 'x * 2',
  square: 'x * x',
};

@Controller('calc')
export class CalcController {
  @Get('eval')
  runEval(@Query('expr') expr: string) {
    // ruleid: js.code-injection
    return eval(expr);
  }

  @Get('fn/:body')
  runFn(@Param('body') body: string) {
    // ruleid: js.code-injection
    const fn = new Function('x', body);
    return fn(1);
  }

  @Post('formula')
  runFormula(@Body(ValidationPipe) dto: FormulaDto) {
    // ruleid: js.code-injection
    const a = vm.runInNewContext(dto.expr, { x: 2 });
    // ruleid: js.code-injection
    const b = new vm.Script(dto.script).runInNewContext({});
    return { a, b };
  }

  @Get('headers')
  fromHeaders(@Headers('x-expr') expr: string, @Cookies('code') code: string) {
    // ruleid: js.code-injection
    const a = (0, eval)(expr);
    // ruleid: js.code-injection
    const b = Function(code)();
    return { a, b };
  }

  @Post('req')
  fromReq(@Req() req: any, @Request() rawReq: any) {
    // ruleid: js.code-injection
    const a = eval(req.query.expr);
    // ruleid: js.code-injection
    const b = vm.runInThisContext(rawReq.body.code);
    return { a, b };
  }

  @Get('safe/:id')
  safe(
    @Param('id', ParseIntPipe) id: number,
    @Query('uuid', new ParseUUIDPipe()) uuid: string,
    @Query('preset') preset: string,
    @Query('val') val: string,
  ) {
    // ok: js.code-injection
    const a = eval(String(id));
    // ok: js.code-injection
    const b = new Function(`return "${uuid}"`)();
    // ok: js.code-injection
    const c = vm.runInNewContext(PRESETS[preset] ?? PRESETS.double, { x: Number(val) });
    // ok: js.code-injection
    const d = vm.runInNewContext('x + 1', { x: val });
    // ok: js.code-injection
    const e = JSON.parse(val);
    // Node.js throws a TypeError for a non-function callback to setTimeout/setInterval.
    // ok: js.code-injection
    setTimeout(val, 10);
    return { a, b, c, d, e };
  }
}
