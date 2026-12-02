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

declare function Cookies(key?: string): ParameterDecorator;
enum Section {
  Ui = 'ui',
  Mail = 'mail',
}
interface SettingDto {
  section: string;
  key: string;
  value: unknown;
}

const settings: Record<string, any> = {};
const counters: Record<string, any> = {};
const ALLOWED_SECTIONS = ['ui', 'mail'] as const;

@Controller('settings')
export class SettingsController {
  @Post()
  update(@Body(ValidationPipe) dto: SettingDto) {
    // ruleid: js.prototype-pollution
    settings[dto.section][dto.key] = dto.value;
    return settings;
  }

  @Post(':section/:key')
  updateParam(@Param('section') section: string, @Param('key') key: string, @Body('value') value: unknown) {
    // ruleid: js.prototype-pollution
    settings[section][key] = value;
    return settings;
  }

  @Get('count')
  count(@Query('bucket') bucket: string) {
    // ruleid: js.prototype-pollution
    counters[bucket].total = (counters[bucket].total || 0) + 1;
    return counters;
  }

  @Post('header')
  fromHeader(@Headers('x-section') section: string, @Cookies('group') group: string) {
    // ruleid: js.prototype-pollution
    settings[section].enabled = true;
    // ruleid: js.prototype-pollution
    counters[group].hits++;
    return { ok: true };
  }

  @Post('req')
  fromReq(@Req() req: any, @Request() rawReq: any) {
    // ruleid: js.prototype-pollution
    settings[req.body.section][req.body.key] = req.body.value;
    // ruleid: js.prototype-pollution
    counters[rawReq.query.bucket].total = 1;
    return { ok: true };
  }

  @Post('safe/:slot')
  safe(
    @Param('slot', ParseIntPipe) slot: number,
    @Query('section', new ParseEnumPipe(Section)) section: Section,
    @Body('key') key: string,
    @Body('value') value: unknown,
    @Query('raw') raw: string,
  ) {
    // ok: js.prototype-pollution
    counters[slot].total = 1;
    // ok: js.prototype-pollution
    settings[section][key] = value;
    const store: Record<string, any> = Object.create(null);
    // ok: js.prototype-pollution
    store[raw][key] = value;
    if (ALLOWED_SECTIONS.includes(raw as any)) {
      // ok: js.prototype-pollution
      settings[raw][key] = value;
    }
    return { ok: true };
  }
}
