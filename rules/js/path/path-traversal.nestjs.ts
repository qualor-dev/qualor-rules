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
  Res,
  UploadedFile,
  ValidationPipe,
} from '@nestjs/common';
import type { Request as ExpressRequest, Response as ExpressResponse } from 'express';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

declare function Cookies(name?: string): ParameterDecorator;
const ROOT = '/srv/data';

@Controller('files')
export class FilesController {
  @Get(':name')
  async download(
    @Param('name') name: string,
    @Param('id', ParseIntPipe) id: number,
    @Param('uuid', new ParseUUIDPipe()) uuid: string,
    @Query('folder') folder: string,
    @Headers('x-dir') dir: string,
    @Cookies('theme') theme: string,
    @Res() res: ExpressResponse,
  ) {
    // ruleid: js.path-traversal
    await readFile(path.join(ROOT, name));
    // ruleid: js.path-traversal
    await readFile(path.join(ROOT, folder, 'index.txt'));
    // ruleid: js.path-traversal
    await readFile(path.join(ROOT, dir, 'a.txt'));
    // ruleid: js.path-traversal
    await readFile(path.join(ROOT, theme + '.css'));
    // ruleid: js.path-traversal
    res.sendFile(path.join(ROOT, name));
    // Safe: root option, path.basename, scalar Parse*Pipe parameters.
    // ok: js.path-traversal
    res.sendFile(name, { root: ROOT });
    // ok: js.path-traversal
    await readFile(path.join(ROOT, path.basename(name)));
    // ok: js.path-traversal
    await readFile(path.join(ROOT, `${id}-${uuid}.json`));
  }

  @Post('save')
  async save(
    @Body(ValidationPipe) dto: { filename: string },
    @UploadedFile() file: { originalname: string },
    @Req() req: ExpressRequest,
  ) {
    // ruleid: js.path-traversal
    await writeFile(path.join(ROOT, dto.filename), 'ok');
    // ruleid: js.path-traversal
    await writeFile(path.join(ROOT, file.originalname), 'ok');
    // ruleid: js.path-traversal
    await readFile(path.join(ROOT, String(req.query.p)));
    // ok: js.path-traversal
    await writeFile(path.join(ROOT, path.basename(file.originalname)), 'ok');
  }
}

class NonControllerFiles {
  load(@Param('name') name: string) {
    // ok: js.path-traversal
    return readFile(path.join(ROOT, name));
  }
}
