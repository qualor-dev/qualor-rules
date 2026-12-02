import {
  Body,
  Controller,
  Get,
  Headers,
  Param,
  ParseBoolPipe,
  ParseDatePipe,
  ParseEnumPipe,
  ParseFloatPipe,
  ParseIntPipe,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
  Request,
  ValidationPipe,
} from '@nestjs/common';
import type { Request as ExpressRequest } from 'express';
import { MongoClient } from 'mongodb';
import PostModel from '@/models/Post';

const client = new MongoClient('mongodb://localhost:27017');
const posts = client.db('blog').collection('posts');
enum Status { Draft = 'draft', Published = 'published' }

interface FindPostDto {
  author: unknown;
  filter: Record<string, unknown>;
}

@Controller('posts')
export class PostsController {
  @Post('find')
  async findByBody(
    @Body() dto: FindPostDto,
    @Body(ValidationPipe) validated: { author: unknown },
    @Body('title') title: unknown,
    @Body('count', ParseIntPipe) count: number,
    @Query('filter') filter: unknown,
    @Query() query: { tag: unknown },
    @Query('page', new ParseIntPipe()) page: number,
    @Query('uuid', ParseUUIDPipe) uuid: string,
    @Query('flag', ParseBoolPipe) flag: boolean,
    @Query('ratio', ParseFloatPipe) ratio: number,
    @Query('since', new ParseDatePipe()) since: Date,
    @Query('status', new ParseEnumPipe(Status)) status: Status,
  ) {
    // Operator injection from @Body() and @Query() (OBJ sources).
    // ruleid: js.nosql-injection
    await posts.findOne({ author: dto.author });
    // ruleid: js.nosql-injection
    await posts.find(dto.filter).toArray();
    // ruleid: js.nosql-injection
    await PostModel.findOne({ author: validated.author });
    // ruleid: js.nosql-injection
    await posts.findOne({ title });
    // ruleid: js.nosql-injection
    await posts.findOne({ filter });
    // ruleid: js.nosql-injection
    await posts.findOne({ tag: query.tag });
    // Safe: String(), $eq, scalar Parse*Pipe transformations.
    // ok: js.nosql-injection
    await posts.findOne({ author: String(dto.author) });
    // ok: js.nosql-injection
    await posts.findOne({ author: { $eq: dto.author } });
    // ok: js.nosql-injection
    await posts.findOne({ count, page, uuid, flag, ratio, since, status });
  }

  @Get(':id')
  async findByParam(
    @Param('id') id: string,
    @Headers('x-user') user: string,
    @Param('num', ParseIntPipe) num: number,
  ) {
    // Route params and headers are strings, not nested operator objects: ok for filter values,
    // ruleid for $where server-side JavaScript.
    // ok: js.nosql-injection
    await posts.findOne({ id, user });
    // ruleid: js.nosql-injection
    await posts.find({ $where: `this.id == '${id}'` }).toArray();
    // ruleid: js.nosql-injection
    await posts.find({ $where: "this.user == '" + user + "'" }).toArray();
    // ok: js.nosql-injection
    await posts.find({ $where: 'this.num == ' + num }).toArray();
  }

  @Post('raw')
  async findByReq(@Req() req: ExpressRequest, @Request() rawReq: ExpressRequest) {
    // ruleid: js.nosql-injection
    await posts.findOne({ author: req.body.author });
    // ruleid: js.nosql-injection
    await posts.findOne({ tag: rawReq.query.tag });
    const { body } = req;
    // ruleid: js.nosql-injection
    await posts.findOne({ owner: body.owner });
    const { query: q } = rawReq;
    // ruleid: js.nosql-injection
    await posts.findOne({ kind: q.kind });
    // ok: js.nosql-injection
    await posts.findOne({ id: req.params.id });
    // ruleid: js.nosql-injection
    await posts.find({ $where: `this.id == '${req.params.id}'` }).toArray();
  }
}

class NonController {
  search(@Body() dto: { author: unknown }) {
    // ok: js.nosql-injection
    return posts.findOne({ author: dto.author });
  }
}
