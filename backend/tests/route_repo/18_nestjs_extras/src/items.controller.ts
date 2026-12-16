import { Body, Controller, Get, Ip, Param, ParseIntPipe, ParseUUIDPipe, Post, Query, Session, UploadedFile, UsePipes } from '@nestjs/common';
import { SearchDto } from './search.dto';
import { db } from './db';

@Controller('piped')
@UsePipes(new ParseIntPipe())
export class PipedController {
  @Get('class')
  classPipe(@Query() n: any) {
    return db.query('SELECT * FROM items LIMIT ' + n);
  }
}

@Controller('items')
export class ItemsController {
  @Get('uuid/:id')
  find(@Param('id', ParseUUIDPipe) id: string) {
    return db.query("SELECT * FROM items WHERE id = '" + id + "'");
  }

  @Get('limit')
  limit(@Query(ParseIntPipe) n: number) {
    return db.query('SELECT * FROM items LIMIT ' + n);
  }

  @Get('commented')
  // a comment between the decorator and the method
  commented(@Param('tag') tag: string) {
    return db.query("SELECT * FROM items WHERE tag = '" + tag + "'");
  }

  @Get('ip')
  byIp(@Ip() ip: string) {
    return db.query("SELECT * FROM log WHERE ip = '" + ip + "'");
  }

  @Get('session')
  bySession(@Session() session: any) {
    return db.query("SELECT * FROM log WHERE user = '" + session.user + "'");
  }

  @Post('upload')
  upload(@UploadedFile() file: any) {
    return db.query("SELECT * FROM files WHERE name = '" + file.originalname + "'");
  }

  @Post('search')
  search(@Body() dto: SearchDto) {
    return db.query('SELECT * FROM items WHERE id = ' + dto.id);
  }
}
