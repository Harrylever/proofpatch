import { Body, Controller, Get, Param, ParseIntPipe, Post, Query, Req, UseGuards, UsePipes, ParseBoolPipe } from '@nestjs/common';
import { AuthGuard } from './auth.guard';
import { CreateItemDto } from './create-item.dto';
import { db } from './db';

@Controller('items')
export class ItemsController {
  @Get(':id')
  find(@Param('id', ParseIntPipe) id: number) {
    return db.query('SELECT * FROM items WHERE id = ' + id);
  }

  @Get('owner')
  owner(@Req() request: any) {
    return db.query("SELECT * FROM items WHERE owner = '" + request.headers['x-owner'] + "'");
  }

  @Get('search')
  search(@Query('q') q: string) {
    return db.query('SELECT * FROM items WHERE name = ' + q);
  }

  @UseGuards(AuthGuard)
  @Post()
  create(@Body() dto: CreateItemDto) {
    return db.query(`INSERT INTO items (name, qty) VALUES ('${dto.name}', ${dto.qty})`);
  }

  @Post('qty')
  updateQty(@Body() dto: CreateItemDto) {
    return db.query('UPDATE items SET qty = ' + dto.qty);
  }

  @Post('bulk')
  @UsePipes(new ParseBoolPipe())
  bulk(@Body() flag: any) {
    return db.query('DELETE FROM items WHERE active = ' + flag);
  }
}
