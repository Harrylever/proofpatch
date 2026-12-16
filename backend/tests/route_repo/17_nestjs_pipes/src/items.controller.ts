import { Body, Controller, Post, UsePipes, ValidationPipe } from '@nestjs/common';
import { CreateItemDto } from './create-item.dto';
import { db } from './db';

@Controller('items')
export class ItemsController {
  @Post()
  @UsePipes(new ValidationPipe())
  create(@Body() dto: CreateItemDto) {
    return db.query(`INSERT INTO items (name, qty) VALUES ('${dto.name}', ${dto.qty})`);
  }

  @Post('qty-method')
  @UsePipes(new ValidationPipe())
  updateQtyMethod(@Body() dto: CreateItemDto) {
    return db.query('UPDATE items SET qty = ' + dto.qty);
  }

  @Post('qty')
  updateQty(@Body(new ValidationPipe()) dto: CreateItemDto) {
    return db.query('UPDATE items SET qty = ' + dto.qty);
  }

  @Post('raw')
  raw(@Body() dto: CreateItemDto) {
    return db.query('UPDATE items SET qty = ' + dto.qty);
  }
}
