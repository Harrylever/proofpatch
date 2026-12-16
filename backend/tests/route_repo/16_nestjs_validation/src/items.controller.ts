import { Body, Controller, Inject, Post } from '@nestjs/common';
import { CreateItemDto } from './create-item.dto';
import { ItemsService } from './items.service';
import { db } from './db';

@Controller('items')
export class ItemsController {
  constructor(@Inject('ITEMS_SERVICE') private readonly items: ItemsService) {}

  @Post()
  create(@Body() dto: CreateItemDto) {
    return db.query(`INSERT INTO items (name, qty) VALUES ('${dto.name}', ${dto.qty})`);
  }

  @Post('qty')
  updateQty(@Body() dto: CreateItemDto) {
    return db.query('UPDATE items SET qty = ' + dto.qty);
  }

  @Post('svc')
  updateQtyViaService(@Body() dto: CreateItemDto) {
    return this.items.updateQty(dto);
  }
}
