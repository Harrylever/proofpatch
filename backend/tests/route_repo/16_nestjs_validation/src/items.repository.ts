import { CreateItemDto } from './create-item.dto';
import { db } from './db';

export class ItemsRepository {
  setQty(dto: CreateItemDto) {
    return db.query('UPDATE items SET qty = ' + dto.qty);
  }
}
