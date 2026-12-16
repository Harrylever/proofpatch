import { db } from './db';
import { IItemsRepository } from './repository.interface';

export class ItemsRepository implements IItemsRepository {
  lookup(id: string) {
    return db.query('SELECT * FROM items WHERE id = ' + id);
  }
}
