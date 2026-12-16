import { Inject, Injectable } from '@nestjs/common';
import { CreateItemDto } from './create-item.dto';
import { ItemsRepository } from './items.repository';

@Injectable()
export class ItemsService {
  constructor(@Inject('ITEMS_REPOSITORY') private readonly repo: ItemsRepository) {}

  updateQty(dto: CreateItemDto) {
    return this.repo.setQty(dto);
  }
}
