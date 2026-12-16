import { Module } from '@nestjs/common';
import { ItemsController } from './items.controller';
import { ItemsService } from './items.service';
import { ItemsRepository } from './items.repository';

@Module({
  controllers: [ItemsController],
  providers: [
    { provide: 'ITEMS_SERVICE', useClass: ItemsService },
    { provide: 'ITEMS_REPOSITORY', useClass: ItemsRepository },
  ],
})
export class ItemsModule {}
