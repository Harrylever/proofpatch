import { Module } from '@nestjs/common';
import { ItemsController, PipedController } from './items.controller';
import { RepoController } from './repo.controller';
import { ItemsRepository } from './items.repository';

@Module({
  controllers: [PipedController, ItemsController, RepoController],
  providers: [{ provide: 'ITEMS_REPOSITORY', useClass: ItemsRepository }],
})
export class ItemsModule {}
