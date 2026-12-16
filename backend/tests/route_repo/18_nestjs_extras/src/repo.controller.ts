import { Controller, Get, Inject, Param } from '@nestjs/common';
import { IItemsRepository } from './repository.interface';

@Controller('repo')
export class RepoController {
  @Inject('ITEMS_REPOSITORY')
  private readonly repo: IItemsRepository;

  @Get(':id')
  find(@Param('id') id: string) {
    return this.repo.lookup(id);
  }
}
