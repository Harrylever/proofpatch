import { Injectable } from '@nestjs/common';
import { IUsersService } from './users.interface';
import { IUsersRepository } from './repository.interface';

@Injectable()
export class UsersServiceImpl implements IUsersService {
  constructor(private readonly repo: IUsersRepository) {}

  byId(id: string) {
    return this.repo.findById(id);
  }

  byEmail(email: string) {
    return this.repo.findByEmail(email);
  }

  byName(name: string) {
    return this.repo.byName(name);
  }

  deep(name: string) {
    return this.repo.deep(name);
  }
}
