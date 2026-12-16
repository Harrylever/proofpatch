import { Inject, Injectable } from '@nestjs/common';
import { IUsersRepository } from './repository.interface';
import { IUsersService } from './users.interface';

@Injectable()
export class UsersServiceImpl implements IUsersService {
  constructor(@Inject('USERS_REPOSITORY') private readonly repo: IUsersRepository) {}

  login(username: string, password: string) {
    return this.repo.findByCredentials(username, password);
  }

  byId(id: string) {
    return this.repo.findById(id);
  }
}
