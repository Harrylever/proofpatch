import { Module } from '@nestjs/common';
import { UsersController } from './users.controller';
import { UsersServiceImpl } from './users.service';
import { IUsersRepository } from './repository.interface';
import { UsersRepository } from './users.repository';

@Module({
  controllers: [UsersController],
  providers: [
    { provide: 'USERS_SERVICE', useClass: UsersServiceImpl },
    { provide: IUsersRepository, useExisting: UsersRepository },
    UsersRepository,
  ],
})
export class UsersModule {}
