import { Body, Controller, Get, Inject, Param, Post } from '@nestjs/common';
import { IUsersService } from './users.interface';

@Controller('users')
export class UsersController {
  constructor(@Inject('USERS_SERVICE') private readonly users: IUsersService) {}

  @Get('name/:name')
  byName(@Param('name') name: string) {
    return this.users.byName(name);
  }

  @Get('deep/:name')
  deep(@Param('name') name: string) {
    return this.users.deep(name);
  }

  @Get(':id')
  find(@Param() { id }: any) {
    return this.users.byId(id);
  }

  @Post()
  create(@Body() { email }: any) {
    return this.users.byEmail(email);
  }
}
