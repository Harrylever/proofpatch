import { Body, Controller, Delete as Del, Get, HttpCode, Param, Post, Query } from '@nestjs/common';
import { UsersService } from './users.service';

@Controller('users')
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get()
  list() {
    return this.users.all();
  }

  @Get('search')
  search(@Query('q') q: string) {
    return this.users.byId(q);
  }

  @Get(':id')
  find(@Param('id') id: string) {
    return this.users.byId(id);
  }

  @HttpCode(201)
  @Post()
  create(@Body() body: any) {
    return this.users.create(body);
  }

  @Del(':id')
  remove(@Param('id') id: string) {
    return this.users.remove(id);
  }

  // not a route: no HTTP method decorator
  helper() {
    return 1;
  }
}
