import { Controller, Get } from '@nestjs/common';
import { USERS_PATH } from './constants';

@Controller(USERS_PATH)
export class UsersController {
  @Get()
  list() {
    return [];
  }
}
