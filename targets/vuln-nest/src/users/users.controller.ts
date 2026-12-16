import { Body, Controller, Get, Inject, Param, Post } from '@nestjs/common';
import { IUsersService } from './users.interface';

@Controller()
export class UsersController {
  constructor(@Inject('USERS_SERVICE') private readonly users: IUsersService) {}

  @Get('health')
  health() {
    return { ok: true };
  }

  @Post('login')
  login(@Body() body: any) {
    try {
      const rows = this.users.login(body.username, body.password);
      if (rows.length === 0) return { error: 'invalid credentials' };
      return { ok: true, users: rows };
    } catch (e) {
      return { error: String((e as Error).message) };
    }
  }

  @Get('users/:id')
  find(@Param('id') id: string) {
    try {
      return { user: this.users.byId(id) };
    } catch (e) {
      return { error: String((e as Error).message) };
    }
  }
}
