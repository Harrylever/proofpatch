import { Body, Controller, Get, Param, Post } from '@nestjs/common';
import { db } from './db';

@Controller()
export class UsersController {
  @Get('health')
  health() {
    return { ok: true };
  }

  @Post('login')
  login(@Body() body: any) {
    const sql = `SELECT id, username, role FROM users WHERE username = '${body.username}' AND password = '${body.password}'`;
    try {
      const rows = db.prepare(sql).all();
      if (rows.length === 0) return { error: 'invalid credentials' };
      return { ok: true, users: rows };
    } catch (e) {
      return { error: String((e as Error).message) };
    }
  }

  @Get('users/:id')
  find(@Param('id') id: string) {
    const sql = 'SELECT id, username, role FROM users WHERE id = ' + id;
    try {
      return { user: db.prepare(sql).get() };
    } catch (e) {
      return { error: String((e as Error).message) };
    }
  }
}
