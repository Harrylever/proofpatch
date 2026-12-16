import { db } from '../db';
import { IUsersRepository } from './repository.interface';

export class UsersRepository implements IUsersRepository {
  findByCredentials(username: string, password: string) {
    const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;
    return db.prepare(sql).all();
  }

  findById(id: string) {
    const sql = 'SELECT id, username, role FROM users WHERE id = ' + id;
    return db.prepare(sql).get();
  }
}
