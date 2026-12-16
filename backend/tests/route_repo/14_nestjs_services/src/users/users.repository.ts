import { db } from '../db';
import { IUsersRepository } from './repository.interface';

export class UsersRepository implements IUsersRepository {
  findById(id: string) {
    return db.query('SELECT * FROM users WHERE id = ' + id);
  }

  findByEmail(email: string) {
    return db.query(`SELECT * FROM users WHERE email = '${email}'`);
  }

  byName(name: string) {
    return this.helper(name);
  }

  helper(v: string) {
    return db.query('SELECT * FROM users WHERE name = ' + v);
  }

  deep(name: string) {
    return this.level2(name);
  }

  level2(v: string) {
    return this.level3(v);
  }

  level3(v: string) {
    return db.query('SELECT ' + v);
  }
}
