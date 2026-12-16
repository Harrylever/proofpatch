import { db } from '../db';

export class UsersService {
  all() {
    return db.query('SELECT * FROM users');
  }

  byId(id: string) {
    return db.query('SELECT * FROM users WHERE id = ' + id);
  }

  create(b: any) {
    return db.query(`INSERT INTO users (name) VALUES ('${b.name}')`);
  }

  remove(id: string) {
    return id;
  }
}
