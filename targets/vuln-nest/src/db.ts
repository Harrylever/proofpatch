import Database from 'better-sqlite3';

export const db = new Database(':memory:');
db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
  INSERT INTO users (username, password, role) VALUES
    ('alice', 'correct-horse', 'user'),
    ('admin', 's3cret-admin-pw', 'admin');
`);
