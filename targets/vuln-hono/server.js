// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import Database from 'better-sqlite3';

const db = new Database(':memory:');
db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
  INSERT INTO users (username, password, role) VALUES
    ('alice', 'correct-horse', 'user'),
    ('admin', 's3cret-admin-pw', 'admin');
`);

const app = new Hono();

app.get('/health', (c) => c.json({ ok: true }));

app.post('/login', async (c) => {
  const { username, password } = await c.req.json();
  const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;
  try {
    const rows = db.prepare(sql).all();
    if (rows.length === 0) return c.json({ error: 'invalid credentials' }, 401);
    return c.json({ ok: true, users: rows });
  } catch (e) {
    return c.json({ error: String(e.message) }, 500);
  }
});

serve({ fetch: app.fetch, port: 3000, hostname: '0.0.0.0' }, () => console.log('target listening on 3000'));
