// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
const express = require('express');
const Database = require('better-sqlite3');

const db = new Database(':memory:');
db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
  INSERT INTO users (username, password, role) VALUES
    ('alice', 'correct-horse', 'user'),
    ('admin', 's3cret-admin-pw', 'admin');
`);

const app = express();
app.use(express.json());

app.get('/health', (_req, res) => res.json({ ok: true }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;
  try {
    const rows = db.prepare(sql).all();
    if (rows.length === 0) return res.status(401).json({ error: 'invalid credentials' });
    return res.json({ ok: true, users: rows });
  } catch (e) {
    return res.status(500).json({ error: String(e.message) });
  }
});

app.listen(3000, '0.0.0.0', () => console.log('target listening on 3000'));
