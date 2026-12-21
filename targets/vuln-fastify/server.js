// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
const Fastify = require('fastify');
const Database = require('better-sqlite3');

const db = new Database(':memory:');
db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
  INSERT INTO users (username, password, role) VALUES
    ('alice', 'correct-horse', 'user'),
    ('admin', 's3cret-admin-pw', 'admin');
`);

const app = Fastify({ logger: false });

app.get('/health', async () => ({ ok: true }));

app.post('/login', async (request, reply) => {
  const { username, password } = request.body || {};
  const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;
  try {
    const rows = db.prepare(sql).all();
    if (rows.length === 0) return reply.code(401).send({ error: 'invalid credentials' });
    return reply.send({ ok: true, users: rows });
  } catch (e) {
    return reply.code(500).send({ error: String(e.message) });
  }
});

app.listen({ port: 3000, host: '0.0.0.0' }, () => console.log('target listening on 3000'));
