const Fastify = require('fastify');
const app = Fastify({ logger: true });

app.get('/ping', async (request, reply) => reply.send({ ok: true }));
app.post('/login', async (request, reply) => reply.send({ ok: true }));
app.route({ method: 'DELETE', url: '/items/:id', handler: async (req, reply) => reply.send({}) });
app.route({ method: ['GET', 'POST'], url: '/multi', handler: async (req, reply) => reply.send({}) });
app.register(require('./users'), { prefix: '/users' });
app.register(async function inline(app) {
  app.get('/inline', async (req, reply) => reply.send({}));
}, { prefix: '/v2' });
