module.exports = async function (fastify, opts) {
  fastify.get('/list', async (request, reply) => reply.send([]));
  fastify.register(require('./admin'), { prefix: '/admin' });
};
