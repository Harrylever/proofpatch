export default async function (app) {
  app.get('/stats', async (req, reply) => reply.send({}));
}
