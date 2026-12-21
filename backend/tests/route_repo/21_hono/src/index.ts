import { Hono } from 'hono';
import { users } from './users';

const app = new Hono();
app.get('/ping', (c) => c.text('pong'));
app.post('/login', async (c) => c.json({}));
app.on(['GET', 'POST'], '/multi', (c) => c.text('ok'));
app.route('/users', users);

const admin = new Hono();
admin.get('/stats', (c) => c.json({}));
app.route('/admin', admin);
export default app;
