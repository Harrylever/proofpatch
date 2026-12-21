import { Hono } from 'hono';
export const users = new Hono();
users.get('/:id', (c) => c.json({}));
users.get('/search', (c) => c.json([]));
