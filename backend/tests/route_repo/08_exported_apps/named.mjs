import express from 'express';
export const app = express();
app.get('/exported-app', (req, res) => res.json({}));
const r = express.Router();
r.get('/clause', (req, res) => res.json({}));
export { r as clauseRouter };
