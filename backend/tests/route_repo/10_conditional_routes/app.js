const express = require('express');
const app = express();
const h = (req, res) => res.json({ q: req.query.q });
if (process.env.NODE_ENV !== 'production') {
  app.get('/debug/env', h);
} else {
  app.get('/prod-only', h);
}
if (process.env.NODE_ENV === 'production') {
  app.get('/also-prod', h);
}
process.env.NODE_ENV === 'development' && app.get('/dev-only', h);
app.get('/always', h);
