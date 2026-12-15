const express = require('express');
const app = express();
const web = app;
const rt = express.Router();
const r2 = rt;
const h = (req, res) => res.json({});
web.get('/viaalias', h);
r2.get('/x', h);
app.use('/al', rt);
