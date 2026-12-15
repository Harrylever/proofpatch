const express = require('express');
const app = express();
const api = express.Router();
const inner = express.Router();
const h = (req, res) => res.json({});
inner.get('/ping', h);
api.use('/v2', inner);
app.use('/api', api);
app.use('/legacy', inner);
