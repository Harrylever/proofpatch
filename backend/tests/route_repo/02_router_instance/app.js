const express = require('express');
const { Router } = require('express');
const h = (req, res) => res.json({});
const a = express.Router();
a.get('/a', h);
const b = Router();
b.post('/b', h);
