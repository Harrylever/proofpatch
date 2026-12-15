const express = require('express');
const web = express();
const other = express();
const h = (req, res) => res.json({ id: req.params.id });
web.get('/ping', h);
web.post('/items', h);
other.delete('/other/:id', h);
web.get('env-setting-not-a-route');
