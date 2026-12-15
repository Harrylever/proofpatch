const express = require('express');
const app = express();
const withHealth = (instance) => {
  instance.get('/healthz', (req, res) => res.send('ok'));
};
withHealth(app);
