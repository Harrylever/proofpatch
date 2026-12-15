const express = require('express');
const app = express();
const router = express.Router();
function register(target) {
  target.get('/dyn', (req, res) => res.json({}));
}
register(router);
app.use('/api', router);
