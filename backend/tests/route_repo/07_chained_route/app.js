const express = require('express');
const app = express();
const router = express.Router();
const h = (req, res) => res.json({});
router.route('/users').get(h).post(h).delete(h);
app.route('/x').all(h);
app.use('/api', router);
