const mystery = require('some-untraceable-package');
const cache = new Map();
mystery.get('/mystery', (req, res) => res.json({}));
cache.get('/key', 1);
mystery.get('setting-only');
