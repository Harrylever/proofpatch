const http = require('http');
const https = require('https');
const app = require('./app');
app.get('/added-in-server', (req, res) => res.send('hi'));
http.createServer(app).listen(3000);
https.createServer({}, app).listen(3443);
