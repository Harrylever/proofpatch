const express = require('express');
const users = require('./routes/users');
const app = express();
app.use('/users', users);
app.use('/lazy', require('./routes/lazy'));
