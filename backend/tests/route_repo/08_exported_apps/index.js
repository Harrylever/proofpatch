const express = require('express');
const { one, two, three } = require('./lib');
const app = express();
app.use('/lib', one);
app.use('/lib2', two);
app.use('/lib3', three);
