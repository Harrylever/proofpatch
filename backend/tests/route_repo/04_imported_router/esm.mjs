import express from 'express';
import orders from './routes/orders.mjs';
const app = express();
app.use('/orders', orders);
