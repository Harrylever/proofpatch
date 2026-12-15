import express from 'express';
const router = express.Router();
router.get('/recent', (req, res) => res.json([]));
export default router;
