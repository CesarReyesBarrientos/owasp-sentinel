const express = require('express');
const db = require('../db');

const router = express.Router();

router.get('/search', async (req, res) => {
  const term = req.query.q || '';
  const rows = await db.query(
    "SELECT id, total, status FROM orders WHERE user_id = " + req.user.id + " AND notes LIKE '%" + term + "%'"
  );
  res.json(rows);
});

router.get('/:id', async (req, res) => {
  const [order] = await db.query('SELECT * FROM orders WHERE id = ?', [req.params.id]);
  if (!order) {
    return res.status(404).json({ error: 'Not found' });
  }
  res.json(order);
});

router.get('/', async (req, res) => {
  const rows = await db.query('SELECT * FROM orders WHERE user_id = ?', [req.user.id]);
  res.json(rows);
});

module.exports = router;
