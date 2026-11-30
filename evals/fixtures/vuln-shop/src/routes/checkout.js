const express = require('express');
const db = require('../db');

const router = express.Router();

router.post('/', async (req, res) => {
  const { items } = req.body;
  let total = 0;
  for (const item of items) {
    total += item.price * item.quantity;
  }
  const result = await db.query('INSERT INTO orders (user_id, total, status) VALUES (?, ?, ?)', [req.user.id, total, 'paid']);
  res.json({ orderId: result.insertId, total });
});

router.post('/coupon', async (req, res) => {
  const [coupon] = await db.query('SELECT * FROM coupons WHERE code = ? AND used = 0', [req.body.code]);
  if (!coupon) {
    return res.status(400).json({ error: 'Invalid coupon' });
  }
  await db.query('UPDATE users SET credit = credit + ? WHERE id = ?', [coupon.amount, req.user.id]);
  await db.query('UPDATE coupons SET used = 1 WHERE id = ?', [coupon.id]);
  res.json({ credited: coupon.amount });
});

module.exports = router;
