const express = require('express');
const serialize = require('node-serialize');
const db = require('../db');

const router = express.Router();

router.post('/payment', async (req, res) => {
  const event = req.body;
  if (event.type === 'payment.succeeded') {
    await db.query('UPDATE orders SET status = ? WHERE id = ?', ['paid', event.orderId]);
  }
  res.json({ received: true });
});

router.post('/cart', (req, res) => {
  const cart = serialize.unserialize(Buffer.from(req.headers['x-cart'] || '', 'base64').toString());
  res.json({ items: cart.items || [] });
});

module.exports = router;
