const express = require('express');
const db = require('../db');

const router = express.Router();

router.get('/users/export', async (req, res) => {
  const rows = await db.query('SELECT id, email, password_hash, role FROM users');
  res.json(rows);
});

router.post('/users/:id/role', async (req, res) => {
  await db.query('UPDATE users SET role = ? WHERE id = ?', [req.body.role, req.params.id]);
  res.json({ ok: true });
});

module.exports = router;
