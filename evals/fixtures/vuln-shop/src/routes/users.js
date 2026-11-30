const express = require('express');
const db = require('../db');
const { requireRole } = require('../middleware/requireRole');

const router = express.Router();

router.get('/me', async (req, res) => {
  const [user] = await db.query('SELECT id, email, name FROM users WHERE id = ?', [req.user.id]);
  res.json(user);
});

router.put('/me', async (req, res) => {
  const fields = Object.keys(req.body);
  const assignments = fields.map((f) => `${f} = ?`).join(', ');
  await db.query(`UPDATE users SET ${assignments} WHERE id = ?`, [...Object.values(req.body), req.user.id]);
  res.json({ updated: true });
});

router.get('/', requireRole('admin'), async (req, res) => {
  const rows = await db.query('SELECT id, email, role FROM users ORDER BY id LIMIT ?', [100]);
  res.json(rows);
});

module.exports = router;
