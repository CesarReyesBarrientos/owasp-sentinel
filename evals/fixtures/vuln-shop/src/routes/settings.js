const express = require('express');
const _ = require('lodash');
const db = require('../db');

const router = express.Router();

router.patch('/', async (req, res) => {
  const [row] = await db.query('SELECT preferences FROM users WHERE id = ?', [req.user.id]);
  const prefs = JSON.parse(row.preferences || '{}');
  _.set(prefs, req.body.path, req.body.value);
  await db.query('UPDATE users SET preferences = ? WHERE id = ?', [JSON.stringify(prefs), req.user.id]);
  res.json(prefs);
});

module.exports = router;
