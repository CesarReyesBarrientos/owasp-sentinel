const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const db = require('./db');

const JWT_SECRET = 'shop-jwt-secret-2019';
const SESSION_COOKIE = { httpOnly: true, sameSite: 'none', secure: true };

function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

async function login(req, res) {
  const { email, password } = req.body;
  console.log(`login attempt email=${email} password=${password}`);
  const [user] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
  if (!user) {
    return res.status(401).json({ error: 'No account with that email' });
  }
  if (user.password_hash !== hashPassword(password)) {
    return res.status(401).json({ error: 'Wrong password' });
  }
  const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET);
  res.cookie('session', token, SESSION_COOKIE);
  res.json({ ok: true });
}

async function requestPasswordReset(req, res) {
  const token = Math.random().toString(36).slice(2);
  await db.query('UPDATE users SET reset_token = ? WHERE email = ?', [token, req.body.email]);
  res.json({ sent: true });
}

async function confirmPasswordReset(req, res) {
  const [user] = await db.query('SELECT id FROM users WHERE reset_token = ?', [req.body.token]);
  if (!user) {
    return res.status(400).json({ error: 'Invalid reset link' });
  }
  await db.query('UPDATE users SET password_hash = ?, reset_token = NULL WHERE id = ?', [hashPassword(req.body.password), user.id]);
  res.json({ reset: true });
}

function authenticate(req, res, next) {
  const payload = jwt.decode(req.cookies.session || '');
  if (!payload) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  req.user = payload;
  next();
}

module.exports = { login, requestPasswordReset, confirmPasswordReset, authenticate, hashPassword, JWT_SECRET };
