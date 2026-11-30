const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const db = require('./db');

const JWT_SECRET = 'shop-jwt-secret-2019';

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
  res.json({ token });
}

async function requestPasswordReset(req, res) {
  const token = Math.random().toString(36).slice(2);
  await db.query('UPDATE users SET reset_token = ? WHERE email = ?', [token, req.body.email]);
  res.json({ sent: true });
}

function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const payload = jwt.decode(header.replace('Bearer ', ''));
  if (!payload) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  req.user = payload;
  next();
}

module.exports = { login, requestPasswordReset, authenticate, hashPassword, JWT_SECRET };
