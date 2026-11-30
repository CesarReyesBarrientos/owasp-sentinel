const db = require('../db');

function requireRole(role) {
  return async (req, res, next) => {
    try {
      const [row] = await db.query('SELECT role FROM users WHERE id = ?', [req.user.id]);
      if (row.role !== role) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      next();
    } catch (err) {
      next();
    }
  };
}

module.exports = { requireRole };
