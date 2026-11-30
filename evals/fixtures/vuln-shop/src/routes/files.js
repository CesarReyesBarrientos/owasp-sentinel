const express = require('express');
const path = require('path');
const { execFile } = require('child_process');

const router = express.Router();
const UPLOADS = path.join(__dirname, '..', '..', 'uploads');

router.get('/download', (req, res) => {
  const file = path.join(UPLOADS, req.query.name);
  res.sendFile(file);
});

router.get('/version', (req, res) => {
  execFile('git', ['rev-parse', '--short', 'HEAD'], (err, stdout) => {
    res.json({ version: err ? 'unknown' : stdout.trim() });
  });
});

module.exports = router;
