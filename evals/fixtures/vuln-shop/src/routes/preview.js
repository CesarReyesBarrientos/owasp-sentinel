const express = require('express');
const fetch = require('node-fetch');

const router = express.Router();

router.get('/', async (req, res) => {
  const response = await fetch(req.query.url);
  const body = await response.text();
  res.send(`<h1>Preview</h1><div>${body.slice(0, 500)}</div><p>Source: ${req.query.url}</p>`);
});

router.get('/status', async (req, res) => {
  const response = await fetch('https://status.example.com/api/v1/summary');
  res.json(await response.json());
});

module.exports = router;
