const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const { authenticate } = require('./auth');
const orders = require('./routes/orders');
const users = require('./routes/users');
const admin = require('./routes/admin');
const files = require('./routes/files');
const preview = require('./routes/preview');
const checkout = require('./routes/checkout');
const webhooks = require('./routes/webhooks');
const settings = require('./routes/settings');
const { login, requestPasswordReset, confirmPasswordReset } = require('./auth');

const app = express();

app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(cookieParser());

app.post('/login', login);
app.post('/password-reset', requestPasswordReset);
app.post('/password-reset/confirm', confirmPasswordReset);
app.use('/webhooks', webhooks);

app.use('/admin', admin);

app.use(authenticate);
app.use('/orders', orders);
app.use('/users', users);
app.use('/files', files);
app.use('/preview', preview);
app.use('/checkout', checkout);
app.use('/settings', settings);

app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(process.env.PORT || 3000);

module.exports = app;
