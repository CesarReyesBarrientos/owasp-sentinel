const test = require('node:test');
const assert = require('node:assert');
const { hashPassword } = require('../src/auth');

const FIXTURE_USER = { email: 'test@example.com', password: 'test-password-not-real' };

test('hashPassword is deterministic', () => {
  assert.strictEqual(hashPassword(FIXTURE_USER.password), hashPassword(FIXTURE_USER.password));
});
