// Session pass checks (api/_auth.js). Run: npm install && node --test test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

process.env.SSO_SHARED_SECRET = 'test-secret';
const { mintSession, verifySession, authenticate } = await import('../api/_auth.js');

const sign = (head, body, key) => crypto.createHmac('sha256', key).update(`${head}.${body}`).digest('base64url');

test('a fresh pass gives back its email', () => {
  assert.equal(verifySession(mintSession('a@sar.com')), 'a@sar.com');
});

test('a changed email is refused', () => {
  const [h, , s] = mintSession('a@sar.com').split('.');
  const forged = Buffer.from(JSON.stringify({ iss: 'x', sub: 'boss@sar.com', exp: 9e9 })).toString('base64url');
  assert.throws(() => verifySession(`${h}.${forged}.${s}`));
});

test('a pass signed with the Hub secret itself (e.g. a Hub launch token) is refused', () => {
  const [h, b] = mintSession('a@sar.com').split('.');
  assert.throws(() => verifySession(`${h}.${b}.${sign(h, b, 'test-secret')}`));
});

test('an expired pass is refused', () => {
  const realNow = Date.now;
  const token = mintSession('a@sar.com');
  Date.now = () => realNow() + 13 * 60 * 60 * 1000;
  try { assert.throws(() => verifySession(token)); } finally { Date.now = realNow; }
});

test('no pass or a junk pass gives no user (without touching the database)', async () => {
  assert.equal(await authenticate({ headers: {} }), null);
  assert.equal(await authenticate({ headers: { authorization: 'Bearer junk' } }), null);
});
