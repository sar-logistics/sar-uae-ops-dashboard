// Shared sign-in helpers for api/sso-verify.js and api/google-verify.js (SAR
// dashboard sign-in SOP, Template A). Not an endpoint: Vercel skips files starting with _.
import crypto from 'crypto';
import { MongoClient } from 'mongodb';

export const GOOGLE_CLIENT_ID = '1073563757694-h377ccc8rjk2khsccij78l381a4imj6p.apps.googleusercontent.com';  // UAE Google sign-in client (project sar-uae)
const HUB_ISSUER = 'sar-systems-hub';
const DEFAULT_HUB_ORIGIN = 'https://systems.sarlogisolutions.com';
export const DB_NAME = process.env.MONGO_DB || 'sar-uae-ops';

let clientPromise;
export function getDb() {
  if (!clientPromise) {
    clientPromise = new MongoClient(process.env.MONGO_URI, { maxPoolSize: 5, serverSelectionTimeoutMS: 10000 })
      .connect()
      .catch((err) => { clientPromise = null; throw err; });
  }
  return clientPromise.then((c) => c.db(DB_NAME));
}

// The one access check both sign-ins use.
export async function findActiveUser(email) {
  return (await getDb()).collection('users').findOne({ email, active: true });
}

function b64url(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return Buffer.from(str, 'base64');
}

// Verifies the Hub's 60-second launch token (HS256, signed with SSO_SHARED_SECRET). Throws if invalid.
export function verifyHubToken(token) {
  const secret = process.env.SSO_SHARED_SECRET;
  if (!secret) throw Object.assign(new Error('SSO_SHARED_SECRET is not set'), { misconfigured: true });
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new Error('malformed token');
  const [h, p, s] = parts;
  if (JSON.parse(b64url(h).toString('utf8')).alg !== 'HS256') throw new Error('unexpected alg');
  const expected = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest();
  const actual = b64url(s);
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) throw new Error('bad signature');
  const payload = JSON.parse(b64url(p).toString('utf8'));
  if (typeof payload.exp !== 'number' || Date.now() / 1000 >= payload.exp) throw new Error('token expired');
  if (payload.iss !== HUB_ISSUER) throw new Error('unexpected issuer');
  return payload;
}

// Only the Hub itself (production or its Vercel previews) may be used to load the widget script.
export function sanitizeHubOrigin(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol === 'https:' && (u.hostname === 'systems.sarlogisolutions.com' ||
        /^dashboards(-[a-z0-9]+)?-git-[a-z0-9-]+-sar-strategy\.vercel\.app$/.test(u.hostname))) return u.origin;
  } catch (_) {}
  return DEFAULT_HUB_ORIGIN;
}

// ── Session pass ─────────────────────────────────────────────────────────────
// After a Hub or Google sign-in the server hands the browser a signed pass (12 hours). Every data
// endpoint (api/mongo.js, and the reads of api/mongo-batch.js) refuses requests
// without one, so the data can't be read or changed by calling the API directly.
// Its key is derived from SSO_SHARED_SECRET with this dashboard's own label, so a Hub launch token
// (or another dashboard's pass) can never pass as one.
const SESSION_TTL_SEC = 12 * 60 * 60;
const b64urlOf = (buf) => Buffer.from(buf).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');

function sessionKey() {
  const secret = process.env.SSO_SHARED_SECRET;
  if (!secret) throw Object.assign(new Error('SSO_SHARED_SECRET is not set'), { misconfigured: true });
  return crypto.createHmac('sha256', secret).update(`${DB_NAME} session v1`).digest();
}

export function mintSession(email) {
  const head = b64urlOf(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64urlOf(JSON.stringify({ iss: `${DB_NAME}-session`, sub: email, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC }));
  return `${head}.${body}.${b64urlOf(crypto.createHmac('sha256', sessionKey()).update(`${head}.${body}`).digest())}`;
}

export function verifySession(token) {
  const [head, body, sig] = String(token).split('.');
  if (!head || !body || !sig) throw new Error('malformed');
  const want = crypto.createHmac('sha256', sessionKey()).update(`${head}.${body}`).digest();
  const got = b64url(sig);
  if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) throw new Error('bad signature');
  const p = JSON.parse(b64url(body).toString('utf8'));
  if (p.iss !== `${DB_NAME}-session` || typeof p.exp !== 'number' || Date.now() / 1000 >= p.exp || !p.sub) throw new Error('expired');
  return p.sub;
}

// The caller's user record, or null when there is no valid pass or the person is no longer an active user.
export async function authenticate(req) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
  if (!m) return null;
  let email;
  try { email = verifySession(m[1]); } catch (err) { if (err.misconfigured) throw err; return null; }
  return findActiveUser(email);
}

// Shared refusal so the page knows to send the person back to the sign-in page.
export function refuse(res) {
  return res.status(401).json({ error: 'Please sign in again.', signin: true });
}
