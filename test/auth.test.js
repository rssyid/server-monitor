'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createStore } = require('../lib/store');
const { hashPassword, verifyPassword, parseCookies, createAuth } = require('../lib/auth');
const { parseEnvText, upsertEnvVars } = require('../lib/env');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sm-auth-test-'));
}

test('hashPassword and verifyPassword use scrypt with random salt', () => {
  const h1 = hashPassword('super-secret-pass');
  const h2 = hashPassword('super-secret-pass');
  assert.ok(h1.startsWith('scrypt$'));
  assert.notEqual(h1, h2);
  assert.equal(verifyPassword('super-secret-pass', h1), true);
  assert.equal(verifyPassword('wrong-password', h1), false);
  assert.equal(verifyPassword('super-secret-pass', 'plaintext'), false);
});

test('parseEnvText and upsertEnvVars preserve comments and update atomically', () => {
  const dir = makeTempDir();
  const envFile = path.join(dir, '.env');
  fs.writeFileSync(envFile, '# header comment\nPORT=3001\nFOO="hello world"\n');
  upsertEnvVars(envFile, { FOO: 'updated value', NEW_KEY: 'abc$123' });
  const text = fs.readFileSync(envFile, 'utf8');
  assert.ok(text.includes('# header comment'));
  assert.ok(text.includes('PORT=3001'));
  const parsed = parseEnvText(text);
  assert.equal(parsed.PORT, '3001');
  assert.equal(parsed.FOO, 'updated value');
  assert.equal(parsed.NEW_KEY, 'abc$123');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('auth cookie Secure flag adapts to COOKIE_SECURE=auto over HTTP vs HTTPS proxy', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const envRef = { ADMIN_USERNAME: 'admin', ADMIN_PASSWORD_HASH: hashPassword('password123'), COOKIE_SECURE: 'auto' };
  const auth = createAuth(store, envRef);

  const httpReq = { secure: false, get: () => '', headers: {} };
  const httpsProxyReq = { secure: false, get: (h) => (h.toLowerCase() === 'x-forwarded-proto' ? 'https' : ''), headers: {} };

  assert.equal(auth.shouldSetSecureCookie(httpReq), false);
  assert.equal(auth.shouldSetSecureCookie(httpsProxyReq), true);

  envRef.COOKIE_SECURE = 'true';
  assert.equal(auth.shouldSetSecureCookie(httpReq), true);

  envRef.COOKIE_SECURE = 'false';
  assert.equal(auth.shouldSetSecureCookie(httpsProxyReq), false);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('auth sessions persist hashed tokens, expire, and revoke cleanly', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const auth = createAuth(store, { ADMIN_USERNAME: 'owner', ADMIN_PASSWORD_HASH: hashPassword('correct-horse'), SESSION_TTL_HOURS: '1' });

  const { token } = auth.createSession({ username: 'owner', ip: '1.2.3.4', userAgent: 'test' }, 1000);
  const rawSessions = fs.readFileSync(store.sessionsFile, 'utf8');
  assert.equal(rawSessions.includes(token), false, 'raw session token must never be persisted');

  const req = { headers: { cookie: `sm_session=${token}` } };
  assert.equal(auth.getSession(req, 2000).username, 'owner');
  assert.equal(auth.getSession(req, 1000 + 3600 * 1000 + 1), null);

  const s2 = auth.createSession({ username: 'owner', ip: '1.2.3.4', userAgent: 'test' });
  const req2 = { headers: { cookie: `sm_session=${s2.token}` } };
  assert.ok(auth.getSession(req2));
  auth.destroySession(req2);
  assert.equal(auth.getSession(req2), null);

  assert.deepEqual(parseCookies({ headers: { cookie: 'a=1; sm_session=xyz%2B1' } }), { a: '1', sm_session: 'xyz+1' });
  fs.rmSync(dir, { recursive: true, force: true });
});

test('login rate limiter locks IP after 5 failures and resets on clear', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const auth = createAuth(store, {});
  const t0 = 100000;
  for (let i = 0; i < 4; i += 1) {
    const res = auth.recordLoginFailure('10.0.0.5', t0 + i * 1000);
    assert.equal(res.locked, false);
    assert.equal(auth.checkRateLimit('10.0.0.5', t0 + i * 1000).allowed, true);
  }
  const fifth = auth.recordLoginFailure('10.0.0.5', t0 + 5000);
  assert.equal(fifth.locked, true);
  assert.equal(auth.checkRateLimit('10.0.0.5', t0 + 6000).allowed, false);

  auth.clearLoginFailures('10.0.0.5');
  assert.equal(auth.checkRateLimit('10.0.0.5', t0 + 7000).allowed, true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('CSRF middleware enforces X-Requested-With and matching Origin', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const auth = createAuth(store, {});

  function callCsrf(method, headers = {}) {
    let nextCalled = false;
    let statusCode = 200;
    let body = null;
    const req = {
      method,
      get: (k) => headers[k.toLowerCase()] || '',
    };
    const res = {
      status(c) { statusCode = c; return this; },
      json(b) { body = b; return this; },
    };
    auth.requireCsrf(req, res, () => { nextCalled = true; });
    return { nextCalled, statusCode, body };
  }

  assert.equal(callCsrf('GET').nextCalled, true);
  assert.equal(callCsrf('POST', {}).statusCode, 403);
  assert.equal(callCsrf('POST', { 'x-requested-with': 'server-monitor', host: 'vps:3001', origin: 'https://evil.example' }).statusCode, 403);
  assert.equal(callCsrf('POST', { 'x-requested-with': 'server-monitor', host: 'vps:3001', origin: 'http://vps:3001' }).nextCalled, true);
  fs.rmSync(dir, { recursive: true, force: true });
});
