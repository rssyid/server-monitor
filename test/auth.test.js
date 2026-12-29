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

test('auth cookie Secure flag requires TRUST_PROXY=true to trust x-forwarded-proto', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const envRef = { ADMIN_USERNAME: 'admin', ADMIN_PASSWORD_HASH: hashPassword('password123'), COOKIE_SECURE: 'auto' };
  const auth = createAuth(store, envRef);

  const httpReq = { secure: false, get: () => '', headers: {} };
  const httpsProxyReq = { secure: false, get: (h) => (h.toLowerCase() === 'x-forwarded-proto' ? 'https' : ''), headers: {} };

  assert.equal(auth.shouldSetSecureCookie(httpReq), false);
  // Spoofed x-forwarded-proto is ignored without TRUST_PROXY=true
  assert.equal(auth.shouldSetSecureCookie(httpsProxyReq), false);

  envRef.TRUST_PROXY = 'true';
  assert.equal(auth.shouldSetSecureCookie(httpsProxyReq), true);
  assert.equal(auth.shouldSetSecureCookie(httpReq), false);

  envRef.COOKIE_SECURE = 'true';
  assert.equal(auth.shouldSetSecureCookie(httpReq), true);

  envRef.COOKIE_SECURE = 'false';
  assert.equal(auth.shouldSetSecureCookie(httpsProxyReq), false);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('auth sessions persist HMAC-hashed tokens, expire on TTL or idle, and revoke cleanly', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const envRef = {
    ADMIN_USERNAME: 'owner',
    ADMIN_PASSWORD_HASH: hashPassword('correct-horse'),
    SESSION_SECRET: '0123456789abcdef0123456789abcdef',
    SESSION_TTL_HOURS: '2',
    SESSION_IDLE_TIMEOUT_MIN: '30',
  };
  const auth = createAuth(store, envRef);
  const cfg = store.readConfig();
  cfg.security.idleTimeoutMin = 30;
  store.writeConfig(cfg);

  const { token, csrfToken, isNewIp } = auth.createSession({ username: 'owner', ip: '1.2.3.4', userAgent: 'test' }, 1000);
  assert.ok(csrfToken && csrfToken.length === 48);
  assert.equal(isNewIp, false);
  const rawSessions = fs.readFileSync(store.sessionsFile, 'utf8');
  assert.equal(rawSessions.includes(token), false, 'raw session token must never be persisted');

  const req = { headers: { cookie: `sm_session=${token}` } };
  assert.equal(auth.getSession(req, 2000).username, 'owner');
  // Idle timeout triggers after 30 minutes without activity
  assert.equal(auth.getSession(req, 2000 + 30 * 60 * 1000 + 1), null);

  // Changing SESSION_SECRET invalidates existing HMAC-hashed sessions
  const sKeep = auth.createSession({ username: 'owner', ip: '1.2.3.4', userAgent: 'ua-1' }, 10000);
  const otherAuth = createAuth(store, { ...envRef, SESSION_SECRET: 'fedcba9876543210fedcba9876543210' });
  assert.equal(otherAuth.getSession({ headers: { cookie: `sm_session=${sKeep.token}` } }, 11000), null);

  // Session listing, single revoke, and revoke-others
  const sNewIp = auth.createSession({ username: 'owner', ip: '9.8.7.6', userAgent: 'ua-2' }, 12000);
  assert.equal(sNewIp.isNewIp, true);
  const sThird = auth.createSession({ username: 'owner', ip: '1.2.3.4', userAgent: 'ua-3' }, 13000);
  const curSess = auth.getSession({ headers: { cookie: `sm_session=${sKeep.token}` } }, 14000);
  const list = auth.listSessions(curSess.id, 14000);
  assert.equal(list.length, 3);
  assert.equal(list[0].isCurrent, true);

  const thirdSess = auth.getSession({ headers: { cookie: `sm_session=${sThird.token}` } }, 14000);
  assert.equal(auth.revokeSessionByPrefix(thirdSess.id.slice(0, 10)), true);
  assert.equal(auth.getSession({ headers: { cookie: `sm_session=${sThird.token}` } }, 14000), null);

  const removed = auth.revokeOtherSessions(curSess.id);
  assert.equal(removed, 1);
  assert.equal(auth.getSession({ headers: { cookie: `sm_session=${sNewIp.token}` } }, 14000), null);
  assert.ok(auth.getSession({ headers: { cookie: `sm_session=${sKeep.token}` } }, 14000));

  auth.destroySession({ headers: { cookie: `sm_session=${sKeep.token}` } });
  assert.equal(auth.getSession({ headers: { cookie: `sm_session=${sKeep.token}` } }, 14000), null);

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

test('CSRF middleware enforces X-Requested-With, Sec-Fetch-Site, Origin/Referer, and per-session X-CSRF-Token', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const auth = createAuth(store, {});

  function callCsrf(method, headers = {}, session = null) {
    let nextCalled = false;
    let statusCode = 200;
    let body = null;
    const req = {
      method,
      session,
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
  assert.equal(callCsrf('POST', { 'x-requested-with': 'server-monitor', host: 'vps:3001', referer: 'https://evil.example/page' }).statusCode, 403);
  assert.equal(callCsrf('POST', { 'x-requested-with': 'server-monitor', host: 'vps:3001', 'sec-fetch-site': 'cross-site' }).statusCode, 403);
  assert.equal(callCsrf('POST', { 'x-requested-with': 'server-monitor', host: 'vps:3001', origin: 'http://vps:3001', 'sec-fetch-site': 'same-origin' }).nextCalled, true);

  const sess = { csrfToken: 'tok-abc-123' };
  assert.equal(callCsrf('POST', { 'x-requested-with': 'server-monitor', host: 'vps:3001' }, sess).statusCode, 403);
  assert.equal(callCsrf('POST', { 'x-requested-with': 'server-monitor', host: 'vps:3001', 'x-csrf-token': 'wrong' }, sess).statusCode, 403);
  assert.equal(callCsrf('POST', { 'x-requested-with': 'server-monitor', host: 'vps:3001', 'x-csrf-token': 'tok-abc-123' }, sess).nextCalled, true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('TOTP challenges bind to IP, expire, and lock after 5 attempts', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const auth = createAuth(store, {});
  const t0 = 500000;
  const ch = auth.createTotpChallenge({ username: 'admin', ip: '10.0.0.1', userAgent: 'ua' }, t0);
  assert.equal(auth.peekTotpChallenge(ch.challengeToken, '10.0.0.2', t0 + 1000).ok, false);
  assert.equal(auth.peekTotpChallenge(ch.challengeToken, '10.0.0.1', t0 + 1000).ok, true);
  for (let i = 0; i < 5; i += 1) auth.recordTotpChallengeFailure(ch.challengeToken);
  assert.equal(auth.peekTotpChallenge(ch.challengeToken, '10.0.0.1', t0 + 2000).ok, false);
  assert.equal(auth.peekTotpChallenge('expired', '10.0.0.1', t0).ok, false);
  const ch2 = auth.createTotpChallenge({ username: 'admin', ip: '10.0.0.1', userAgent: 'ua' }, t0);
  assert.equal(auth.peekTotpChallenge(ch2.challengeToken, '10.0.0.1', t0 + 3 * 60 * 1000 + 1).ok, false);
  fs.rmSync(dir, { recursive: true, force: true });
});
