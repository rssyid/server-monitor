'use strict';

const crypto = require('crypto');

const COOKIE_NAME = 'sm_session';
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, keylen: 64 };
const RATE_WINDOW_MS = 15 * 60 * 1000;
const RATE_MAX_FAILURES = 5;
const RATE_LOCK_MS = 15 * 60 * 1000;
const LAST_SEEN_THROTTLE_MS = 60 * 1000;

function hashPassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Password must be a non-empty string');
  }
  const saltHex = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, saltHex, SCRYPT_PARAMS.keylen, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
  });
  return `scrypt$${saltHex}$${derived.toString('hex')}`;
}

function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, saltHex, hashHex] = parts;
  if (!/^[a-f0-9]+$/i.test(saltHex) || !/^[a-f0-9]+$/i.test(hashHex)) return false;
  const expected = Buffer.from(hashHex, 'hex');
  if (expected.length !== SCRYPT_PARAMS.keylen) return false;
  try {
    const derived = crypto.scryptSync(password, saltHex, expected.length, {
      N: SCRYPT_PARAMS.N,
      r: SCRYPT_PARAMS.r,
      p: SCRYPT_PARAMS.p,
    });
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function safeEqualStrings(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function parseCookies(req) {
  const out = {};
  const header = req && req.headers ? req.headers.cookie : '';
  if (!header || typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function createAuth(store, envRef = process.env) {
  const rateState = new Map();

  function isConfigured() {
    const hash = envRef.ADMIN_PASSWORD_HASH;
    return typeof hash === 'string' && hash.startsWith('scrypt$') && hash.split('$').length === 3;
  }

  function getAdminUsername() {
    const name = String(envRef.ADMIN_USERNAME || 'admin').trim();
    return name || 'admin';
  }

  function getSessionTtlMs() {
    const hours = Number(envRef.SESSION_TTL_HOURS);
    const safeHours = Number.isFinite(hours) && hours > 0 ? Math.min(hours, 24 * 30) : 24;
    return Math.round(safeHours * 3600 * 1000);
  }

  function getClientIp(req) {
    return String(req?.ip || req?.socket?.remoteAddress || 'unknown');
  }

  function checkRateLimit(ip, nowMs = Date.now()) {
    const entry = rateState.get(ip);
    if (!entry) return { allowed: true, retryAfterSec: 0 };
    if (entry.lockedUntil > nowMs) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((entry.lockedUntil - nowMs) / 1000)),
      };
    }
    entry.failures = entry.failures.filter((t) => nowMs - t < RATE_WINDOW_MS);
    if (entry.failures.length === 0) {
      rateState.delete(ip);
    }
    return { allowed: true, retryAfterSec: 0 };
  }

  function recordLoginFailure(ip, nowMs = Date.now()) {
    const entry = rateState.get(ip) || { failures: [], lockedUntil: 0 };
    entry.failures = entry.failures.filter((t) => nowMs - t < RATE_WINDOW_MS);
    entry.failures.push(nowMs);
    if (entry.failures.length >= RATE_MAX_FAILURES) {
      entry.lockedUntil = nowMs + RATE_LOCK_MS;
    }
    rateState.set(ip, entry);
    return {
      failures: entry.failures.length,
      locked: entry.lockedUntil > nowMs,
      retryAfterSec: entry.lockedUntil > nowMs ? Math.ceil((entry.lockedUntil - nowMs) / 1000) : 0,
    };
  }

  function clearLoginFailures(ip) {
    rateState.delete(ip);
  }

  function isHttpsRequest(req) {
    if (req?.secure) return true;
    const proto = String(req?.get?.('x-forwarded-proto') || req?.headers?.['x-forwarded-proto'] || '')
      .split(',')[0]
      .trim()
      .toLowerCase();
    return proto === 'https';
  }

  function shouldSetSecureCookie(req) {
    const mode = String(envRef.COOKIE_SECURE || 'auto').trim().toLowerCase();
    if (mode === 'true' || mode === '1') return true;
    if (mode === 'false' || mode === '0') return false;
    return isHttpsRequest(req);
  }

  function isLocalHost(req) {
    const host = String(req?.get?.('host') || req?.headers?.host || '').split(':')[0].toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  }

  function pruneSessions(sessions, nowMs = Date.now()) {
    let changed = false;
    for (const [id, sess] of Object.entries(sessions)) {
      if (!sess || typeof sess !== 'object' || !Number.isFinite(sess.expiresAt) || sess.expiresAt <= nowMs) {
        delete sessions[id];
        changed = true;
      }
    }
    return changed;
  }

  function createSession({ username, ip, userAgent }, nowMs = Date.now()) {
    const sessions = store.readSessions();
    pruneSessions(sessions, nowMs);
    const token = crypto.randomBytes(32).toString('hex');
    const id = sha256Hex(token);
    const expiresAt = nowMs + getSessionTtlMs();
    sessions[id] = {
      username,
      createdAt: nowMs,
      expiresAt,
      lastSeenAt: nowMs,
      ip: String(ip || '').slice(0, 64),
      userAgent: String(userAgent || '').slice(0, 200),
    };
    store.writeSessions(sessions);
    return { token, expiresAt };
  }

  function getSession(req, nowMs = Date.now()) {
    const cookies = parseCookies(req);
    const token = cookies[COOKIE_NAME];
    if (!token || typeof token !== 'string' || token.length < 32) return null;
    const id = sha256Hex(token);
    const sessions = store.readSessions();
    const pruned = pruneSessions(sessions, nowMs);
    const sess = sessions[id];
    if (!sess) {
      if (pruned) store.writeSessions(sessions);
      return null;
    }
    if (nowMs - (sess.lastSeenAt || 0) >= LAST_SEEN_THROTTLE_MS) {
      sess.lastSeenAt = nowMs;
      store.writeSessions(sessions);
    } else if (pruned) {
      store.writeSessions(sessions);
    }
    return { id, ...sess };
  }

  function destroySession(req) {
    const cookies = parseCookies(req);
    const token = cookies[COOKIE_NAME];
    if (!token) return false;
    const id = sha256Hex(token);
    const sessions = store.readSessions();
    if (sessions[id]) {
      delete sessions[id];
      store.writeSessions(sessions);
      return true;
    }
    return false;
  }

  function destroyAllSessions() {
    store.writeSessions({});
  }

  function buildCookieHeader(req, value, maxAgeSec) {
    const parts = [
      `${COOKIE_NAME}=${encodeURIComponent(value)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${Math.max(0, Math.floor(maxAgeSec))}`,
    ];
    if (shouldSetSecureCookie(req)) parts.push('Secure');
    return parts.join('; ');
  }

  function setSessionCookie(req, res, token, maxAgeSec) {
    res.setHeader('Set-Cookie', buildCookieHeader(req, token, maxAgeSec));
  }

  function clearSessionCookie(req, res) {
    res.setHeader('Set-Cookie', buildCookieHeader(req, '', 0));
  }

  function verifyCredentials(username, password) {
    if (!isConfigured()) return false;
    const userOk = safeEqualStrings(username, getAdminUsername());
    const passOk = verifyPassword(password, envRef.ADMIN_PASSWORD_HASH);
    return userOk && passOk;
  }

  function requireAuth(req, res, next) {
    const session = getSession(req);
    if (!session) {
      return res.status(401).json({ error: 'Authentication required.' });
    }
    req.session = session;
    return next();
  }

  function requireCsrf(req, res, next) {
    const method = String(req.method || 'GET').toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return next();
    const xrw = req.get('x-requested-with');
    if (xrw !== 'server-monitor') {
      return res.status(403).json({ error: 'CSRF validation failed: missing X-Requested-With header.' });
    }
    const origin = req.get('origin');
    if (origin) {
      try {
        const originHost = new URL(origin).host;
        const reqHost = req.get('host');
        if (!reqHost || originHost !== reqHost) {
          return res.status(403).json({ error: 'CSRF validation failed: origin mismatch.' });
        }
      } catch {
        return res.status(403).json({ error: 'CSRF validation failed: invalid origin header.' });
      }
    }
    return next();
  }

  return {
    COOKIE_NAME,
    isConfigured,
    getAdminUsername,
    getSessionTtlMs,
    getClientIp,
    checkRateLimit,
    recordLoginFailure,
    clearLoginFailures,
    isHttpsRequest,
    isLocalHost,
    shouldSetSecureCookie,
    verifyCredentials,
    createSession,
    getSession,
    destroySession,
    destroyAllSessions,
    setSessionCookie,
    clearSessionCookie,
    requireAuth,
    requireCsrf,
  };
}

module.exports = {
  COOKIE_NAME,
  hashPassword,
  verifyPassword,
  parseCookies,
  createAuth,
};
