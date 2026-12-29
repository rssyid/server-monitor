'use strict';

const crypto = require('crypto');

const COOKIE_NAME = 'sm_session';
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, keylen: 64 };
const RATE_WINDOW_MS = 15 * 60 * 1000;
const RATE_MAX_FAILURES = 5;
const RATE_LOCK_MS = 15 * 60 * 1000;
const RATE_MAX_KEYS = 2000;
const LAST_SEEN_THROTTLE_MS = 60 * 1000;
const TOTP_CHALLENGE_TTL_MS = 3 * 60 * 1000;
const TOTP_CHALLENGE_MAX_ATTEMPTS = 5;
const TOTP_CHALLENGE_MAX_ENTRIES = 500;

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

function parseScryptHash(storedHash) {
  if (typeof storedHash !== 'string') return null;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return null;
  const [, saltHex, hashHex] = parts;
  if (!/^[a-f0-9]+$/i.test(saltHex) || !/^[a-f0-9]+$/i.test(hashHex)) return null;
  const expected = Buffer.from(hashHex, 'hex');
  if (expected.length !== SCRYPT_PARAMS.keylen) return null;
  return { saltHex, expected };
}

function verifyPassword(password, storedHash) {
  if (typeof password !== 'string') return false;
  const parsed = parseScryptHash(storedHash);
  if (!parsed) return false;
  try {
    const derived = crypto.scryptSync(password, parsed.saltHex, parsed.expected.length, {
      N: SCRYPT_PARAMS.N,
      r: SCRYPT_PARAMS.r,
      p: SCRYPT_PARAMS.p,
    });
    return crypto.timingSafeEqual(derived, parsed.expected);
  } catch {
    return false;
  }
}

function verifyPasswordAsync(password, storedHash) {
  return new Promise((resolve) => {
    if (typeof password !== 'string') {
      resolve(false);
      return;
    }
    const parsed = parseScryptHash(storedHash);
    if (!parsed) {
      resolve(false);
      return;
    }
    crypto.scrypt(
      password,
      parsed.saltHex,
      parsed.expected.length,
      { N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      (err, derived) => {
        if (err) {
          resolve(false);
          return;
        }
        try {
          resolve(crypto.timingSafeEqual(derived, parsed.expected));
        } catch {
          resolve(false);
        }
      },
    );
  });
}

function safeEqualStrings(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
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
  const totpChallenges = new Map();
  const ephemeralSecret = crypto.randomBytes(32).toString('hex');

  function hasSessionSecret() {
    return typeof envRef.SESSION_SECRET === 'string' && envRef.SESSION_SECRET.trim().length >= 16;
  }

  function getSessionSecret() {
    const s = typeof envRef.SESSION_SECRET === 'string' ? envRef.SESSION_SECRET.trim() : '';
    return s.length > 0 ? s : ephemeralSecret;
  }

  function hashSessionToken(token) {
    return crypto.createHmac('sha256', getSessionSecret()).update(String(token)).digest('hex');
  }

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

  function getIdleTimeoutMs() {
    const cfgIdle = Number(store?.readConfig?.()?.security?.idleTimeoutMin);
    if (Number.isFinite(cfgIdle)) {
      return cfgIdle > 0 ? cfgIdle * 60 * 1000 : 0;
    }
    const envIdle = Number(envRef.SESSION_IDLE_TIMEOUT_MIN);
    if (Number.isFinite(envIdle)) {
      return envIdle > 0 ? envIdle * 60 * 1000 : 0;
    }
    return 480 * 60 * 1000;
  }

  function getClientIp(req) {
    return String(req?.ip || req?.socket?.remoteAddress || 'unknown');
  }

  function pruneRateState(nowMs) {
    if (rateState.size < RATE_MAX_KEYS) return;
    for (const [ip, entry] of rateState.entries()) {
      const alive = (entry.failures || []).filter((t) => nowMs - t < RATE_WINDOW_MS);
      if (alive.length === 0 && entry.lockedUntil <= nowMs) rateState.delete(ip);
      else entry.failures = alive;
    }
    while (rateState.size >= RATE_MAX_KEYS) {
      const oldest = rateState.keys().next().value;
      if (oldest === undefined) break;
      rateState.delete(oldest);
    }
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
    if (!rateState.has(ip)) pruneRateState(nowMs);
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
    // Strictly trust X-Forwarded-Proto only when TRUST_PROXY=true
    if (String(envRef.TRUST_PROXY || '').toLowerCase() === 'true') {
      const proto = String(req?.get?.('x-forwarded-proto') || req?.headers?.['x-forwarded-proto'] || '')
        .split(',')[0]
        .trim()
        .toLowerCase();
      return proto === 'https';
    }
    return false;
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
    const idleMs = getIdleTimeoutMs();
    let changed = false;
    for (const [id, sess] of Object.entries(sessions)) {
      if (!sess || typeof sess !== 'object' || !Number.isFinite(sess.expiresAt) || sess.expiresAt <= nowMs) {
        delete sessions[id];
        changed = true;
        continue;
      }
      if (idleMs > 0) {
        const lastActive = Number.isFinite(sess.lastSeenAt) ? sess.lastSeenAt : sess.createdAt;
        if (Number.isFinite(lastActive) && nowMs - lastActive > idleMs) {
          delete sessions[id];
          changed = true;
        }
      }
    }
    return changed;
  }

  function createSession({ username, ip, userAgent }, nowMs = Date.now()) {
    const sessions = store.readSessions();
    pruneSessions(sessions, nowMs);
    const token = crypto.randomBytes(32).toString('hex');
    const csrfToken = crypto.randomBytes(24).toString('hex');
    const id = hashSessionToken(token);
    const expiresAt = nowMs + getSessionTtlMs();
    const ipStr = String(ip || '').slice(0, 64);
    const knownIps = new Set(Object.values(sessions).map((s) => s && s.ip).filter(Boolean));
    const isNewIp = knownIps.size > 0 && ipStr && !knownIps.has(ipStr);

    sessions[id] = {
      username,
      csrfToken,
      createdAt: nowMs,
      expiresAt,
      lastSeenAt: nowMs,
      ip: ipStr,
      userAgent: String(userAgent || '').slice(0, 200),
    };
    store.writeSessions(sessions);
    return { token, csrfToken, expiresAt, isNewIp };
  }

  function getSession(req, nowMs = Date.now()) {
    const cookies = parseCookies(req);
    const token = cookies[COOKIE_NAME];
    if (!token || typeof token !== 'string' || token.length < 32) return null;
    const id = hashSessionToken(token);
    const sessions = store.readSessions();
    const pruned = pruneSessions(sessions, nowMs);
    const sess = sessions[id];
    if (!sess) {
      if (pruned) store.writeSessions(sessions);
      return null;
    }
    let dirty = pruned;
    if (!sess.csrfToken) {
      sess.csrfToken = crypto.randomBytes(24).toString('hex');
      dirty = true;
    }
    if (nowMs - (sess.lastSeenAt || 0) >= LAST_SEEN_THROTTLE_MS) {
      sess.lastSeenAt = nowMs;
      dirty = true;
    }
    if (dirty) store.writeSessions(sessions);
    return { id, ...sess };
  }

  function listSessions(currentSessionId = null, nowMs = Date.now()) {
    const sessions = store.readSessions();
    if (pruneSessions(sessions, nowMs)) store.writeSessions(sessions);
    return Object.entries(sessions)
      .map(([id, sess]) => ({
        idPrefix: id.slice(0, 10),
        isCurrent: Boolean(currentSessionId && id === currentSessionId),
        username: sess.username,
        ip: sess.ip || '',
        userAgent: sess.userAgent || '',
        createdAt: sess.createdAt,
        lastSeenAt: sess.lastSeenAt,
        expiresAt: sess.expiresAt,
      }))
      .sort((a, b) => (b.isCurrent - a.isCurrent) || ((b.lastSeenAt || 0) - (a.lastSeenAt || 0)));
  }

  function revokeSessionByPrefix(prefix) {
    const p = String(prefix || '').trim().toLowerCase();
    if (!/^[a-f0-9]{8,16}$/.test(p)) return false;
    const sessions = store.readSessions();
    const matchKey = Object.keys(sessions).find((k) => k.startsWith(p));
    if (!matchKey) return false;
    delete sessions[matchKey];
    store.writeSessions(sessions);
    return true;
  }

  function revokeOtherSessions(currentSessionId) {
    const sessions = store.readSessions();
    let removed = 0;
    for (const id of Object.keys(sessions)) {
      if (id !== currentSessionId) {
        delete sessions[id];
        removed += 1;
      }
    }
    store.writeSessions(sessions);
    return removed;
  }

  function destroySession(req) {
    const cookies = parseCookies(req);
    const token = cookies[COOKIE_NAME];
    if (!token) return false;
    const id = hashSessionToken(token);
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

  function createTotpChallenge({ username, ip, userAgent }, nowMs = Date.now()) {
    for (const [k, v] of totpChallenges.entries()) {
      if (nowMs >= v.expiresAt) totpChallenges.delete(k);
    }
    while (totpChallenges.size >= TOTP_CHALLENGE_MAX_ENTRIES) {
      const oldest = totpChallenges.keys().next().value;
      if (oldest === undefined) break;
      totpChallenges.delete(oldest);
    }
    const challengeToken = crypto.randomBytes(24).toString('hex');
    const expiresAt = nowMs + TOTP_CHALLENGE_TTL_MS;
    totpChallenges.set(hashSessionToken(challengeToken), {
      username,
      ip: String(ip || ''),
      userAgent: String(userAgent || '').slice(0, 200),
      attempts: 0,
      expiresAt,
    });
    return { challengeToken, expiresAt };
  }

  function peekTotpChallenge(challengeToken, ip, nowMs = Date.now()) {
    if (!challengeToken || typeof challengeToken !== 'string') return { ok: false, error: 'Missing challenge token.' };
    const key = hashSessionToken(challengeToken);
    const ch = totpChallenges.get(key);
    if (!ch || nowMs >= ch.expiresAt) {
      totpChallenges.delete(key);
      return { ok: false, error: 'Verification challenge expired. Please sign in again.' };
    }
    if (ch.ip !== String(ip || '')) {
      return { ok: false, error: 'Verification challenge IP mismatch.' };
    }
    if (ch.attempts >= TOTP_CHALLENGE_MAX_ATTEMPTS) {
      totpChallenges.delete(key);
      return { ok: false, error: 'Too many invalid 2FA attempts. Please sign in again.' };
    }
    return { ok: true, key, challenge: ch };
  }

  function recordTotpChallengeFailure(challengeToken) {
    if (!challengeToken) return;
    const key = hashSessionToken(challengeToken);
    const ch = totpChallenges.get(key);
    if (!ch) return;
    ch.attempts += 1;
    if (ch.attempts >= TOTP_CHALLENGE_MAX_ATTEMPTS) totpChallenges.delete(key);
  }

  function consumeTotpChallenge(challengeToken) {
    if (!challengeToken) return;
    totpChallenges.delete(hashSessionToken(challengeToken));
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

  async function verifyCredentialsAsync(username, password) {
    if (!isConfigured()) return false;
    const userOk = safeEqualStrings(username, getAdminUsername());
    const passOk = await verifyPasswordAsync(password, envRef.ADMIN_PASSWORD_HASH);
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
    const fetchSite = String(req.get('sec-fetch-site') || '').trim().toLowerCase();
    if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
      return res.status(403).json({ error: 'CSRF validation failed: cross-site request blocked.' });
    }
    const reqHost = req.get('host');
    const origin = req.get('origin');
    const referer = req.get('referer');
    if (origin) {
      try {
        const originHost = new URL(origin).host;
        if (!reqHost || originHost !== reqHost) {
          return res.status(403).json({ error: 'CSRF validation failed: origin mismatch.' });
        }
      } catch {
        return res.status(403).json({ error: 'CSRF validation failed: invalid origin header.' });
      }
    } else if (referer) {
      try {
        const refererHost = new URL(referer).host;
        if (!reqHost || refererHost !== reqHost) {
          return res.status(403).json({ error: 'CSRF validation failed: referer mismatch.' });
        }
      } catch {
        return res.status(403).json({ error: 'CSRF validation failed: invalid referer header.' });
      }
    }
    // Enforce per-session cryptographic CSRF token on authenticated mutating requests
    if (req.session && req.session.csrfToken) {
      const tokenHeader = String(req.get('x-csrf-token') || '');
      if (!tokenHeader || !safeEqualStrings(tokenHeader, req.session.csrfToken)) {
        return res.status(403).json({ error: 'CSRF validation failed: invalid or missing X-CSRF-Token header.' });
      }
    }
    return next();
  }

  return {
    COOKIE_NAME,
    hasSessionSecret,
    getSessionSecret,
    isConfigured,
    getAdminUsername,
    getSessionTtlMs,
    getIdleTimeoutMs,
    getClientIp,
    checkRateLimit,
    recordLoginFailure,
    clearLoginFailures,
    isHttpsRequest,
    isLocalHost,
    shouldSetSecureCookie,
    verifyCredentials,
    verifyCredentialsAsync,
    createSession,
    getSession,
    listSessions,
    revokeSessionByPrefix,
    revokeOtherSessions,
    destroySession,
    destroyAllSessions,
    createTotpChallenge,
    peekTotpChallenge,
    recordTotpChallengeFailure,
    consumeTotpChallenge,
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
  verifyPasswordAsync,
  safeEqualStrings,
  parseCookies,
  createAuth,
};
