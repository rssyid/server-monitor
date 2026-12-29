'use strict';

const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');

const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

function securityHeadersMiddleware(auth) {
  return (req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Content-Security-Policy', CSP_POLICY);
    if (auth && typeof auth.isHttpsRequest === 'function' && auth.isHttpsRequest(req)) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  };
}

function normalizeIp(raw) {
  let ip = String(raw || '').trim();
  if (!ip) return '';
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);
  if (ip.toLowerCase().startsWith('::ffff:')) {
    const tail = ip.slice(7);
    if (net.isIPv4(tail)) return tail;
  }
  return ip.toLowerCase();
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + (parts[3] >>> 0)) >>> 0;
}

function expandIpv6(ip) {
  if (!net.isIPv6(ip)) return null;
  let addr = ip.toLowerCase();
  // Convert trailing IPv4-embedded notation if present
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.includes('.')) {
    const tail = addr.slice(lastColon + 1);
    const v4 = ipv4ToInt(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && missing < 0) return null;
  const groups = halves.length === 2
    ? [...left, ...Array(missing).fill('0'), ...right]
    : left;
  if (groups.length !== 8) return null;
  let big = 0n;
  for (const g of groups) {
    const val = parseInt(g || '0', 16);
    if (!Number.isFinite(val) || val < 0 || val > 0xffff) return null;
    big = (big << 16n) | BigInt(val);
  }
  return big;
}

function isLoopbackIp(ip) {
  const norm = normalizeIp(ip);
  if (norm === '::1') return true;
  if (net.isIPv4(norm)) {
    const val = ipv4ToInt(norm);
    return val !== null && (val >>> 24) === 127;
  }
  return false;
}

function parseAllowedIps(raw) {
  if (!raw || typeof raw !== 'string') return [];
  const rules = [];
  for (const token of raw.split(',')) {
    const entry = token.trim();
    if (!entry) continue;
    const slashIdx = entry.indexOf('/');
    if (slashIdx === -1) {
      const ip = normalizeIp(entry);
      if (net.isIPv4(ip)) rules.push({ type: 'v4', base: ipv4ToInt(ip), mask: 0xffffffff, raw: entry });
      else if (net.isIPv6(ip)) rules.push({ type: 'v6', base: expandIpv6(ip), bits: 128, raw: entry });
      continue;
    }
    const ipPart = normalizeIp(entry.slice(0, slashIdx));
    const prefixStr = entry.slice(slashIdx + 1).trim();
    if (!/^\d+$/.test(prefixStr)) continue;
    const bits = Number(prefixStr);
    if (net.isIPv4(ipPart) && bits >= 0 && bits <= 32) {
      const mask = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
      rules.push({ type: 'v4', base: (ipv4ToInt(ipPart) & mask) >>> 0, mask, raw: entry });
    } else if (net.isIPv6(ipPart) && bits >= 0 && bits <= 128) {
      const full = expandIpv6(ipPart);
      if (full !== null) {
        const shift = BigInt(128 - bits);
        const mask = bits === 0 ? 0n : (((1n << 128n) - 1n) >> shift) << shift;
        rules.push({ type: 'v6', base: full & mask, mask, bits, raw: entry });
      }
    }
  }
  return rules;
}

function isIpAllowed(ip, rules) {
  if (!Array.isArray(rules) || rules.length === 0) return true;
  const norm = normalizeIp(ip);
  if (!norm) return false;
  const isV4 = net.isIPv4(norm);
  const isV6 = net.isIPv6(norm);
  if (!isV4 && !isV6) return false;

  const v4Val = isV4 ? ipv4ToInt(norm) : null;
  const v6Val = isV6 ? expandIpv6(norm) : null;

  for (const r of rules) {
    if (r.type === 'v4' && isV4) {
      if (((v4Val & r.mask) >>> 0) === r.base) return true;
    } else if (r.type === 'v6' && isV6) {
      const mask = r.bits === 128 ? ((1n << 128n) - 1n) : r.mask;
      if ((v6Val & mask) === r.base) return true;
    }
    // Loopback equivalence between 127.0.0.1 and ::1 for single-host loopback rules
    if (isLoopbackIp(norm)) {
      if (r.type === 'v4' && r.mask === 0xffffffff && (r.base >>> 24) === 127) return true;
      if (r.type === 'v6' && r.bits === 128 && r.base === 1n) return true;
    }
  }
  return false;
}

function createIpAllowlistMiddleware({ envRef = process.env, auth, store, notify } = {}) {
  const alertGuard = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 3, maxKeys: 500 });
  return (req, res, next) => {
    const raw = String(envRef.ADMIN_ALLOWED_IPS || '').trim();
    if (!raw) return next();
    const rules = parseAllowedIps(raw);
    if (rules.length === 0) return next();
    const ip = auth && typeof auth.getClientIp === 'function'
      ? auth.getClientIp(req)
      : String(req.ip || req.socket?.remoteAddress || '');
    if (isIpAllowed(ip, rules)) return next();

    try {
      store?.writeAudit({
        actor: 'anonymous',
        ip,
        action: 'security.ip_blocked',
        target: req.originalUrl || req.path || 'admin',
        status: 'blocked',
        detail: 'IP outside ADMIN_ALLOWED_IPS',
      });
    } catch { /* ignore */ }

    if (notify && typeof notify.notifySecurity === 'function') {
      const check = alertGuard.check(normalizeIp(ip) || 'unknown');
      if (check.allowed) {
        notify.notifySecurity('Blocked IP access attempt', [
          `IP: ${ip}`,
          `Path: ${req.originalUrl || req.path}`,
          'Reason: Not in ADMIN_ALLOWED_IPS',
        ]).catch(() => {});
      }
    }
    return res.status(403).json({ error: 'Access denied: your IP address is not in ADMIN_ALLOWED_IPS.' });
  };
}

function createRateLimiter({ windowMs = 60 * 1000, max = 60, maxKeys = 5000 } = {}) {
  const buckets = new Map();

  function prune(nowMs) {
    if (buckets.size < maxKeys) return;
    for (const [k, list] of buckets.entries()) {
      const alive = list.filter((t) => nowMs - t < windowMs);
      if (alive.length === 0) buckets.delete(k);
      else buckets.set(k, alive);
    }
    while (buckets.size >= maxKeys) {
      const oldest = buckets.keys().next().value;
      if (oldest === undefined) break;
      buckets.delete(oldest);
    }
  }

  function check(key, nowMs = Date.now()) {
    const k = String(key || 'unknown');
    const prev = buckets.get(k);
    const list = prev ? prev.filter((t) => nowMs - t < windowMs) : [];
    if (list.length >= max) {
      const oldest = list[0];
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (nowMs - oldest)) / 1000));
      buckets.set(k, list);
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    if (!prev) prune(nowMs);
    list.push(nowMs);
    buckets.set(k, list);
    return { allowed: true, remaining: Math.max(0, max - list.length), retryAfterSec: 0 };
  }

  function middleware(keyFn) {
    return (req, res, next) => {
      const key = typeof keyFn === 'function' ? keyFn(req) : (req.ip || req.socket?.remoteAddress || 'unknown');
      const result = check(key);
      if (!result.allowed) {
        res.set('Retry-After', String(result.retryAfterSec));
        return res.status(429).json({
          error: `Rate limit exceeded. Try again in ${result.retryAfterSec}s.`,
          retryAfterSec: result.retryAfterSec,
        });
      }
      return next();
    };
  }

  function reset(key) {
    if (key === undefined) buckets.clear();
    else buckets.delete(String(key));
  }

  return { check, middleware, reset, size: () => buckets.size };
}

function createReplayGuard({ ttlMs = 15 * 60 * 1000, maxEntries = 2000 } = {}) {
  const seen = new Map();

  function prune(nowMs) {
    for (const [id, ts] of seen.entries()) {
      if (nowMs - ts >= ttlMs) seen.delete(id);
    }
    while (seen.size >= maxEntries) {
      const oldest = seen.keys().next().value;
      if (oldest === undefined) break;
      seen.delete(oldest);
    }
  }

  function seenOrRecord(id, nowMs = Date.now()) {
    const key = String(id || '').trim();
    if (!key) return false;
    const prev = seen.get(key);
    if (prev !== undefined && nowMs - prev < ttlMs) {
      return true;
    }
    if (seen.size >= maxEntries) prune(nowMs);
    seen.set(key, nowMs);
    return false;
  }

  return { seenOrRecord, size: () => seen.size };
}

function validateProbeTarget(urlStr) {
  let parsed;
  try {
    parsed = new URL(String(urlStr || '').trim());
  } catch {
    return { ok: false, error: 'Invalid URL' };
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { ok: false, error: 'URL must use http:// or https://' };
  }
  const host = normalizeIp(parsed.hostname);
  if (!host) return { ok: false, error: 'Missing hostname' };

  const blockedHosts = new Set([
    'metadata.google.internal',
    'metadata.goog',
    'metadata',
    'instance-data',
    '0.0.0.0',
    '::',
  ]);
  if (blockedHosts.has(host)) {
    return { ok: false, error: `Blocked probe host (${host})` };
  }

  if (net.isIPv4(host)) {
    const val = ipv4ToInt(host);
    // Block 169.254.0.0/16 (link-local & cloud metadata) and 0.0.0.0/8
    if (val !== null && (((val >>> 16) === 0xa9fe) || ((val >>> 24) === 0))) {
      return { ok: false, error: `Blocked link-local/metadata IP (${host})` };
    }
  } else if (net.isIPv6(host)) {
    const big = expandIpv6(host);
    if (big !== null) {
      if (big === 0n) return { ok: false, error: `Blocked unspecified IPv6 (${host})` };
      // Block fe80::/10 link-local
      if ((big >> 118n) === 0x3fan) {
        return { ok: false, error: `Blocked link-local IPv6 (${host})` };
      }
    }
  }

  return { ok: true, error: null, url: parsed.toString() };
}

const SENSITIVE_KEY_PART = '(?:[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASS(?:WORD)?|PWD|AUTH|PRIVATE|COOKIE|CREDENTIAL|DATABASE_URL|DSN|WEBHOOK)[A-Z0-9_]*)';
const SENSITIVE_ASSIGN_RE = new RegExp(`(\\b${SENSITIVE_KEY_PART}\\s*[=:]\\s*)(?:"[^"]*"|'[^']*'|[^\\s,;]+)`, 'gi');

function redactSecrets(input) {
  if (input === null || input === undefined) return '';
  let text = String(input);
  if (!text) return '';
  // Telegram bot tokens in URLs or plain text
  text = text.replace(/\bbot(\d{6,}):([A-Za-z0-9_-]{20,})\b/g, 'bot$1:[REDACTED]');
  // GitHub tokens
  text = text.replace(/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b/g, '$1_[REDACTED]');
  text = text.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, 'github_pat_[REDACTED]');
  // OpenAI / API style sk- tokens
  text = text.replace(/\bsk-[A-Za-z0-9_-]{16,}\b/g, 'sk-[REDACTED]');
  // Bearer headers
  text = text.replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1[REDACTED]');
  // URL embedded credentials https://user:pass@host
  text = text.replace(/(https?:\/\/[^/\s:@]+):([^/\s@]+)@/gi, '$1:[REDACTED]@');
  // Sensitive KEY=value assignments
  text = text.replace(SENSITIVE_ASSIGN_RE, '$1[REDACTED]');
  return text;
}

function deriveAesKey(keyMaterial) {
  return crypto.createHash('sha256').update(String(keyMaterial || '')).digest();
}

function encryptSecret(plaintext, keyMaterial) {
  const key = deriveAesKey(keyMaterial);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
}

function decryptSecret(payload, keyMaterial) {
  const raw = String(payload || '');
  if (!raw.startsWith('enc:v1:')) return null;
  const parts = raw.split(':');
  if (parts.length !== 5) return null;
  try {
    const iv = Buffer.from(parts[2], 'hex');
    const tag = Buffer.from(parts[3], 'hex');
    const ct = Buffer.from(parts[4], 'hex');
    const key = deriveAesKey(keyMaterial);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

function evaluateSecurityPosture({ req, auth, store, envRef = process.env, bot, envFilePath }) {
  const cfg = store.readConfig();
  const items = [];

  const isHttps = Boolean(req && auth?.isHttpsRequest?.(req));
  const isLocal = Boolean(req && auth?.isLocalHost?.(req));
  const trustProxy = String(envRef.TRUST_PROXY || '').toLowerCase() === 'true';
  items.push({
    id: 'https',
    label: 'HTTPS & Proxy Trust',
    status: isHttps ? 'ok' : (isLocal ? 'watch' : 'high'),
    detail: isHttps
      ? (trustProxy ? 'Active via HTTPS (TRUST_PROXY=true)' : 'Direct HTTPS connection')
      : (isLocal ? 'Localhost HTTP (OK for dev; use Caddy HTTPS in production)' : 'Plain HTTP detected — place behind Caddy HTTPS with TRUST_PROXY=true'),
  });

  const totpEnabled = Boolean(cfg.security?.totp?.enabled);
  items.push({
    id: 'totp',
    label: 'Two-Factor Auth (TOTP)',
    status: totpEnabled ? 'ok' : 'watch',
    detail: totpEnabled
      ? `Enabled (${(cfg.security.totp.recoveryHashes || []).length} recovery code(s) left)`
      : 'Not enabled — enable TOTP below for maximum login security',
  });

  const hasSecret = Boolean(auth?.hasSessionSecret?.());
  items.push({
    id: 'session_secret',
    label: 'SESSION_SECRET',
    status: hasSecret ? 'ok' : 'high',
    detail: hasSecret
      ? 'Configured — sessions HMAC-signed and TOTP encrypted at rest'
      : 'Missing in .env — sessions use an ephemeral key (run npm run setup-auth)',
  });

  const cookieMode = String(envRef.COOKIE_SECURE || 'auto').toLowerCase();
  items.push({
    id: 'cookie_secure',
    label: 'Cookie Secure Mode',
    status: cookieMode === 'true' ? 'ok' : (cookieMode === 'auto' ? (isHttps ? 'ok' : 'watch') : 'high'),
    detail: `COOKIE_SECURE=${cookieMode} (HttpOnly + SameSite=Lax + per-session X-CSRF-Token)`,
  });

  const ipRaw = String(envRef.ADMIN_ALLOWED_IPS || '').trim();
  const ipRules = parseAllowedIps(ipRaw);
  items.push({
    id: 'ip_allowlist',
    label: 'IP Allowlist',
    status: ipRules.length > 0 ? 'ok' : 'watch',
    detail: ipRules.length > 0
      ? `Restricting login & admin API to ${ipRules.length} rule(s)`
      : 'Not configured (ADMIN_ALLOWED_IPS empty — any IP can reach login)',
  });

  const targetEnvPath = envFilePath || path.join(path.dirname(store.rootDir), '.env');
  let envModeStatus = 'watch';
  let envModeDetail = '.env file not present';
  try {
    const st = fs.statSync(targetEnvPath);
    const mode = st.mode & 0o777;
    const worldOrGroup = (mode & 0o077) !== 0;
    envModeStatus = worldOrGroup ? 'high' : 'ok';
    envModeDetail = `.env permissions 0${mode.toString(8)}${worldOrGroup ? ' — run chmod 600 .env' : ' (owner-only)'}`;
  } catch {
    envModeStatus = 'watch';
    envModeDetail = 'Could not inspect .env permissions';
  }
  items.push({ id: 'env_perms', label: '.env Permissions', status: envModeStatus, detail: envModeDetail });

  const botStatus = bot ? bot.getStatus() : null;
  items.push({
    id: 'bot_auth',
    label: 'Telegram Bot Lock',
    status: !botStatus?.configured ? 'watch' : (botStatus.allowedCount > 0 ? 'ok' : 'high'),
    detail: !botStatus?.configured
      ? 'Bot not configured (set TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID)'
      : `Locked to ${botStatus.allowedCount} numeric ID(s) · mode=${botStatus.mode} · mutations=${botStatus.allowMutations ? '2-step confirm' : 'disabled'}`,
  });

  const rootsRaw = String(envRef.CONFIG_ALLOWED_ROOTS || '').trim();
  items.push({
    id: 'allowed_roots',
    label: 'Config Allowed Roots',
    status: 'ok',
    detail: rootsRaw ? `Scoped to ${rootsRaw}` : 'Default roots ($HOME, /var/www, /etc/caddy)',
  });

  return items;
}

module.exports = {
  CSP_POLICY,
  securityHeadersMiddleware,
  normalizeIp,
  parseAllowedIps,
  isIpAllowed,
  createIpAllowlistMiddleware,
  createRateLimiter,
  createReplayGuard,
  validateProbeTarget,
  redactSecrets,
  encryptSecret,
  decryptSecret,
  evaluateSecurityPosture,
};
