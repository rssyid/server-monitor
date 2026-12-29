'use strict';

const crypto = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const RECOVERY_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

function base32Encode(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[\s=-]+/g, '');
  if (!clean) return Buffer.alloc(0);
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) throw new Error('Invalid Base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function generateSecret(bytes = 20) {
  return base32Encode(crypto.randomBytes(bytes));
}

function hotp(keyBuf, counter, digits = 6) {
  const buf = Buffer.alloc(8);
  let c = BigInt(counter);
  for (let i = 7; i >= 0; i -= 1) {
    buf[i] = Number(c & 0xffn);
    c >>= 8n;
  }
  const hmac = crypto.createHmac('sha1', keyBuf).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (
    ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff)
  ) % (10 ** digits);
  return String(code).padStart(digits, '0');
}

function generateTotp(secret, { stepSec = 30, digits = 6, nowMs = Date.now() } = {}) {
  const key = base32Decode(secret);
  const step = Math.floor(nowMs / 1000 / stepSec);
  return hotp(key, step, digits);
}

function timingSafeStrEqual(a, b) {
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function verifyTotp(secret, code, { stepSec = 30, digits = 6, window = 1, nowMs = Date.now(), lastUsedStep = null } = {}) {
  const token = String(code || '').replace(/\s+/g, '');
  if (!new RegExp(`^\\d{${digits}}$`).test(token)) return { valid: false, step: null };
  let key;
  try {
    key = base32Decode(secret);
  } catch {
    return { valid: false, step: null };
  }
  if (!key.length) return { valid: false, step: null };

  const currentStep = Math.floor(nowMs / 1000 / stepSec);
  for (let delta = -window; delta <= window; delta += 1) {
    const step = currentStep + delta;
    if (step < 0) continue;
    const candidate = hotp(key, step, digits);
    if (timingSafeStrEqual(candidate, token)) {
      if (lastUsedStep !== null && lastUsedStep !== undefined && step <= Number(lastUsedStep)) {
        return { valid: false, step: null, replayed: true };
      }
      return { valid: true, step };
    }
  }
  return { valid: false, step: null };
}

function buildOtpAuthUri({ issuer = 'Server Monitor', account = 'admin', secret, stepSec = 30, digits = 6 } = {}) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const params = new URLSearchParams({
    secret: String(secret || ''),
    issuer: String(issuer || 'Server Monitor'),
    algorithm: 'SHA1',
    digits: String(digits),
    period: String(stepSec),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

function normalizeRecoveryCode(code) {
  return String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function hashRecoveryCode(code, hmacKey) {
  const norm = normalizeRecoveryCode(code);
  return crypto.createHmac('sha256', String(hmacKey || 'sm-recovery')).update(norm).digest('hex');
}

function generateRecoveryCodes(count = 8, hmacKey = '') {
  const codes = [];
  const hashes = [];
  for (let i = 0; i < count; i += 1) {
    const bytes = crypto.randomBytes(8);
    let raw = '';
    for (let j = 0; j < 8; j += 1) {
      raw += RECOVERY_ALPHABET[bytes[j] % RECOVERY_ALPHABET.length];
    }
    const formatted = `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
    codes.push(formatted);
    hashes.push(hashRecoveryCode(formatted, hmacKey));
  }
  return { codes, hashes };
}

function consumeRecoveryCode(input, storedHashes = [], hmacKey = '') {
  const norm = normalizeRecoveryCode(input);
  if (norm.length !== 8 || !Array.isArray(storedHashes) || storedHashes.length === 0) {
    return { valid: false, remainingHashes: storedHashes };
  }
  const target = hashRecoveryCode(norm, hmacKey);
  const idx = storedHashes.findIndex((h) => timingSafeStrEqual(h, target));
  if (idx === -1) return { valid: false, remainingHashes: storedHashes };
  const remainingHashes = storedHashes.slice();
  remainingHashes.splice(idx, 1);
  return { valid: true, remainingHashes };
}

module.exports = {
  base32Encode,
  base32Decode,
  generateSecret,
  generateTotp,
  verifyTotp,
  buildOtpAuthUri,
  generateRecoveryCodes,
  consumeRecoveryCode,
};
