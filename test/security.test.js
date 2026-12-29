'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  parseAllowedIps,
  isIpAllowed,
  validateProbeTarget,
  redactSecrets,
  encryptSecret,
  decryptSecret,
  createRateLimiter,
  createReplayGuard,
} = require('../lib/security');
const totp = require('../lib/totp');
const { encodeQrMatrix, renderQrSvg } = require('../lib/qr');
const configs = require('../lib/configs');
const { createStore } = require('../lib/store');

test('IP allowlist matches IPv4, CIDR, IPv6, ::ffff: mapped, and loopback equivalence', () => {
  const rules = parseAllowedIps('192.168.10.0/24, 203.0.113.5, 2001:db8::/32, 127.0.0.1');
  assert.equal(rules.length, 4);
  assert.equal(isIpAllowed('192.168.10.42', rules), true);
  assert.equal(isIpAllowed('::ffff:192.168.10.7', rules), true);
  assert.equal(isIpAllowed('192.168.11.1', rules), false);
  assert.equal(isIpAllowed('203.0.113.5', rules), true);
  assert.equal(isIpAllowed('203.0.113.6', rules), false);
  assert.equal(isIpAllowed('2001:db8::abcd', rules), true);
  assert.equal(isIpAllowed('2001:db9::1', rules), false);
  assert.equal(isIpAllowed('::1', rules), true);
  assert.equal(isIpAllowed('127.0.0.1', rules), true);
  assert.equal(isIpAllowed('10.20.30.40', rules), false);
  // Empty allowlist permits all
  assert.equal(isIpAllowed('8.8.8.8', []), true);
});

test('validateProbeTarget blocks cloud metadata and link-local hosts while allowing localhost and public URLs', () => {
  assert.equal(validateProbeTarget('http://169.254.169.254/latest/meta-data/').ok, false);
  assert.equal(validateProbeTarget('http://[fe80::1]/').ok, false);
  assert.equal(validateProbeTarget('http://0.0.0.0:8080/').ok, false);
  assert.equal(validateProbeTarget('http://metadata.google.internal/computeMetadata/v1/').ok, false);
  assert.equal(validateProbeTarget('file:///etc/passwd').ok, false);
  assert.equal(validateProbeTarget('http://127.0.0.1:3000/health').ok, true);
  assert.equal(validateProbeTarget('http://localhost:8080/').ok, true);
  assert.equal(validateProbeTarget('https://example.com/status').ok, true);
});

test('redactSecrets scrubs tokens, Bearer headers, URL creds, and sensitive KEY=value pairs', () => {
  const raw = [
    'https://api.telegram.org/bot123456789:ABCDEFGHijklmnop_1234567890/getMe',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc',
    'ghp_1234567890abcdef1234567890abcdef',
    'sk-proj1234567890abcdef',
    'https://admin:superpass@example.com/hook',
    'API_SECRET="my-secret-value" PORT=3000',
  ].join('\n');
  const scrubbed = redactSecrets(raw);
  assert.equal(scrubbed.includes('ABCDEFGHijklmnop_1234567890'), false);
  assert.equal(scrubbed.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'), false);
  assert.equal(scrubbed.includes('ghp_1234567890abcdef1234567890abcdef'), false);
  assert.equal(scrubbed.includes('sk-proj1234567890abcdef'), false);
  assert.equal(scrubbed.includes('superpass'), false);
  assert.equal(scrubbed.includes('my-secret-value'), false);
  assert.ok(scrubbed.includes('PORT=3000'));
});

test('encryptSecret and decryptSecret round-trip AES-256-GCM and reject wrong keys/tampering', () => {
  const enc = encryptSecret('JBSWY3DPEHPK3PXP', 'master-key-1234567890');
  assert.ok(enc.startsWith('enc:v1:'));
  assert.equal(decryptSecret(enc, 'master-key-1234567890'), 'JBSWY3DPEHPK3PXP');
  assert.equal(decryptSecret(enc, 'wrong-key-1234567890'), null);
  assert.equal(decryptSecret(`${enc}00`, 'master-key-1234567890'), null);
});

test('createRateLimiter and createReplayGuard stay bounded', () => {
  const rl = createRateLimiter({ windowMs: 1000, max: 2, maxKeys: 3 });
  assert.equal(rl.check('a', 100).allowed, true);
  assert.equal(rl.check('a', 200).allowed, true);
  assert.equal(rl.check('a', 300).allowed, false);
  rl.check('b', 300);
  rl.check('c', 300);
  rl.check('d', 300);
  assert.ok(rl.size() <= 3);

  const rg = createReplayGuard({ ttlMs: 1000, maxEntries: 2 });
  assert.equal(rg.seenOrRecord('id-1', 100), false);
  assert.equal(rg.seenOrRecord('id-1', 200), true);
  assert.equal(rg.seenOrRecord('id-1', 1200), false);
  rg.seenOrRecord('id-2', 1200);
  rg.seenOrRecord('id-3', 1200);
  assert.ok(rg.size() <= 2);
});

test('TOTP base32, generation, replay protection, and single-use recovery codes', () => {
  const raw = Buffer.from('12345678901234567890');
  const b32 = totp.base32Encode(raw);
  assert.deepEqual(totp.base32Decode(b32), raw);

  const secret = totp.generateSecret(20);
  const t0 = 1700000000000;
  const code = totp.generateTotp(secret, { nowMs: t0 });
  assert.match(code, /^\d{6}$/);

  const ok = totp.verifyTotp(secret, code, { nowMs: t0 });
  assert.equal(ok.valid, true);
  assert.equal(Number.isInteger(ok.step), true);

  // Reject replayed step
  const replay = totp.verifyTotp(secret, code, { nowMs: t0, lastUsedStep: ok.step });
  assert.equal(replay.valid, false);
  assert.equal(replay.replayed, true);

  // Next window succeeds
  const nextCode = totp.generateTotp(secret, { nowMs: t0 + 30000 });
  const nextOk = totp.verifyTotp(secret, nextCode, { nowMs: t0 + 30000, lastUsedStep: ok.step });
  assert.equal(nextOk.valid, true);

  // Recovery codes are single-use
  const { codes, hashes } = totp.generateRecoveryCodes(8, 'test-key');
  assert.equal(codes.length, 8);
  assert.equal(hashes.length, 8);
  const use1 = totp.consumeRecoveryCode(codes[0].toLowerCase(), hashes, 'test-key');
  assert.equal(use1.valid, true);
  assert.equal(use1.remainingHashes.length, 7);
  const use2 = totp.consumeRecoveryCode(codes[0], use1.remainingHashes, 'test-key');
  assert.equal(use2.valid, false);
});

test('pure-JS QR encoder produces valid matrix geometry and offline SVG for otpauth URI', () => {
  const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
  const uri = totp.buildOtpAuthUri({ issuer: 'Server Monitor', account: 'admin', secret });
  const matrix = encodeQrMatrix(uri);
  const n = matrix.length;
  assert.ok(n >= 21 && (n - 17) % 4 === 0, `unexpected QR dimension ${n}`);
  assert.ok(matrix.every((row) => row.length === n));
  // 3 corner finder patterns outer borders + center dark module
  for (const [tr, tc] of [[0, 0], [0, n - 7], [n - 7, 0]]) {
    assert.equal(matrix[tr][tc], true);
    assert.equal(matrix[tr + 3][tc + 3], true);
    assert.equal(matrix[tr + 1][tc + 1], false);
  }
  // Timing patterns alternate
  for (let i = 8; i < n - 8; i += 1) {
    assert.equal(matrix[6][i], i % 2 === 0);
    assert.equal(matrix[i][6], i % 2 === 0);
  }
  // Dark module at (n - 8, 8)
  assert.equal(matrix[n - 8][8], true);

  const svg = renderQrSvg(uri, { size: 180, quietZone: 4 });
  assert.ok(svg.startsWith('<svg ') && svg.endsWith('</svg>'));
  assert.ok(svg.includes(`viewBox="0 0 ${n + 8} ${n + 8}"`));
});

test('configs server-side .env masking preserves untouched secrets via MASK_SENTINEL and computes line diffs', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-sec-cfg-'));
  try {
    const hermesHome = path.join(dir, 'hermes');
    fs.mkdirSync(hermesHome, { recursive: true });
    fs.writeFileSync(path.join(hermesHome, '.env'), 'PORT=8080\nOPENAI_API_KEY=sk-live-secret\nTELEGRAM_BOT_TOKEN=123:abc\n');
    const store = createStore(path.join(dir, 'data'));
    const ctx = { store, config: store.readConfig(), hermesHome, allowedRoots: [dir] };

    const masked = configs.readConfigFile('hermes:env', ctx, { revealSecrets: false });
    assert.equal(masked.ok, true);
    assert.equal(masked.content.includes('sk-live-secret'), false);
    assert.equal(masked.content.includes(configs.MASK_SENTINEL), true);

    const edited = masked.content
      .replace('PORT=8080', 'PORT=9090')
      .replace('TELEGRAM_BOT_TOKEN=' + configs.MASK_SENTINEL, 'TELEGRAM_BOT_TOKEN=999:newtok');
    const saved = await configs.saveConfigFile('hermes:env', edited, { expectedMtimeMs: masked.mtimeMs }, ctx);
    assert.equal(saved.ok, true);

    const disk = fs.readFileSync(path.join(hermesHome, '.env'), 'utf8');
    assert.ok(disk.includes('PORT=9090'));
    assert.ok(disk.includes('OPENAI_API_KEY=sk-live-secret'), 'untouched MASK_SENTINEL must preserve original secret');
    assert.ok(disk.includes('TELEGRAM_BOT_TOKEN=999:newtok'));

    const diff = configs.computeLineDiff('a=1\nb=2\n', 'a=1\nb=3\nc=4\n');
    assert.equal(diff.deletions, 1);
    assert.equal(diff.additions, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
