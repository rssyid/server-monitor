'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../server');
const { hashPassword } = require('../lib/auth');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sm-api-test-'));
}

async function startTestServer() {
  const dir = makeTempDir();
  const hermesHome = path.join(dir, 'hermes');
  fs.mkdirSync(hermesHome, { recursive: true });
  fs.writeFileSync(path.join(hermesHome, '.env'), 'API_KEY=secret-val\nPORT=8080\n');
  fs.writeFileSync(path.join(hermesHome, 'config.yaml'), 'mode: prod\n');
  fs.writeFileSync(path.join(hermesHome, 'gateway.log'), 'line 1\nline 2\n');

  const caddyPath = path.join(dir, 'Caddyfile');
  fs.writeFileSync(caddyPath, 'demo.example.com {\n  reverse_proxy 127.0.0.1:3000\n}\n');

  const env = {
    ADMIN_USERNAME: 'admin',
    ADMIN_PASSWORD_HASH: hashPassword('TestPass123!'),
    SESSION_SECRET: 'test-session-secret-0123456789abcdef',
    COOKIE_SECURE: 'auto',
    HERMES_HOME: hermesHome,
    CADDYFILE_PATH: caddyPath,
    CADDY_USE_SUDO: 'true',
    CONFIG_ALLOWED_ROOTS: dir,
  };

  let mockCronRaw = '0 3 * * * /home/ubuntu/job.sh\n';

  const { app, store, metrics } = createApp({
    dataDir: path.join(dir, 'data'),
    env,
    watchdogWarmupMs: 0,
    readCrontab: async () => ({ available: true, raw: mockCronRaw, entries: require('../lib/ops').parseCrontab(mockCronRaw), error: null }),
    writeCrontab: async (next) => { mockCronRaw = next; return { ok: true, backupName: 'crontab__test.bak' }; },
    pm2: {
      PM2_NAME_RE: /^[a-zA-Z0-9._-]+$/,
      async listProcesses() {
        return {
          available: true,
          bin: '/usr/bin/pm2',
          error: null,
          processes: [
            { name: 'api-node', pmId: 0, pid: 1111, status: 'online', runtime: 'node', cwd: dir, script: 'server.js', cpu: 2, memory: 50000000, uptimeSec: 120, restarts: 0, isSelf: false },
          ],
        };
      },
      async controlProcess(name, action) {
        return { ok: true, selfRestart: false, name, action, stdout: `${action} ${name}` };
      },
      async readProcessLogs(name) {
        return { ok: true, name, streams: [{ stream: 'out', path: '/tmp/out.log', content: 'hello pm2' }] };
      },
    },
    caddy: {
      readCaddyRoutes: () => ({
        available: true,
        path: caddyPath,
        error: null,
        routes: [{ rawLabels: ['demo.example.com'], domains: ['demo.example.com'], upstreams: ['127.0.0.1:3000'], line: 1 }],
      }),
      listListeningPorts: async () => ({ available: true, error: null, ports: [{ proto: 'tcp', localAddress: '0.0.0.0', port: 3001, process: 'node', pid: process.pid }] }),
      createSiteProber: () => ({
        async probeAll(targets) {
          const out = {};
          for (const t of targets) {
            out[t] = { target: t, url: `https://${t}`, reachable: true, statusCode: 200, latencyMs: 12, error: null, tls: { daysRemaining: 45, authorized: true } };
          }
          return out;
        },
      }),
      validateCaddyfile: async () => ({ valid: true, output: 'Valid configuration' }),
      writeCaddyfile: async (p, text) => { fs.writeFileSync(p, text); return { ok: true }; },
      reloadCaddy: async () => ({ ok: true, output: 'reloaded' }),
    },
    fetchImpl: async () => ({ ok: true, status: 200, body: { cancel: async () => {} } }),
  });

  metrics.sample();

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return { server, baseUrl, dir, hermesHome, store };
}

test('API enforces auth, CSRF token, strict CSP, privacy redaction, replay guard, config masking, and TOTP 2FA', async () => {
  const totp = require('../lib/totp');
  const { server, baseUrl, dir } = await startTestServer();
  try {
    // Public routes, strict CSP headers & privacy mode redaction
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("script-src 'self'"), 'CSP must restrict scripts to self');
    assert.equal(csp.includes("'unsafe-inline'"), false, 'CSP must not allow unsafe-inline');
    assert.equal(htmlRes.headers.get('permissions-policy')?.includes('camera=()'), true);
    assert.equal(htmlRes.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.equal(htmlRes.headers.get('cross-origin-resource-policy'), 'same-origin');

    const pubStats = await fetch(`${baseUrl}/api/stats`).then((r) => r.json());
    assert.equal(pubStats.publicMode, true);
    assert.equal(pubStats.host.hostname, 'VPS');
    assert.equal(pubStats.host.loadavg, null);
    assert.equal(pubStats.gateway.pid, null);

    // Unauthenticated admin routes are blocked
    const unauthApps = await fetch(`${baseUrl}/api/admin/apps`);
    assert.equal(unauthApps.status, 401);

    // Login without CSRF header fails with 403
    const badCsrf = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'TestPass123!' }),
    });
    assert.equal(badCsrf.status, 403);

    // Proper login works over plain HTTP (COOKIE_SECURE=auto) and issues csrfToken
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'server-monitor' },
      body: JSON.stringify({ username: 'admin', password: 'TestPass123!' }),
    });
    assert.equal(loginRes.status, 200);
    const loginData = await loginRes.json();
    assert.ok(loginData.csrfToken && loginData.csrfToken.length >= 32);
    const setCookie = loginRes.headers.get('set-cookie');
    assert.ok(setCookie && setCookie.includes('sm_session=') && setCookie.includes('HttpOnly'));
    assert.equal(setCookie.includes('; Secure'), false);
    const cookie = setCookie.split(';')[0];

    // Mutating admin request without X-CSRF-Token must be rejected with 403
    const missingTokenRes = await fetch(`${baseUrl}/api/admin/apps`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-Requested-With': 'server-monitor', 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Should Fail', runtime: 'node', restartType: 'pm2', pm2Name: 'api-node' }),
    });
    assert.equal(missingTokenRes.status, 403);

    const authHeaders = {
      Cookie: cookie,
      'X-Requested-With': 'server-monitor',
      'X-CSRF-Token': loginData.csrfToken,
      'Content-Type': 'application/json',
    };

    // /api/auth/me exposes csrfToken and totpEnabled
    const meData = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(meData.csrfToken, loginData.csrfToken);
    assert.equal(meData.totpEnabled, false);

    // Authenticated /api/stats returns full host details
    const privStats = await fetch(`${baseUrl}/api/stats`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(privStats.publicMode, false);
    assert.notEqual(privStats.host.loadavg, null);

    // CADDY_USE_SUDO inherited automatically from envRef
    const settings = await fetch(`${baseUrl}/api/admin/settings`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(settings.caddy.useSudo, true);

    // Apps CRUD + Webhook secret rotate + HMAC ping + replay guard
    const created = await fetch(`${baseUrl}/api/admin/apps`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'API Node', runtime: 'node', restartType: 'pm2', pm2Name: 'api-node', repoPath: dir, caddyDomain: 'demo.example.com' }),
    });
    assert.equal(created.status, 201);
    const { app: createdApp } = await created.json();

    const rot = await fetch(`${baseUrl}/api/admin/apps/${createdApp.id}/webhook/rotate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ enabled: true }),
    }).then((r) => r.json());
    assert.ok(rot.webhookSecret && rot.webhookSecret.length === 64);

    // Bad webhook signature rejected
    const badWh = await fetch(`${baseUrl}/api/webhooks/github/${createdApp.id}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'ping', 'X-Hub-Signature-256': 'sha256=deadbeef' },
      body: JSON.stringify({ zen: 'hi' }),
    });
    assert.equal(badWh.status, 401);

    // Valid webhook ping accepted once, duplicate delivery rejected with 409
    const pingBody = JSON.stringify({ zen: 'keep it simple' });
    const pingSig = `sha256=${crypto.createHmac('sha256', rot.webhookSecret).update(pingBody).digest('hex')}`;
    const okWh = await fetch(`${baseUrl}/api/webhooks/github/${createdApp.id}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'ping',
        'X-GitHub-Delivery': 'delivery-001',
        'X-Hub-Signature-256': pingSig,
      },
      body: pingBody,
    });
    assert.equal(okWh.status, 200);
    assert.equal((await okWh.json()).pong, true);

    const replayWh = await fetch(`${baseUrl}/api/webhooks/github/${createdApp.id}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'ping',
        'X-GitHub-Delivery': 'delivery-001',
        'X-Hub-Signature-256': pingSig,
      },
      body: pingBody,
    });
    assert.equal(replayWh.status, 409);

    // Ops tab routes: cron toggle + presets + storage + watchdog snooze
    const cron0 = await fetch(`${baseUrl}/api/admin/ops/cron`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(cron0.entries.length, 1);
    const cron1 = await fetch(`${baseUrl}/api/admin/ops/cron/0/toggle`, { method: 'POST', headers: authHeaders }).then((r) => r.json());
    assert.equal(cron1.entries[0].type, 'paused');

    const storage = await fetch(`${baseUrl}/api/admin/ops/storage`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.ok(Array.isArray(storage.directories));

    const presets = await fetch(`${baseUrl}/api/admin/ops/presets`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.ok(presets.presets.length >= 4);

    const wd = await fetch(`${baseUrl}/api/admin/watchdog`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(wd.enabled, true);

    // Hermes logs & configs allowlist + server-side .env masking + reveal audit + diff
    const hmLogs = await fetch(`${baseUrl}/api/admin/hermes/logs`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(hmLogs.available, true);
    assert.ok(hmLogs.content.includes('line 2'));

    const cfgMasked = await fetch(`${baseUrl}/api/admin/configs/${encodeURIComponent('hermes:env')}`, { headers: { Cookie: cookie } }).then((r) => r.json());
    const apiKeyEntry = cfgMasked.envEntries.find((e) => e.key === 'API_KEY');
    assert.equal(apiKeyEntry.sensitive, true);
    assert.equal(apiKeyEntry.masked, true);
    assert.equal(apiKeyEntry.value, '');
    assert.equal(cfgMasked.content.includes('secret-val'), false, 'masked config read must not leak plaintext secrets');

    const cfgRevealed = await fetch(`${baseUrl}/api/admin/configs/${encodeURIComponent('hermes:env')}?reveal=1`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(cfgRevealed.envEntries.find((e) => e.key === 'API_KEY').value, 'secret-val');
    assert.equal(cfgRevealed.content.includes('secret-val'), true);

    const auditReveal = await fetch(`${baseUrl}/api/admin/audit?action=config.reveal_secrets`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.ok(auditReveal.entries.length >= 1, 'config.reveal_secrets must be audited');

    const diffRes = await fetch(`${baseUrl}/api/admin/configs/${encodeURIComponent('hermes:config')}/diff`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ content: 'mode: staging\n' }),
    }).then((r) => r.json());
    assert.equal(diffRes.ok, true);
    assert.ok(diffRes.additions >= 1 && diffRes.deletions >= 1);

    // Full TOTP 2FA lifecycle: setup -> confirm (previous step) -> security posture -> challenge login -> replay rejected -> verify-totp succeeds
    const setupRes = await fetch(`${baseUrl}/api/admin/security/totp/setup`, { method: 'POST', headers: authHeaders }).then((r) => r.json());
    assert.ok(setupRes.secret && setupRes.qrSvg.startsWith('<svg'));

    const prevCode = totp.generateTotp(setupRes.secret, { nowMs: Date.now() - 30000 });
    const confirmRes = await fetch(`${baseUrl}/api/admin/security/totp/confirm`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ code: prevCode }),
    }).then((r) => r.json());
    assert.equal(confirmRes.ok, true);
    assert.equal(confirmRes.recoveryCodes.length, 8);

    const secView = await fetch(`${baseUrl}/api/admin/security`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(secView.totp.enabled, true);
    assert.ok(Array.isArray(secView.posture) && secView.posture.length >= 6);
    assert.equal(secView.sessions.length, 1);

    // Login now requires TOTP step 2
    const chalRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'server-monitor' },
      body: JSON.stringify({ username: 'admin', password: 'TestPass123!' }),
    }).then((r) => r.json());
    assert.equal(chalRes.requiresTotp, true);
    assert.ok(chalRes.challengeToken);

    // Replaying the confirm code must fail
    const replayTotp = await fetch(`${baseUrl}/api/auth/verify-totp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'server-monitor' },
      body: JSON.stringify({ challengeToken: chalRes.challengeToken, code: prevCode }),
    });
    assert.equal(replayTotp.status, 401);

    // Valid current-step TOTP succeeds and issues a new session + csrfToken
    const currCode = totp.generateTotp(setupRes.secret, { nowMs: Date.now() });
    const verifyRes = await fetch(`${baseUrl}/api/auth/verify-totp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'server-monitor' },
      body: JSON.stringify({ challengeToken: chalRes.challengeToken, code: currCode }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.ok(verifyData.csrfToken);

    // Revoke other sessions works cleanly
    const revRes = await fetch(`${baseUrl}/api/admin/security/sessions/revoke-others`, {
      method: 'POST',
      headers: authHeaders,
    }).then((r) => r.json());
    assert.equal(revRes.removed, 1);

    // Delete app & logout
    assert.equal((await fetch(`${baseUrl}/api/admin/apps/${createdApp.id}`, { method: 'DELETE', headers: authHeaders })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/auth/logout`, { method: 'POST', headers: authHeaders })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/admin/apps`, { headers: { Cookie: cookie } })).status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
