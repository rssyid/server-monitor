'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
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
    COOKIE_SECURE: 'auto',
    HERMES_HOME: hermesHome,
    CADDYFILE_PATH: caddyPath,
    CONFIG_ALLOWED_ROOTS: dir,
  };

  const { app, store, metrics } = createApp({
    dataDir: path.join(dir, 'data'),
    env,
    pm2: {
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

  const cfg = store.readConfig();
  cfg.caddy.caddyfilePath = caddyPath;
  store.writeConfig(cfg);
  metrics.sample();

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return { server, baseUrl, dir, hermesHome };
}

test('API enforces auth on /api/admin/*, keeps public /api/stats working, and executes full CRUD flow', async () => {
  const { server, baseUrl, dir } = await startTestServer();
  try {
    // Public routes
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const statsRes = await fetch(`${baseUrl}/api/stats`);
    assert.equal(statsRes.status, 200);
    const stats = await statsRes.json();
    assert.ok('cpu' in stats && 'gateway' in stats);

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

    // Proper login works over plain HTTP (no Secure flag blocking cookie reuse)
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'server-monitor' },
      body: JSON.stringify({ username: 'admin', password: 'TestPass123!' }),
    });
    assert.equal(loginRes.status, 200);
    const setCookie = loginRes.headers.get('set-cookie');
    assert.ok(setCookie && setCookie.includes('sm_session=') && setCookie.includes('HttpOnly'));
    assert.equal(setCookie.includes('; Secure'), false);
    const cookie = setCookie.split(';')[0];
    const authHeaders = { Cookie: cookie, 'X-Requested-With': 'server-monitor', 'Content-Type': 'application/json' };

    // Apps CRUD + hybrid discovery
    const apps0 = await fetch(`${baseUrl}/api/admin/apps`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(apps0.discovered.pm2.length, 1);

    const created = await fetch(`${baseUrl}/api/admin/apps`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'API Node', runtime: 'node', restartType: 'pm2', pm2Name: 'api-node', repoPath: dir, caddyDomain: 'demo.example.com' }),
    });
    assert.equal(created.status, 201);
    const { app: createdApp } = await created.json();

    const apps1 = await fetch(`${baseUrl}/api/admin/apps`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(apps1.apps.length, 1);
    assert.equal(apps1.discovered.pm2.length, 0);

    // Hermes logs & configs allowlist
    const hmLogs = await fetch(`${baseUrl}/api/admin/hermes/logs`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(hmLogs.available, true);
    assert.ok(hmLogs.content.includes('line 2'));

    const cfgRead = await fetch(`${baseUrl}/api/admin/configs/${encodeURIComponent('hermes:env')}`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(cfgRead.envEntries[0].sensitive, true);

    // Network & Audit & Settings
    const net = await fetch(`${baseUrl}/api/admin/network`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.equal(net.sites.length, 1);
    assert.equal(net.sites[0].probes[0].tls.daysRemaining, 45);

    const updatedSettings = await fetch(`${baseUrl}/api/admin/settings`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({ thresholds: { cpu: { watch: 55, high: 80 } } }),
    });
    assert.equal(updatedSettings.status, 200);
    const statsAfter = await fetch(`${baseUrl}/api/stats`).then((r) => r.json());
    assert.equal(statsAfter.thresholds.cpu.high, 80);

    const delRes = await fetch(`${baseUrl}/api/admin/apps/${createdApp.id}`, { method: 'DELETE', headers: authHeaders });
    assert.equal(delRes.status, 200);

    const audit = await fetch(`${baseUrl}/api/admin/audit`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.ok(audit.entries.length >= 3);

    // Logout revokes cookie
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, { method: 'POST', headers: authHeaders });
    assert.equal(logoutRes.status, 200);
    const afterLogout = await fetch(`${baseUrl}/api/admin/apps`, { headers: { Cookie: cookie } });
    assert.equal(afterLogout.status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
