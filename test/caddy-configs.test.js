'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createStore } = require('../lib/store');
const caddy = require('../lib/caddy');
const configs = require('../lib/configs');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sm-cfg-test-'));
}

test('parseCaddyfile parses domains, reverse_proxy, static root, comments, and ignores snippets/globals', () => {
  const sample = `
{
  email ops@example.com
}

(security) {
  header X-Frame-Options DENY
}

# Primary API
api.example.com, https://www.api.example.com {
  import security
  handle /api/* {
    reverse_proxy 127.0.0.1:4000
  }
  tls internal
}

static.example.com {
  root * /var/www/static
  file_server
}
`;
  const routes = caddy.parseCaddyfile(sample);
  assert.equal(routes.length, 2);
  assert.deepEqual(routes[0].domains, ['api.example.com', 'www.api.example.com']);
  assert.deepEqual(routes[0].upstreams, ['127.0.0.1:4000']);
  assert.equal(routes[0].tlsDirective, 'internal');
  assert.deepEqual(routes[1].domains, ['static.example.com']);
  assert.equal(routes[1].staticRoot, '/var/www/static');
  assert.equal(routes[1].hasFileServer, true);
});

test('parseSsOutput extracts proto, port, process, and pid', () => {
  const ss = `
tcp LISTEN 0 511 0.0.0.0:3001 0.0.0.0:* users:(("node",pid=1234,fd=20))
tcp LISTEN 0 4096 *:443 *:* users:(("caddy",pid=456,fd=7))
`;
  const ports = caddy.parseSsOutput(ss);
  assert.equal(ports.length, 2);
  assert.equal(ports[0].port, 443);
  assert.equal(ports[0].process, 'caddy');
  assert.equal(ports[1].port, 3001);
  assert.equal(ports[1].pid, 1234);
});

test('configs enforce strict allowlist, path-traversal guard, secret detection, mtime conflicts, and backups', async () => {
  const dir = makeTempDir();
  const hermesHome = path.join(dir, 'hermes');
  const appDir = path.join(dir, 'app');
  const outsideFile = path.join(os.tmpdir(), `outside-${Date.now()}.env`);
  fs.mkdirSync(hermesHome, { recursive: true });
  fs.mkdirSync(appDir, { recursive: true });
  fs.writeFileSync(outsideFile, 'SECRET=nope\n');

  const envFile = path.join(appDir, '.env');
  fs.writeFileSync(envFile, 'PORT=3000\nTELEGRAM_BOT_TOKEN=12345:abc\n');

  const caddyPath = path.join(dir, 'Caddyfile');
  fs.writeFileSync(caddyPath, 'example.com {\n  reverse_proxy 127.0.0.1:3000\n}\n');

  const store = createStore(path.join(dir, 'data'));
  const config = store.readConfig();
  config.caddy.caddyfilePath = caddyPath;
  config.apps = [{ id: 'web', name: 'Web', envPath: envFile }];
  config.extraConfigs = [{ id: 'evil', label: 'Outside', path: outsideFile, kind: 'env' }];

  const ctx = {
    store,
    config,
    hermesHome,
    allowedRoots: [dir],
    caddy: {
      async validateCaddyfile(text) {
        return text.includes('invalid')
          ? { valid: false, output: 'syntax error near invalid' }
          : { valid: true, output: 'valid' };
      },
      async writeCaddyfile(p, text) {
        fs.writeFileSync(p, text, 'utf8');
        return { ok: true };
      },
      async reloadCaddy() {
        return { ok: true, output: 'reloaded' };
      },
    },
  };

  const allowed = configs.listAllowedConfigs(config, ctx);
  assert.ok(allowed.some((c) => c.id === 'app:web:env'));
  assert.equal(allowed.some((c) => c.id === 'extra:evil'), false, 'outside file must be rejected');

  const read = configs.readConfigFile('app:web:env', ctx);
  assert.equal(read.ok, true);
  assert.equal(read.envEntries[0].sensitive, false);
  assert.equal(read.envEntries[1].sensitive, true);

  // Optimistic mtime conflict
  const conflict = await configs.saveConfigFile('app:web:env', 'PORT=4000\n', { expectedMtimeMs: read.mtimeMs - 5000 }, ctx);
  assert.equal(conflict.ok, false);
  assert.equal(conflict.status, 409);

  // Successful save creates backup
  const saved = await configs.saveConfigFile('app:web:env', 'PORT=4000\n', { expectedMtimeMs: read.mtimeMs }, ctx);
  assert.equal(saved.ok, true);
  assert.ok(saved.backupName);
  assert.equal(fs.readFileSync(envFile, 'utf8'), 'PORT=4000\n');

  // Restore snapshot brings back original content
  const restored = await configs.restoreBackup('app:web:env', saved.backupName, ctx);
  assert.equal(restored.ok, true);
  assert.ok(fs.readFileSync(envFile, 'utf8').includes('PORT=3000'));

  // Path traversal rejected on restore
  const badRestore = await configs.restoreBackup('app:web:env', '../config.json', ctx);
  assert.equal(badRestore.ok, false);
  assert.equal(badRestore.status, 400);

  // Caddy invalid draft rejected before write
  const badCaddy = await configs.saveConfigFile('caddy:main', 'invalid syntax', {}, ctx);
  assert.equal(badCaddy.ok, false);
  assert.equal(badCaddy.status, 422);
  assert.ok(fs.readFileSync(caddyPath, 'utf8').includes('example.com'));

  fs.unlinkSync(outsideFile);
  fs.rmSync(dir, { recursive: true, force: true });
});
