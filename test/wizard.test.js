'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { createStore } = require('../lib/store');
const { createDeployManager } = require('../lib/deploy');
const wizard = require('../lib/wizard');

function git(args, cwd) {
  return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

test('wizard rejects unsafe URLs and path traversal, and clones + registers a local git repo', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-wiz-'));
  const baseDir = path.join(root, 'apps');
  const bare = path.join(root, 'sample.git');
  const seed = path.join(root, 'seed');
  fs.mkdirSync(baseDir, { recursive: true });
  fs.mkdirSync(bare, { recursive: true });
  fs.mkdirSync(seed, { recursive: true });

  git(['init', '--bare', '-b', 'main'], bare);
  git(['init', '-b', 'main'], seed);
  git(['config', 'user.email', 'test@example.com'], seed);
  git(['config', 'user.name', 'Test'], seed);
  fs.writeFileSync(path.join(seed, 'server.js'), 'console.log("ok");\n');
  fs.writeFileSync(path.join(seed, 'package.json'), JSON.stringify({ name: 'sample', scripts: { start: 'node server.js' } }));
  git(['add', '.'], seed);
  git(['commit', '-m', 'init'], seed);
  git(['remote', 'add', 'origin', bare], seed);
  git(['push', '-u', 'origin', 'main'], seed);

  // Validation guards
  assert.ok(wizard.validateProvisionInput({ repoUrl: 'https://github.com/a/b;rm -rf /' }, { baseDir }).error);
  assert.ok(wizard.validateProvisionInput({ repoUrl: bare, folderName: '../escape' }, { baseDir }).error);

  const valid = wizard.validateProvisionInput({
    repoUrl: bare,
    folderName: 'sample-app',
    name: 'Sample App',
    pm2Name: 'sample-app',
    branch: 'main',
    runtime: 'auto',
    buildCommand: 'echo ok',
    envContent: 'PORT=3090\nSECRET=abc\n',
  }, { baseDir });
  assert.ok(valid.spec);

  const store = createStore(path.join(root, 'data'), {});
  const deployManager = createDeployManager({ store, pm2: {}, hermes: {}, caddy: {} });
  const started = wizard.startProvision(valid.spec, {
    store,
    deployManager,
    pm2: {},
    caddy: {},
    baseDir,
    skipPm2: true,
    actor: 'admin',
  });
  assert.equal(started.ok, true);

  // Wait for registration in config.json
  let registered = null;
  for (let i = 0; i < 60; i += 1) {
    await new Promise((r) => setTimeout(r, 100));
    registered = store.readConfig().apps.find((a) => a.id === 'sample-app');
    if (registered) break;
  }
  assert.ok(registered);
  assert.equal(registered.runtime, 'node');
  assert.ok(fs.existsSync(path.join(baseDir, 'sample-app', '.env')));
  assert.equal(registered.envPath, path.join(baseDir, 'sample-app', '.env'));

  fs.rmSync(root, { recursive: true, force: true });
});
