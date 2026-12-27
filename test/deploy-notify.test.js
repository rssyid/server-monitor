'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { createStore } = require('../lib/store');
const { createDeployManager } = require('../lib/deploy');
const { createNotifier, escapeHtml } = require('../lib/notify');

function git(args, cwd) {
  return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

function setupGitFixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-deploy-test-'));
  const bare = path.join(root, 'remote.git');
  const seed = path.join(root, 'seed');
  const work = path.join(root, 'work');

  fs.mkdirSync(bare);
  git(['init', '--bare', '-b', 'main'], bare);

  fs.mkdirSync(seed);
  git(['init', '-b', 'main'], seed);
  git(['config', 'user.email', 'test@example.com'], seed);
  git(['config', 'user.name', 'Test'], seed);
  fs.writeFileSync(path.join(seed, 'index.txt'), 'v1\n');
  git(['add', '.'], seed);
  git(['commit', '-m', 'initial v1'], seed);
  git(['remote', 'add', 'origin', bare], seed);
  git(['push', '-u', 'origin', 'main'], seed);

  git(['clone', bare, work], root);
  git(['config', 'user.email', 'test@example.com'], work);
  git(['config', 'user.name', 'Test'], work);

  // Push v2 to remote
  fs.writeFileSync(path.join(seed, 'index.txt'), 'v2\n');
  git(['add', '.'], seed);
  git(['commit', '-m', 'release v2'], seed);
  git(['push', 'origin', 'main'], seed);

  return { root, work, seed };
}

function waitForDeploy(manager, deployId, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const timer = setInterval(() => {
      const deploys = manager.listDeploys(50);
      const found = deploys.find((d) => d.deployId === deployId);
      if (found) {
        clearInterval(timer);
        resolve(found);
      } else if (Date.now() - start > timeoutMs) {
        clearInterval(timer);
        reject(new Error('Deploy did not finish in time'));
      }
    }, 50);
  });
}

test('deploy pipeline pulls ff-only, runs build command, locks concurrent runs, rejects dirty tree, and supports forcePull', async () => {
  const { root, work } = setupGitFixture();
  const store = createStore(path.join(root, 'data'));
  const sentMessages = [];
  const notify = createNotifier({
    store,
    envRef: { TELEGRAM_BOT_TOKEN: '123:tok', TELEGRAM_CHAT_ID: '999888' },
    fetchImpl: async (_url, opts) => {
      sentMessages.push(JSON.parse(opts.body));
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });

  const restarted = [];
  const manager = createDeployManager({
    store,
    pm2: {
      async controlProcess(name, action) {
        restarted.push({ name, action });
        return { ok: true, selfRestart: false, stdout: `restarted ${name}` };
      },
    },
    hermes: {},
    caddy: {},
    notify,
    fetchImpl: async () => ({ status: 200, body: { cancel: async () => {} } }),
  });

  const app = {
    id: 'demo',
    name: 'Demo App',
    repoPath: work,
    branch: 'main',
    buildCommand: 'echo built > .build-marker',
    restartType: 'pm2',
    pm2Name: 'demo',
    healthUrl: 'http://127.0.0.1:9999/health',
  };

  // First deploy succeeds
  const started = manager.startDeploy(app, { actor: 'admin', ip: '127.0.0.1' });
  assert.equal(started.ok, true);
  // Concurrent lock returns 409
  const dup = manager.startDeploy(app, { actor: 'admin', ip: '127.0.0.1' });
  assert.equal(dup.ok, false);
  assert.equal(dup.status, 409);

  const rec1 = await waitForDeploy(manager, started.deployId);
  assert.equal(rec1.status, 'success');
  assert.equal(fs.readFileSync(path.join(work, 'index.txt'), 'utf8'), 'v2\n');
  assert.equal(fs.readFileSync(path.join(work, '.build-marker'), 'utf8').trim(), 'built');
  assert.equal(restarted.length, 1);
  assert.ok(manager.getDeployLog(started.deployId).content.includes('Deploy finished successfully.'));
  assert.ok(sentMessages.length >= 1);

  // Dirty working tree rejected without forcePull
  fs.writeFileSync(path.join(work, 'index.txt'), 'dirty\n');
  const dirtyStart = manager.startDeploy({ ...app, buildCommand: '' }, { forcePull: false, actor: 'admin' });
  const rec2 = await waitForDeploy(manager, dirtyStart.deployId);
  assert.equal(rec2.status, 'failed');
  assert.ok(rec2.error.includes('uncommitted changes'));

  // Force sync resets dirty tree cleanly
  const forceStart = manager.startDeploy({ ...app, buildCommand: '' }, { forcePull: true, actor: 'admin' });
  const rec3 = await waitForDeploy(manager, forceStart.deployId);
  assert.equal(rec3.status, 'success');
  assert.equal(fs.readFileSync(path.join(work, 'index.txt'), 'utf8'), 'v2\n');

  fs.rmSync(root, { recursive: true, force: true });
});

test('telegram notifier escapes HTML and masks chat id', async () => {
  assert.equal(escapeHtml('<script>&'), '&lt;script&gt;&amp;');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-nt-test-'));
  const store = createStore(root);
  let captured = '';
  const notify = createNotifier({
    store,
    envRef: { TELEGRAM_BOT_TOKEN: 'abc', TELEGRAM_CHAT_ID: '12345678' },
    fetchImpl: async (_url, opts) => {
      captured = JSON.parse(opts.body).text;
      return { ok: true, status: 200 };
    },
  });
  assert.equal(notify.getStatus().chatIdMasked, '****5678');
  const out = await notify.notifyEvent('onDeploySuccess', 'Deploy <ok>', ['a & b']);
  assert.equal(out.ok, true);
  assert.equal(captured, '<b>Deploy &lt;ok&gt;</b>\na &amp; b');
  fs.rmSync(root, { recursive: true, force: true });
});
