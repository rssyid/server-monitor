'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { createStore } = require('../lib/store');
const {
  verifyGithubSignature,
  listRecentCommits,
  createDeployManager,
} = require('../lib/deploy');

function git(args, cwd) {
  return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

function setupRepoPair() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-wb-rb-'));
  const bare = path.join(root, 'remote.git');
  const seed = path.join(root, 'seed');
  const work = path.join(root, 'work');
  fs.mkdirSync(bare);
  git(['init', '--bare', '-b', 'main'], bare);

  fs.mkdirSync(seed);
  git(['init', '-b', 'main'], seed);
  git(['config', 'user.email', 'test@example.com'], seed);
  git(['config', 'user.name', 'Test'], seed);
  fs.writeFileSync(path.join(seed, 'app.txt'), 'release-1\n');
  git(['add', '.'], seed);
  git(['commit', '-m', 'feat: v1'], seed);
  git(['remote', 'add', 'origin', bare], seed);
  git(['push', '-u', 'origin', 'main'], seed);

  git(['clone', bare, work], root);
  git(['config', 'user.email', 'test@example.com'], work);
  git(['config', 'user.name', 'Test'], work);

  fs.writeFileSync(path.join(seed, 'app.txt'), 'release-2\n');
  git(['add', '.'], seed);
  git(['commit', '-m', 'feat: v2'], seed);
  git(['push', 'origin', 'main'], seed);

  return { root, work, seed };
}

function waitForDeploy(manager, deployId) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const timer = setInterval(() => {
      const found = manager.listDeploys(20).find((d) => d.deployId === deployId);
      if (found) { clearInterval(timer); resolve(found); }
      else if (Date.now() - t0 > 10000) { clearInterval(timer); reject(new Error('timeout')); }
    }, 50);
  });
}

test('verifyGithubSignature validates raw-body HMAC-SHA256 strictly', () => {
  const secret = 'my-webhook-secret';
  const raw = Buffer.from('{"ref":"refs/heads/main","zen":"ok"}', 'utf8');
  const sig = `sha256=${crypto.createHmac('sha256', secret).update(raw).digest('hex')}`;
  assert.equal(verifyGithubSignature(raw, sig, secret), true);
  assert.equal(verifyGithubSignature(raw, sig, 'wrong-secret'), false);
  assert.equal(verifyGithubSignature(Buffer.from(`${raw} `), sig, secret), false);
  assert.equal(verifyGithubSignature(raw, 'sha1=deadbeef', secret), false);
});

test('deployManager detects remote updates and rolls back cleanly to earlier commit', async () => {
  const { root, work } = setupRepoPair();
  const store = createStore(path.join(root, 'data'), {});
  const manager = createDeployManager({
    store,
    pm2: { async controlProcess() { return { ok: true, selfRestart: false, stdout: 'restarted' }; } },
    hermes: {},
    caddy: {},
  });

  const app = { id: 'rb-app', name: 'RB App', repoPath: work, branch: 'main', restartType: 'pm2', pm2Name: 'rb-app', buildCommand: '' };

  const upd = await manager.checkRepoUpdates(work, 'main', { force: true });
  assert.equal(upd.ok, true);
  assert.equal(upd.behindCount, 1);
  assert.equal(upd.incoming[0].subject, 'feat: v2');

  const dep = manager.startDeploy(app, { actor: 'admin' });
  const depRec = await waitForDeploy(manager, dep.deployId);
  assert.equal(depRec.status, 'success');
  assert.equal(fs.readFileSync(path.join(work, 'app.txt'), 'utf8'), 'release-2\n');

  const logList = await listRecentCommits(work, 10);
  assert.equal(logList.ok, true);
  assert.equal(logList.commits.length, 2);
  assert.equal(logList.commits[0].isCurrent, true);
  const v1 = logList.commits[1];

  const rb = manager.startRollback(app, { targetCommit: v1.hash, actor: 'admin' });
  const rbRec = await waitForDeploy(manager, rb.deployId);
  assert.equal(rbRec.status, 'success');
  assert.equal(rbRec.type, 'rollback');
  assert.equal(fs.readFileSync(path.join(work, 'app.txt'), 'utf8'), 'release-1\n');

  fs.rmSync(root, { recursive: true, force: true });
});
