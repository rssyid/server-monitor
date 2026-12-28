'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createStore } = require('../lib/store');
const ops = require('../lib/ops');

test('parseCrontab and validateCronSchedule handle active, paused, env, and special lines', () => {
  assert.equal(ops.validateCronSchedule('0 3 * * *'), true);
  assert.equal(ops.validateCronSchedule('@daily'), true);
  assert.equal(ops.validateCronSchedule('bad cron'), false);

  const sample = [
    'SHELL=/bin/bash',
    '# comment',
    '*/5 * * * * /home/ubuntu/check.sh',
    '# [paused] 0 2 * * * /home/ubuntu/nightly.sh',
    '@reboot /home/ubuntu/boot.sh',
  ].join('\n');

  const parsed = ops.parseCrontab(sample);
  assert.equal(parsed[0].type, 'env');
  assert.equal(parsed[1].type, 'comment');
  assert.equal(parsed[2].type, 'job');
  assert.equal(parsed[2].schedule, '*/5 * * * *');
  assert.equal(parsed[3].type, 'paused');
  assert.equal(parsed[3].schedule, '0 2 * * *');
  assert.equal(parsed[4].type, 'job');
  assert.equal(parsed[4].schedule, '@reboot');
});

test('trimHermesLogs truncates oversized logs in place preserving inode', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-ops-trim-'));
  const logDir = path.join(dir, 'logs');
  fs.mkdirSync(logDir, { recursive: true });
  const big = path.join(logDir, 'gateway.log');
  const small = path.join(logDir, 'tiny.log');
  fs.writeFileSync(big, 'x'.repeat(2048));
  fs.writeFileSync(small, 'hello');
  const inoBefore = fs.statSync(big).ino;

  const res = ops.trimHermesLogs(dir, 1024);
  assert.equal(res.ok, true);
  assert.equal(res.trimmedFiles.length, 1);
  assert.equal(res.reclaimedBytes, 2048);
  assert.equal(fs.statSync(big).size, 0);
  assert.equal(fs.statSync(big).ino, inoBefore, 'inode must remain unchanged');
  assert.equal(fs.statSync(small).size, 5);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('pruneStoreData keeps latest 30 deploy logs and 10 backups per prefix', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-ops-prune-'));
  const store = createStore(dir, {});
  fs.mkdirSync(store.deployLogsDir, { recursive: true });
  fs.mkdirSync(store.backupDir, { recursive: true });

  for (let i = 0; i < 35; i += 1) {
    const f = path.join(store.deployLogsDir, `dep_${i}_aaa.log`);
    fs.writeFileSync(f, 'log');
    const t = new Date(1000000 + i * 1000);
    fs.utimesSync(f, t, t);
  }
  for (let i = 0; i < 14; i += 1) {
    const f = path.join(store.backupDir, `caddy_main__${i}.bak`);
    fs.writeFileSync(f, 'bak');
    const t = new Date(1000000 + i * 1000);
    fs.utimesSync(f, t, t);
  }

  const res = ops.pruneStoreData(store);
  assert.equal(res.removedFiles, 9);
  assert.equal(fs.readdirSync(store.deployLogsDir).length, 30);
  assert.equal(fs.readdirSync(store.backupDir).length, 10);
  fs.rmSync(dir, { recursive: true, force: true });
});
