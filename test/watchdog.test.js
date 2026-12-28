'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createStore } = require('../lib/store');
const { createWatchdog } = require('../lib/watchdog');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sm-wd-test-'));
}

test('watchdog enforces sustain window, cooldown, and recovery alerts', async () => {
  const dir = makeTempDir();
  const store = createStore(dir, {});
  const cfg = store.readConfig();
  cfg.watchdog = { ...cfg.watchdog, metricSustainSec: 60, serviceSustainSec: 15, cooldownMin: 30, notifyRecovery: true };
  store.writeConfig(cfg);

  const sent = [];
  const notify = {
    formatEvent: (title, lines) => `${title} | ${(lines || []).join('; ')}`,
    sendMessage: async (msg) => { sent.push(msg); return { ok: true }; },
  };

  const wd = createWatchdog({ store, notify, warmupMs: 0, startedAtMs: 0 });
  const baseSnap = (cpuVal, gwState = 'running') => ({
    thresholds: { cpu: { watch: 60, high: 85 }, ram: { watch: 70, high: 90 }, swap: { watch: 25, high: 60 }, disk: { watch: 80, high: 92 } },
    cpu: { value: cpuVal },
    ram: { percent: 20 },
    swap: { percent: 0 },
    disk: { percent: 30 },
    gateway: { state: gwState, pid: 123, telegram: 'connected', whatsapp: 'connected' },
  });

  const t0 = 1_000_000;
  // First high sample does not alert immediately
  wd.evaluateMetricsAndGateway(baseSnap(95), t0);
  assert.equal(sent.length, 0);

  // At +30s still inside 60s sustain window
  wd.evaluateMetricsAndGateway(baseSnap(95), t0 + 30000);
  assert.equal(sent.length, 0);

  // At +60s fires alert
  wd.evaluateMetricsAndGateway(baseSnap(96), t0 + 60000);
  assert.equal(sent.length, 1);
  assert.ok(sent[0].includes('WATCHDOG ALERT: CPU high'));
  assert.equal(wd.getStatus().activeAlerts.length, 1);

  // Inside 30m cooldown -> no duplicate alert
  wd.evaluateMetricsAndGateway(baseSnap(97), t0 + 120000);
  assert.equal(sent.length, 1);

  // After 30m cooldown -> re-alert
  wd.evaluateMetricsAndGateway(baseSnap(97), t0 + 60000 + 31 * 60 * 1000);
  assert.equal(sent.length, 2);

  // Recovery sends RECOVERED
  wd.evaluateMetricsAndGateway(baseSnap(22), t0 + 60000 + 32 * 60 * 1000);
  assert.equal(sent.length, 3);
  assert.ok(sent[2].includes('WATCHDOG RECOVERED: CPU high'));
  assert.equal(wd.getStatus().activeAlerts.length, 0);

  // Hermes gateway stopped uses 15s sustain
  wd.evaluateMetricsAndGateway(baseSnap(20, 'stopped'), t0 + 40 * 60 * 1000);
  assert.equal(sent.length, 3);
  wd.evaluateMetricsAndGateway(baseSnap(20, 'stopped'), t0 + 40 * 60 * 1000 + 16000);
  assert.equal(sent.length, 4);
  assert.ok(sent[3].includes('Hermes gateway down'));

  fs.rmSync(dir, { recursive: true, force: true });
});

test('watchdog detects PM2 restart loops and expiring SSL certs', async () => {
  const dir = makeTempDir();
  const store = createStore(dir, {});
  const sent = [];
  const notify = {
    formatEvent: (title, lines) => `${title} | ${(lines || []).join('; ')}`,
    sendMessage: async (msg) => { sent.push(msg); return { ok: true }; },
  };

  let restarts = 1;
  const wd = createWatchdog({
    store,
    notify,
    warmupMs: 0,
    startedAtMs: 0,
    pm2: {
      async listProcesses() {
        return { available: true, processes: [{ name: 'flaky-app', status: 'online', restarts }] };
      },
    },
    caddy: {
      readCaddyRoutes: () => ({ available: true, routes: [{ domains: ['soon.example.com'] }] }),
    },
    prober: {
      async probeAll() {
        return { 'soon.example.com': { tls: { daysRemaining: 5, error: null } } };
      },
    },
  });

  await wd.evaluatePm2(1000);
  restarts = 5;
  await wd.evaluatePm2(60000);
  assert.ok(sent.some((m) => m.includes('PM2 flaky-app restart loop')));

  await wd.evaluateSsl(61000);
  assert.ok(sent.some((m) => m.includes('SSL expiring: soon.example.com')));

  fs.rmSync(dir, { recursive: true, force: true });
});
