'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createStore } = require('../lib/store');
const { parseNetDev, calcNetRate, downsampleSeries, createMetrics } = require('../lib/metrics');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sm-store-test-'));
}

test('store persists config atomically and handles NDJSON append/read/prune', () => {
  const dir = makeTempDir();
  const store = createStore(dir);

  const cfg = store.readConfig();
  assert.equal(cfg.thresholds.cpu.high, 85);
  cfg.thresholds.cpu = { watch: 50, high: 75 };
  store.writeConfig(cfg);
  assert.equal(store.readConfig().thresholds.cpu.watch, 50);

  store.appendNdjson('metrics-1m.ndjson', { t: 1000, cpu: 10 });
  store.appendNdjson('metrics-1m.ndjson', { t: 5000, cpu: 20 });
  store.appendNdjson('metrics-1m.ndjson', { t: 9000, cpu: 30 });

  assert.equal(store.readNdjson('metrics-1m.ndjson', { sinceTs: 5000 }).length, 2);
  const removed = store.pruneNdjson('metrics-1m.ndjson', 5000, 't', 10000);
  assert.equal(removed, 1);
  assert.equal(store.readNdjson('metrics-1m.ndjson').length, 2);

  store.writeAudit({ actor: 'admin', ip: '127.0.0.1', action: 'test', target: 'unit', status: 'ok', detail: 'passed' });
  assert.equal(store.readNdjson('audit.ndjson').length, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('parseNetDev sums non-loopback interfaces and calcNetRate guards counter resets', () => {
  const sample = [
    'Inter-|   Receive                                                |  Transmit',
    ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed',
    '    lo: 999999 10 0 0 0 0 0 0 999999 10 0 0 0 0 0 0',
    '  eth0: 10000 10 0 0 0 0 0 0 2000 10 0 0 0 0 0 0',
    '  eth1: 5000 10 0 0 0 0 0 0 3000 10 0 0 0 0 0 0',
  ].join('\n');

  const parsed = parseNetDev(sample);
  assert.equal(parsed.rxBytes, 15000);
  assert.equal(parsed.txBytes, 5000);
  assert.equal(parsed.interfaces.length, 2);

  assert.deepEqual(
    calcNetRate({ rxBytes: 10000, txBytes: 2000 }, { rxBytes: 15000, txBytes: 4000 }, 5000),
    { rxBps: 1000, txBps: 400 },
  );
  // Counter reset clamps to 0
  assert.deepEqual(
    calcNetRate({ rxBytes: 15000, txBytes: 4000 }, { rxBytes: 100, txBytes: 50 }, 5000),
    { rxBps: 0, txBps: 0 },
  );
});

test('downsampleSeries averages contiguous buckets cleanly', () => {
  const pts = Array.from({ length: 10 }, (_, i) => ({ t: i * 1000, v: (i + 1) * 10 }));
  const ds = downsampleSeries(pts, 5);
  assert.equal(ds.length, 5);
  assert.deepEqual(ds[0], { t: 500, v: 15 });
  assert.deepEqual(ds[4], { t: 8500, v: 95 });
});

test('createMetrics flushes 1-minute rollup and serves 1h/24h/7d windows', () => {
  const dir = makeTempDir();
  const store = createStore(dir);
  const metrics = createMetrics({ store, getThresholds: () => store.readConfig().thresholds });

  for (let i = 0; i < 12; i += 1) {
    metrics.sample(100000 + i * 5000);
  }
  const rolled = store.readNdjson('metrics-1m.ndjson');
  assert.equal(rolled.length, 1);

  const range1h = metrics.getRangeMetrics('1h', 100000 + 60000);
  assert.equal(range1h.range, '1h');
  assert.ok(range1h.cpu.history.length >= 1);
  assert.ok(range1h.net);
  fs.rmSync(dir, { recursive: true, force: true });
});
