'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { calcCpuPercent, parseMeminfo, payload } = require('./server');

test('calcCpuPercent falls back to cumulative percentage on first sample', () => {
  assert.equal(calcCpuPercent(null, { idle: 750, total: 1000 }), 25);
  assert.equal(calcCpuPercent(null, { idle: 0, total: 0 }), 0);
});

test('calcCpuPercent computes interval delta and handles edge cases', () => {
  assert.equal(calcCpuPercent({ idle: 800, total: 1000 }, { idle: 840, total: 1200 }), 80);
  assert.equal(calcCpuPercent({ idle: 500, total: 1000 }, { idle: 500, total: 1000 }), 0);
  assert.equal(calcCpuPercent({ idle: 500, total: 1000 }, { idle: 490, total: 1100 }), 100);
  assert.equal(calcCpuPercent({ idle: 500, total: 1000 }, { idle: 650, total: 1100 }), 0);
});

test('parseMeminfo converts kB fields to bytes and handles missing values', () => {
  const sample = [
    'MemTotal:       4000000 kB',
    'MemFree:         200000 kB',
    'MemAvailable:   2100000 kB',
    'SwapTotal:      1048576 kB',
    'SwapFree:        524288 kB',
  ].join('\n');

  assert.deepEqual(parseMeminfo(sample), {
    memTotal: 4000000 * 1024,
    memAvailable: 2100000 * 1024,
    swapTotal: 1048576 * 1024,
    swapFree: 524288 * 1024,
  });

  assert.deepEqual(parseMeminfo(''), {
    memTotal: null,
    memAvailable: null,
    swapTotal: null,
    swapFree: null,
  });
});

test('payload returns expected API structure', () => {
  const data = payload();
  for (const key of ['ts', 'windowSeconds', 'sampleSeconds', 'thresholds', 'cpu', 'ram', 'swap', 'disk', 'uptime', 'gateway', 'host']) {
    assert.ok(key in data, `missing key: ${key}`);
  }
  assert.equal(typeof data.ts, 'number');
  assert.equal(typeof data.cpu.value, 'number');
  assert.ok(data.cpu.value >= 0 && data.cpu.value <= 100);
  assert.ok(Array.isArray(data.cpu.history));
  assert.equal(typeof data.ram.percent, 'number');
  assert.equal(typeof data.swap.percent, 'number');
  assert.equal(typeof data.disk.percent, 'number');
  assert.ok(['running', 'stopped', 'unknown'].includes(data.gateway.state));
  assert.equal(Array.isArray(data.host.loadavg), true);
  assert.equal(data.host.loadavg.length, 3);
});
