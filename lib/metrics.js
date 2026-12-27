'use strict';

const fs = require('fs');
const os = require('os');
const { DEFAULT_THRESHOLDS } = require('./store');

const SAMPLE_MS = 5000;
const WINDOW_SAMPLES = 61; // five minutes at one sample every five seconds
const ROLLUP_EVERY_SAMPLES = 12; // 12 * 5s = 60s
const HISTORY_RETENTION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

const RANGES = {
  '5m': { spanMs: 5 * 60 * 1000, sampleSeconds: 5, maxPoints: 61 },
  '1h': { spanMs: 60 * 60 * 1000, sampleSeconds: 60, maxPoints: 61 },
  '24h': { spanMs: 24 * 60 * 60 * 1000, sampleSeconds: 1200, maxPoints: 96 },
  '7d': { spanMs: 7 * 24 * 60 * 60 * 1000, sampleSeconds: 7200, maxPoints: 100 },
};

function bytes(n) {
  return Number.isFinite(n) ? n : 0;
}

function readCpuTotals() {
  const cpus = os.cpus();
  let idle = 0;
  let total = 0;
  for (const cpu of cpus) {
    for (const type of Object.keys(cpu.times)) total += cpu.times[type];
    idle += cpu.times.idle;
  }
  return { idle, total };
}

function calcCpuPercent(prev, curr) {
  let idle = curr.idle;
  let total = curr.total;
  if (prev) {
    idle = curr.idle - prev.idle;
    total = curr.total - prev.total;
  }
  if (!total || total <= 0) return 0;
  const pct = Math.round(100 - (100 * idle) / total);
  return Math.max(0, Math.min(100, pct));
}

function parseMeminfo(text) {
  const out = { memTotal: null, memAvailable: null, swapTotal: null, swapFree: null };
  if (typeof text !== 'string') return out;
  for (const line of text.split('\n')) {
    const parts = line.split(/\s+/);
    const val = parseInt(parts[1], 10);
    if (!Number.isFinite(val)) continue;
    if (parts[0] === 'MemTotal:') out.memTotal = val * 1024;
    else if (parts[0] === 'MemAvailable:') out.memAvailable = val * 1024;
    else if (parts[0] === 'SwapTotal:') out.swapTotal = val * 1024;
    else if (parts[0] === 'SwapFree:') out.swapFree = val * 1024;
  }
  return out;
}

function readMeminfo() {
  try {
    return parseMeminfo(fs.readFileSync('/proc/meminfo', 'utf8'));
  } catch {
    return null;
  }
}

function memory(info = readMeminfo()) {
  const total = info?.memTotal ?? os.totalmem();
  const free = info?.memAvailable ?? os.freemem();
  const used = Math.max(0, total - free);
  return { total, used, free, percent: total ? Math.round((used / total) * 100) : 0 };
}

function swap(info = readMeminfo()) {
  const total = bytes(info?.swapTotal ?? 0);
  const free = bytes(info?.swapFree ?? 0);
  const used = Math.max(0, total - free);
  return { total, used, free, percent: total ? Math.round((used / total) * 100) : 0 };
}

function disk() {
  try {
    const s = fs.statfsSync('/');
    const total = s.blocks * s.bsize;
    const free = s.bavail * s.bsize;
    const used = total - free;
    return { total, used, free, percent: total ? Math.round((used / total) * 100) : 0 };
  } catch {
    return { total: 0, used: 0, free: 0, percent: 0, unavailable: true };
  }
}

function uptime() {
  const seconds = Math.floor(os.uptime());
  return {
    seconds,
    text: `${Math.floor(seconds / 86400)}d ${Math.floor((seconds % 86400) / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`,
  };
}

function parseNetDev(text) {
  let rxBytes = 0;
  let txBytes = 0;
  const interfaces = [];
  if (typeof text !== 'string') return { rxBytes, txBytes, interfaces };
  for (const line of text.split('\n')) {
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const iface = line.slice(0, colon).trim();
    if (!iface || iface === 'lo') continue;
    const fields = line.slice(colon + 1).trim().split(/\s+/);
    if (fields.length < 9) continue;
    const rx = parseInt(fields[0], 10);
    const tx = parseInt(fields[8], 10);
    if (!Number.isFinite(rx) || !Number.isFinite(tx)) continue;
    rxBytes += rx;
    txBytes += tx;
    interfaces.push({ name: iface, rxBytes: rx, txBytes: tx });
  }
  return { rxBytes, txBytes, interfaces };
}

function readNetDev() {
  try {
    return parseNetDev(fs.readFileSync('/proc/net/dev', 'utf8'));
  } catch {
    return { rxBytes: 0, txBytes: 0, interfaces: [] };
  }
}

function calcNetRate(prev, curr, dtMs) {
  if (!prev || !curr || !Number.isFinite(dtMs) || dtMs <= 0) {
    return { rxBps: 0, txBps: 0 };
  }
  const sec = dtMs / 1000;
  const rxDelta = curr.rxBytes >= prev.rxBytes ? curr.rxBytes - prev.rxBytes : 0;
  const txDelta = curr.txBytes >= prev.txBytes ? curr.txBytes - prev.txBytes : 0;
  return {
    rxBps: Math.max(0, Math.round(rxDelta / sec)),
    txBps: Math.max(0, Math.round(txDelta / sec)),
  };
}

function downsampleSeries(points, maxPoints) {
  if (!Array.isArray(points) || points.length === 0) return [];
  const valid = points
    .filter((p) => p && Number.isFinite(p.t) && Number.isFinite(p.v))
    .sort((a, b) => a.t - b.t);
  if (valid.length <= maxPoints || maxPoints <= 1) return valid;

  const bucketSize = Math.ceil(valid.length / maxPoints);
  const out = [];
  for (let i = 0; i < valid.length; i += bucketSize) {
    const slice = valid.slice(i, i + bucketSize);
    const tAvg = Math.round(slice.reduce((sum, p) => sum + p.t, 0) / slice.length);
    const vAvg = Math.round(slice.reduce((sum, p) => sum + p.v, 0) / slice.length);
    out.push({ t: tAvg, v: vAvg });
  }
  return out;
}

function createMetrics({ store, getThresholds, getGateway }) {
  const history = [];
  const rollupBuffer = [];
  let prevCpu = null;
  let prevNet = null;
  let prevTs = 0;
  let lastNetRate = { rxBps: 0, txBps: 0 };
  let lastNetTotals = { rxBytes: 0, txBytes: 0, interfaces: [] };

  function thresholds() {
    const custom = typeof getThresholds === 'function' ? getThresholds() : null;
    return custom || DEFAULT_THRESHOLDS;
  }

  function sample(nowMs = Date.now()) {
    const currCpu = readCpuTotals();
    const cpu = calcCpuPercent(prevCpu, currCpu);
    prevCpu = currCpu;

    const currNet = readNetDev();
    lastNetRate = calcNetRate(prevNet, currNet, nowMs - prevTs);
    lastNetTotals = currNet;
    prevNet = currNet;
    prevTs = nowMs;

    const info = readMeminfo();
    const point = {
      t: nowMs,
      cpu,
      ram: memory(info).percent,
      swap: swap(info).percent,
      disk: disk().percent,
      rxBps: lastNetRate.rxBps,
      txBps: lastNetRate.txBps,
      load1: Math.round(os.loadavg()[0] * 100) / 100,
    };

    history.push(point);
    while (history.length > WINDOW_SAMPLES) history.shift();

    rollupBuffer.push(point);
    if (rollupBuffer.length >= ROLLUP_EVERY_SAMPLES && store) {
      const n = rollupBuffer.length;
      const rolled = {
        t: Math.round(rollupBuffer.reduce((s, p) => s + p.t, 0) / n),
        cpu: Math.round(rollupBuffer.reduce((s, p) => s + p.cpu, 0) / n),
        ram: Math.round(rollupBuffer.reduce((s, p) => s + p.ram, 0) / n),
        swap: Math.round(rollupBuffer.reduce((s, p) => s + p.swap, 0) / n),
        disk: Math.round(rollupBuffer.reduce((s, p) => s + p.disk, 0) / n),
        rxBps: Math.round(rollupBuffer.reduce((s, p) => s + p.rxBps, 0) / n),
        txBps: Math.round(rollupBuffer.reduce((s, p) => s + p.txBps, 0) / n),
        load1: Math.round((rollupBuffer.reduce((s, p) => s + p.load1, 0) / n) * 100) / 100,
      };
      rollupBuffer.length = 0;
      try {
        store.appendNdjson('metrics-1m.ndjson', rolled);
      } catch {
        /* do not crash sampler on disk error */
      }
    }

    return point;
  }

  function pruneHistory(nowMs = Date.now()) {
    if (!store) return 0;
    try {
      return store.pruneNdjson('metrics-1m.ndjson', HISTORY_RETENTION_MS, 't', nowMs);
    } catch {
      return 0;
    }
  }

  function series(key) {
    return history.map((p) => ({ t: p.t, v: p[key] }));
  }

  function payload() {
    const info = readMeminfo();
    const mem = memory(info);
    const sw = swap(info);
    const dk = disk();
    return {
      ts: Date.now(),
      windowSeconds: (WINDOW_SAMPLES - 1) * (SAMPLE_MS / 1000),
      sampleSeconds: SAMPLE_MS / 1000,
      thresholds: thresholds(),
      cpu: {
        value: history.length ? history[history.length - 1].cpu : calcCpuPercent(null, readCpuTotals()),
        cores: os.cpus().length,
        history: series('cpu'),
      },
      ram: { ...mem, history: series('ram') },
      swap: { ...sw, history: series('swap') },
      disk: { ...dk, history: series('disk') },
      uptime: uptime(),
      gateway: typeof getGateway === 'function' ? getGateway() : { state: 'unknown', detail: 'no gateway reader', pid: null, processUptimeSec: null, telegram: null, whatsapp: null, version: null, stateAgeSec: null },
      host: {
        hostname: os.hostname(),
        platform: `${os.type()} ${os.release()}`,
        loadavg: os.loadavg().map((n) => Math.round(n * 100) / 100),
      },
    };
  }

  function getRangeMetrics(rangeKey = '5m', nowMs = Date.now()) {
    const range = Object.prototype.hasOwnProperty.call(RANGES, rangeKey) ? rangeKey : '5m';
    const spec = RANGES[range];
    const info = readMeminfo();
    const mem = memory(info);
    const sw = swap(info);
    const dk = disk();
    const latest = history.length ? history[history.length - 1] : null;
    const cpuNow = latest ? latest.cpu : calcCpuPercent(null, readCpuTotals());

    if (range === '5m') {
      return {
        ts: nowMs,
        range,
        windowSeconds: spec.spanMs / 1000,
        sampleSeconds: spec.sampleSeconds,
        thresholds: thresholds(),
        cpu: { value: cpuNow, cores: os.cpus().length, history: series('cpu') },
        ram: { ...mem, history: series('ram') },
        swap: { ...sw, history: series('swap') },
        disk: { ...dk, history: series('disk') },
        net: {
          rxBps: lastNetRate.rxBps,
          txBps: lastNetRate.txBps,
          rxBytes: lastNetTotals.rxBytes,
          txBytes: lastNetTotals.txBytes,
          interfaces: lastNetTotals.interfaces,
          history: history.map((p) => ({ t: p.t, rxBps: p.rxBps, txBps: p.txBps })),
        },
        uptime: uptime(),
        host: {
          hostname: os.hostname(),
          platform: `${os.type()} ${os.release()}`,
          loadavg: os.loadavg().map((n) => Math.round(n * 100) / 100),
        },
      };
    }

    const sinceTs = nowMs - spec.spanMs;
    const stored = store ? store.readNdjson('metrics-1m.ndjson', { limit: 12000, sinceTs }) : [];
    const combined = stored.slice();
    if (latest && (!combined.length || latest.t > combined[combined.length - 1].t)) {
      combined.push(latest);
    }

    const netHistory = combined.map((p) => ({
      t: p.t,
      rxBps: Number.isFinite(p.rxBps) ? p.rxBps : 0,
      txBps: Number.isFinite(p.txBps) ? p.txBps : 0,
    }));
    const maxPts = spec.maxPoints;
    const dsNet = downsampleSeries(netHistory.map((p) => ({ t: p.t, v: p.rxBps })), maxPts)
      .map((rxP, idx) => {
        const txDs = downsampleSeries(netHistory.map((p) => ({ t: p.t, v: p.txBps })), maxPts);
        return { t: rxP.t, rxBps: rxP.v, txBps: txDs[idx]?.v ?? 0 };
      });

    return {
      ts: nowMs,
      range,
      windowSeconds: spec.spanMs / 1000,
      sampleSeconds: spec.sampleSeconds,
      thresholds: thresholds(),
      samplesCount: combined.length,
      cpu: { value: cpuNow, cores: os.cpus().length, history: downsampleSeries(combined.map((p) => ({ t: p.t, v: p.cpu })), maxPts) },
      ram: { ...mem, history: downsampleSeries(combined.map((p) => ({ t: p.t, v: p.ram })), maxPts) },
      swap: { ...sw, history: downsampleSeries(combined.map((p) => ({ t: p.t, v: p.swap })), maxPts) },
      disk: { ...dk, history: downsampleSeries(combined.map((p) => ({ t: p.t, v: p.disk })), maxPts) },
      net: {
        rxBps: lastNetRate.rxBps,
        txBps: lastNetRate.txBps,
        rxBytes: lastNetTotals.rxBytes,
        txBytes: lastNetTotals.txBytes,
        interfaces: lastNetTotals.interfaces,
        history: dsNet,
      },
      uptime: uptime(),
      host: {
        hostname: os.hostname(),
        platform: `${os.type()} ${os.release()}`,
        loadavg: os.loadavg().map((n) => Math.round(n * 100) / 100),
      },
    };
  }

  return {
    SAMPLE_MS,
    WINDOW_SAMPLES,
    sample,
    pruneHistory,
    payload,
    getRangeMetrics,
    getNetSnapshot: () => ({ ...lastNetRate, ...lastNetTotals }),
  };
}

module.exports = {
  SAMPLE_MS,
  WINDOW_SAMPLES,
  RANGES,
  calcCpuPercent,
  parseMeminfo,
  readMeminfo,
  memory,
  swap,
  disk,
  uptime,
  parseNetDev,
  readNetDev,
  calcNetRate,
  downsampleSeries,
  createMetrics,
};
