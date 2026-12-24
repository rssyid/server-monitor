'use strict';

const express = require('express');
const fs = require('fs');
const os = require('os');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3001);
const HERMES_HOME = process.env.HERMES_HOME || path.join(os.homedir(), '.hermes');

const SAMPLE_MS = 5000;
const WINDOW_SAMPLES = 61; // five minutes at one sample every five seconds

// Thresholds are per metric: the share of a disk that is worrying is not the
// share of swap that is worrying.
const THRESHOLDS = {
  cpu: { watch: 60, high: 85 },
  ram: { watch: 70, high: 90 },
  swap: { watch: 25, high: 60 },
  disk: { watch: 80, high: 92 },
};

const history = [];
let prevCpu = null;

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

function platformState(platforms, name) {
  if (!platforms || typeof platforms !== 'object') return null;
  if (typeof platforms[name]?.state === 'string') return platforms[name].state;
  const suffix = `:${name}`;
  const key = Object.keys(platforms).find((k) => k.endsWith(suffix));
  return key && typeof platforms[key]?.state === 'string' ? platforms[key].state : null;
}

function parseGatewayState(state, nowMs = Date.now()) {
  const updated = Date.parse(state?.updated_at || '');
  return {
    telegram: platformState(state?.platforms, 'telegram'),
    whatsapp: platformState(state?.platforms, 'whatsapp'),
    version: state?.code_version ?? null,
    stateAgeSec: Number.isFinite(updated) ? Math.max(0, Math.round((nowMs - updated) / 1000)) : null,
  };
}

// The gateway is not a systemd unit on this host: it is a tracked process that
// writes its own pid file. Read that file, then confirm the process is alive and
// is the process the file claims, so the panel never reports a state it did not
// check.
function gateway() {
  const pidFile = path.join(HERMES_HOME, 'gateway.pid');
  const stateFile = path.join(HERMES_HOME, 'gateway_state.json');
  const result = { state: 'unknown', detail: 'no pid file', pid: null, processUptimeSec: null, telegram: null, whatsapp: null, version: null, stateAgeSec: null };

  let record;
  try {
    record = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  } catch {
    result.state = 'stopped';
    result.detail = 'gateway.pid missing or unreadable';
    return result;
  }

  const pid = Number(record.pid);
  result.pid = Number.isFinite(pid) ? pid : null;
  if (!result.pid) {
    result.state = 'stopped';
    result.detail = 'gateway.pid carries no pid';
    return result;
  }

  let cmdline = '';
  try {
    cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0/g, ' ');
  } catch {
    result.state = 'stopped';
    result.detail = `pid ${pid} is not running`;
    return result;
  }
  if (!/gateway/i.test(cmdline)) {
    result.state = 'unknown';
    result.detail = `pid ${pid} is running but is not the gateway`;
    return result;
  }

  result.state = 'running';
  result.detail = `pid ${pid}`;

  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
    const startTicks = Number(fields[19]);
    const bootSec = parseFloat(fs.readFileSync('/proc/uptime', 'utf8').split(' ')[0]);
    const hz = 100;
    if (Number.isFinite(startTicks)) result.processUptimeSec = Math.max(0, Math.round(bootSec - startTicks / hz));
  } catch {
    /* uptime of the child process is a bonus, not the verdict */
  }

  try {
    const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    Object.assign(result, parseGatewayState(state));
  } catch {
    /* state file is optional detail */
  }

  return result;
}

function sample() {
  const curr = readCpuTotals();
  const cpu = calcCpuPercent(prevCpu, curr);
  prevCpu = curr;
  const info = readMeminfo();
  const point = {
    t: Date.now(),
    cpu,
    ram: memory(info).percent,
    swap: swap(info).percent,
    disk: disk().percent,
  };
  history.push(point);
  while (history.length > WINDOW_SAMPLES) history.shift();
  return point;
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
    thresholds: THRESHOLDS,
    cpu: { value: history.length ? history[history.length - 1].cpu : calcCpuPercent(null, readCpuTotals()), cores: os.cpus().length, history: series('cpu') },
    ram: { ...mem, history: series('ram') },
    swap: { ...sw, history: series('swap') },
    disk: { ...dk, history: series('disk') },
    uptime: uptime(),
    gateway: gateway(),
    host: { hostname: os.hostname(), platform: `${os.type()} ${os.release()}`, loadavg: os.loadavg().map((n) => Math.round(n * 100) / 100) },
  };
}

app.use(express.static(path.join(__dirname, 'public'), { maxAge: 0, etag: false }));

app.get('/api/stats', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(payload());
});

if (require.main === module) {
  sample();
  setInterval(sample, SAMPLE_MS);
  app.listen(PORT, () => {
    console.log(`Server monitor on http://localhost:${PORT}`);
  });
}

module.exports = { calcCpuPercent, parseMeminfo, parseGatewayState, payload };
