'use strict';

const path = require('path');
const { execFile, spawn } = require('child_process');
const { augmentedEnv, findExecutable, readTailFile } = require('./hermes');

const PM2_NAME_RE = /^[a-zA-Z0-9._-]+$/;
const ALLOWED_ACTIONS = new Set(['restart', 'reload', 'stop', 'start']);

function resolvePm2Bin(configuredBin = '') {
  return findExecutable([
    configuredBin,
    process.env.PM2_BIN,
    'pm2',
    path.join(path.dirname(process.execPath), 'pm2'),
    '/usr/local/bin/pm2',
    '/usr/bin/pm2',
  ]);
}

function detectRuntime(proc) {
  const interp = String(proc?.pm2_env?.exec_interpreter || '').toLowerCase();
  const script = String(proc?.pm2_env?.pm_exec_path || '').toLowerCase();
  if (interp.includes('python') || interp.includes('uvicorn') || interp.includes('gunicorn') || script.endsWith('.py')) {
    return 'python';
  }
  if (interp === 'node' || interp.includes('/node') || /\.(c|m)?js$/.test(script)) {
    return 'node';
  }
  return 'other';
}

function parsePm2List(stdout, selfPid = process.pid) {
  const text = String(stdout || '');
  const start = text.indexOf('[');
  const end = text.lastIndexOf(']');
  if (start === -1 || end === -1 || end < start) {
    throw new Error('PM2 output did not contain a JSON process array.');
  }
  const raw = JSON.parse(text.slice(start, end + 1));
  if (!Array.isArray(raw)) {
    throw new Error('PM2 jlist did not return an array.');
  }
  return raw.map((p) => {
    const env = p.pm2_env || {};
    const status = String(env.status || 'unknown').toLowerCase();
    const uptimeMs = status === 'online' && Number.isFinite(env.pm_uptime) ? Math.max(0, Date.now() - env.pm_uptime) : 0;
    const pid = Number.isFinite(p.pid) && p.pid > 0 ? p.pid : null;
    return {
      name: String(p.name || ''),
      pmId: Number.isFinite(p.pm_id) ? p.pm_id : null,
      pid,
      status,
      runtime: detectRuntime(p),
      cwd: String(env.pm_cwd || ''),
      script: String(env.pm_exec_path || ''),
      cpu: Number.isFinite(p.monit?.cpu) ? p.monit.cpu : 0,
      memory: Number.isFinite(p.monit?.memory) ? p.monit.memory : 0,
      uptimeSec: Math.round(uptimeMs / 1000),
      restarts: Number.isFinite(env.restart_time) ? env.restart_time : 0,
      outLog: String(env.pm_out_log_path || ''),
      errLog: String(env.pm_err_log_path || ''),
      isSelf: pid === selfPid || (Boolean(process.env.name) && p.name === process.env.name && process.env.pm_id !== undefined),
    };
  });
}

function listProcesses({ bin = '' } = {}) {
  return new Promise((resolve) => {
    const resolved = resolvePm2Bin(bin);
    if (!resolved.found) {
      resolve({
        available: false,
        bin: '',
        error: 'PM2 binary not found. Set PM2_BIN in .env if installed outside PATH.',
        processes: [],
      });
      return;
    }
    execFile(
      resolved.bin,
      ['jlist'],
      { timeout: 10000, maxBuffer: 4 * 1024 * 1024, env: augmentedEnv() },
      (err, stdout, stderr) => {
        if (err) {
          resolve({
            available: false,
            bin: resolved.bin,
            error: String(stderr || err.message || 'pm2 jlist failed').trim(),
            processes: [],
          });
          return;
        }
        try {
          resolve({
            available: true,
            bin: resolved.bin,
            error: null,
            processes: parsePm2List(stdout),
          });
        } catch (parseErr) {
          resolve({
            available: false,
            bin: resolved.bin,
            error: parseErr.message,
            processes: [],
          });
        }
      },
    );
  });
}

async function controlProcess(name, action, opts = {}) {
  if (!ALLOWED_ACTIONS.has(action)) {
    return { ok: false, status: 400, error: `Invalid PM2 action: ${action}` };
  }
  if (!PM2_NAME_RE.test(String(name || ''))) {
    return { ok: false, status: 400, error: 'Invalid PM2 process name.' };
  }
  const listing = await listProcesses(opts);
  if (!listing.available) {
    return { ok: false, status: 503, error: listing.error || 'PM2 is unavailable.' };
  }
  const proc = listing.processes.find((p) => p.name === name);
  if (!proc) {
    return { ok: false, status: 404, error: `PM2 process "${name}" not found.` };
  }

  if (proc.isSelf && (action === 'restart' || action === 'reload')) {
    const pm2Bin = listing.bin;
    return {
      ok: true,
      selfRestart: true,
      action,
      name,
      stdout: `Scheduled detached ${action} for self process "${name}" in 1s.`,
      stderr: '',
      triggerSelfRestart() {
        const child = spawn(
          'sh',
          ['-c', 'sleep 1 && exec "$1" "$2" "$3"', '_', pm2Bin, action, name],
          { detached: true, stdio: 'ignore', env: augmentedEnv() },
        );
        child.unref();
      },
    };
  }

  return new Promise((resolve) => {
    execFile(
      listing.bin,
      [action, name],
      { timeout: 20000, maxBuffer: 1024 * 1024, env: augmentedEnv() },
      (err, stdout, stderr) => {
        resolve({
          ok: !err,
          status: err ? 500 : 200,
          selfRestart: false,
          action,
          name,
          stdout: String(stdout || '').trim(),
          stderr: String(stderr || (err ? err.message : '')).trim(),
          error: err ? String(stderr || err.message).trim() : null,
        });
      },
    );
  });
}

async function readProcessLogs(name, { stream = 'both', lines = 200 } = {}, opts = {}) {
  if (!PM2_NAME_RE.test(String(name || ''))) {
    return { ok: false, status: 400, error: 'Invalid PM2 process name.' };
  }
  const listing = await listProcesses(opts);
  if (!listing.available) {
    return { ok: false, status: 503, error: listing.error || 'PM2 is unavailable.' };
  }
  const proc = listing.processes.find((p) => p.name === name);
  if (!proc) {
    return { ok: false, status: 404, error: `PM2 process "${name}" not found.` };
  }

  const parts = [];
  if (stream === 'out' || stream === 'both') {
    if (proc.outLog) {
      try {
        const tail = readTailFile(proc.outLog, lines);
        parts.push({ stream: 'out', ...tail });
      } catch (err) {
        parts.push({ stream: 'out', path: proc.outLog, content: '', error: err.message });
      }
    }
  }
  if (stream === 'err' || stream === 'both') {
    if (proc.errLog) {
      try {
        const tail = readTailFile(proc.errLog, lines);
        parts.push({ stream: 'err', ...tail });
      } catch (err) {
        parts.push({ stream: 'err', path: proc.errLog, content: '', error: err.message });
      }
    }
  }

  return { ok: true, name, runtime: proc.runtime, streams: parts };
}

module.exports = {
  PM2_NAME_RE,
  resolvePm2Bin,
  detectRuntime,
  parsePm2List,
  listProcesses,
  controlProcess,
  readProcessLogs,
};
