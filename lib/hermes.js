'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

function augmentedEnv(extra = {}) {
  const home = os.homedir();
  const baseDirs = [
    path.dirname(process.execPath),
    path.join(home, '.local', 'bin'),
    path.join(home, '.hermes', 'venv', 'bin'),
    '/usr/local/bin',
    '/usr/bin',
    '/bin',
  ];
  const current = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const seen = new Set();
  const merged = [];
  for (const dir of [...current, ...baseDirs]) {
    if (!dir || seen.has(dir)) continue;
    seen.add(dir);
    merged.push(dir);
  }
  return { ...process.env, ...extra, PATH: merged.join(path.delimiter) };
}

function isExecutable(filePath) {
  try {
    fs.accessSync(filePath, fs.constants.X_OK);
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function findExecutable(candidates) {
  const searched = [];
  const pathDirs = augmentedEnv().PATH.split(path.delimiter).filter(Boolean);
  for (const raw of candidates) {
    if (!raw || typeof raw !== 'string') continue;
    const candidate = raw.trim();
    if (!candidate) continue;
    if (candidate.includes(path.sep)) {
      searched.push(candidate);
      if (isExecutable(candidate)) return { found: true, bin: candidate, searched };
      continue;
    }
    for (const dir of pathDirs) {
      const full = path.join(dir, candidate);
      searched.push(full);
      if (isExecutable(full)) return { found: true, bin: full, searched };
    }
  }
  return { found: false, bin: '', searched: Array.from(new Set(searched)) };
}

function readTailFile(filePath, lines = 200, maxBytes = 131072) {
  const safeLines = Math.max(10, Math.min(1000, Number(lines) || 200));
  const stat = fs.statSync(filePath);
  const size = stat.size;
  const start = Math.max(0, size - maxBytes);
  const len = size - start;
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(len);
    if (len > 0) fs.readSync(fd, buf, 0, len, start);
    let text = buf.toString('utf8');
    const truncated = start > 0;
    if (truncated) {
      const nl = text.indexOf('\n');
      if (nl !== -1) text = text.slice(nl + 1);
    }
    const allLines = text.split(/\r?\n/);
    if (allLines.length && allLines[allLines.length - 1] === '') allLines.pop();
    const sliced = allLines.slice(-safeLines);
    return {
      path: filePath,
      size,
      mtimeMs: stat.mtimeMs,
      truncated: truncated || allLines.length > sliced.length,
      lines: sliced.length,
      content: sliced.join('\n'),
    };
  } finally {
    fs.closeSync(fd);
  }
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

function defaultHermesHome(configuredHome) {
  if (configuredHome && configuredHome.trim()) return path.resolve(configuredHome.trim());
  if (process.env.HERMES_HOME && process.env.HERMES_HOME.trim()) return path.resolve(process.env.HERMES_HOME.trim());
  return path.join(os.homedir(), '.hermes');
}

function gateway(hermesHome = defaultHermesHome()) {
  const pidFile = path.join(hermesHome, 'gateway.pid');
  const stateFile = path.join(hermesHome, 'gateway_state.json');
  const result = {
    state: 'unknown',
    detail: 'no pid file',
    pid: null,
    processUptimeSec: null,
    telegram: null,
    whatsapp: null,
    version: null,
    stateAgeSec: null,
  };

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

function resolveHermesBin(configuredBin = '') {
  const home = os.homedir();
  return findExecutable([
    configuredBin,
    process.env.HERMES_BIN,
    'hermes',
    path.join(home, '.local', 'bin', 'hermes'),
    path.join(home, '.hermes', 'venv', 'bin', 'hermes'),
    '/usr/local/bin/hermes',
  ]);
}

function runGatewayAction(action, { bin = '', hermesHome = defaultHermesHome() } = {}) {
  return new Promise((resolve) => {
    if (!['start', 'stop', 'restart'].includes(action)) {
      resolve({ ok: false, action, exitCode: 1, stdout: '', stderr: `Invalid Hermes action: ${action}`, gateway: gateway(hermesHome) });
      return;
    }
    const resolved = resolveHermesBin(bin);
    if (!resolved.found) {
      resolve({
        ok: false,
        action,
        exitCode: 127,
        stdout: '',
        stderr: 'Could not locate the hermes binary. Set HERMES_BIN in .env or in Audit > Settings.',
        bin: '',
        gateway: gateway(hermesHome),
      });
      return;
    }

    execFile(
      resolved.bin,
      ['gateway', action],
      { timeout: 30000, maxBuffer: 1024 * 1024, env: augmentedEnv() },
      (err, stdout, stderr) => {
        setTimeout(() => {
          resolve({
            ok: !err,
            action,
            exitCode: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
            stdout: String(stdout || '').trim(),
            stderr: String(stderr || (err ? err.message : '')).trim(),
            bin: resolved.bin,
            gateway: gateway(hermesHome),
          });
        }, 800);
      },
    );
  });
}

function listHermesLogs(hermesHome = defaultHermesHome(), configuredLogPath = '') {
  const files = [];
  const seen = new Set();

  let realHome = '';
  try {
    realHome = fs.realpathSync(hermesHome);
  } catch {
    realHome = '';
  }

  function addIfReadable(filePath, label, requireInsideHome) {
    try {
      const real = fs.realpathSync(filePath);
      if (requireInsideHome && realHome && !real.startsWith(`${realHome}${path.sep}`) && real !== realHome) return;
      const st = fs.statSync(real);
      if (!st.isFile() || seen.has(real)) return;
      seen.add(real);
      files.push({
        id: label,
        label,
        path: real,
        size: st.size,
        mtimeMs: st.mtimeMs,
      });
    } catch {
      /* ignore missing/unreadable files */
    }
  }

  if (configuredLogPath && configuredLogPath.trim()) {
    const resolved = path.resolve(configuredLogPath.trim());
    addIfReadable(resolved, path.basename(resolved), false);
  }

  for (const dir of [hermesHome, path.join(hermesHome, 'logs')]) {
    try {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        if (!/\.(log|out|err)$/i.test(entry.name)) continue;
        const rel = path.relative(hermesHome, path.join(dir, entry.name));
        addIfReadable(path.join(dir, entry.name), rel, true);
      }
    } catch {
      /* dir missing or unreadable */
    }
  }

  files.sort((a, b) => b.mtimeMs - a.mtimeMs);
  return files;
}

module.exports = {
  augmentedEnv,
  findExecutable,
  readTailFile,
  parseGatewayState,
  defaultHermesHome,
  gateway,
  resolveHermesBin,
  runGatewayAction,
  listHermesLogs,
};
