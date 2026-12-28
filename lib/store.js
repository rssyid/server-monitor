'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DEFAULT_THRESHOLDS = {
  cpu: { watch: 60, high: 85 },
  ram: { watch: 70, high: 90 },
  swap: { watch: 25, high: 60 },
  disk: { watch: 80, high: 92 },
};

const DEFAULT_NOTIFICATIONS = {
  enabled: true,
  onDeploySuccess: true,
  onDeployFail: true,
  onServiceAction: true,
  onConfigSave: false,
  onCaddyReload: true,
};

const DEFAULT_WATCHDOG = {
  enabled: true,
  metricSustainSec: 60,
  serviceSustainSec: 15,
  cooldownMin: 30,
  sslWarnDays: 14,
  pm2RestartLoopCount: 3,
  pm2RestartWindowMin: 5,
  notifyRecovery: true,
};

const DEFAULT_PRESETS = [
  { id: 'pm2-save', label: 'PM2 Save', command: 'pm2 save', description: 'Persist current PM2 process list for reboot.' },
  { id: 'disk-df', label: 'Disk Usage', command: 'df -h /', description: 'Show root filesystem capacity and mount stats.' },
  { id: 'mem-free', label: 'Memory Summary', command: 'free -h', description: 'Show human-readable RAM and swap summary.' },
  { id: 'systemd-core', label: 'Core Services', command: 'systemctl is-active caddy cron ssh || true', description: 'Check systemd status of caddy, cron, and ssh.' },
  { id: 'git-status-all', label: 'Git Status (All Apps)', command: '__builtin:git-status-all__', description: 'Check branch, commit, and dirty files across managed repos.' },
];

function clonePresets(list) {
  return list.map((p) => ({
    id: String(p.id).trim(),
    label: String(p.label || p.id).trim().slice(0, 80),
    command: String(p.command || '').trim().slice(0, 600),
    description: String(p.description || '').trim().slice(0, 200),
  })).filter((p) => p.id && p.command);
}

function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function defaultConfig(envRef = process.env) {
  return {
    thresholds: {
      cpu: { ...DEFAULT_THRESHOLDS.cpu },
      ram: { ...DEFAULT_THRESHOLDS.ram },
      swap: { ...DEFAULT_THRESHOLDS.swap },
      disk: { ...DEFAULT_THRESHOLDS.disk },
    },
    apps: [],
    hermes: {
      bin: String(envRef.HERMES_BIN || '').trim(),
      home: String(envRef.HERMES_HOME || '').trim(),
      logPath: String(envRef.HERMES_LOG_PATH || '').trim(),
    },
    caddy: {
      bin: String(envRef.CADDY_BIN || '').trim(),
      caddyfilePath: String(envRef.CADDYFILE_PATH || '').trim() || '/etc/caddy/Caddyfile',
      useSudo: String(envRef.CADDY_USE_SUDO || '').toLowerCase() === 'true',
    },
    extraConfigs: [],
    notifications: { ...DEFAULT_NOTIFICATIONS },
    watchdog: { ...DEFAULT_WATCHDOG },
    commandPresets: clonePresets(DEFAULT_PRESETS),
  };
}

function clampThresholdPair(pair, fallback) {
  const watch = Number(pair?.watch);
  const high = Number(pair?.high);
  const w = Number.isFinite(watch) ? Math.max(1, Math.min(99, Math.round(watch))) : fallback.watch;
  const h = Number.isFinite(high) ? Math.max(w + 1 <= 100 ? w + 1 : 100, Math.min(100, Math.round(high))) : fallback.high;
  return { watch: Math.min(w, h - 1 >= 1 ? h - 1 : 1), high: h };
}

function mergeConfig(raw, envRef = process.env) {
  const base = defaultConfig(envRef);
  if (!raw || typeof raw !== 'object') return base;
  if (raw.thresholds && typeof raw.thresholds === 'object') {
    for (const k of ['cpu', 'ram', 'swap', 'disk']) {
      base.thresholds[k] = clampThresholdPair(raw.thresholds[k], DEFAULT_THRESHOLDS[k]);
    }
  }
  if (Array.isArray(raw.apps)) {
    base.apps = raw.apps
      .filter((a) => a && typeof a === 'object' && a.id)
      .map((a) => ({
        ...a,
        webhookEnabled: Boolean(a.webhookEnabled),
        webhookSecret: typeof a.webhookSecret === 'string' ? a.webhookSecret : '',
      }));
  }
  if (raw.hermes && typeof raw.hermes === 'object') {
    base.hermes = {
      bin: typeof raw.hermes.bin === 'string' && raw.hermes.bin.trim() ? raw.hermes.bin.trim() : base.hermes.bin,
      home: typeof raw.hermes.home === 'string' && raw.hermes.home.trim() ? raw.hermes.home.trim() : base.hermes.home,
      logPath: typeof raw.hermes.logPath === 'string' && raw.hermes.logPath.trim() ? raw.hermes.logPath.trim() : base.hermes.logPath,
    };
  }
  if (raw.caddy && typeof raw.caddy === 'object') {
    base.caddy = {
      bin: typeof raw.caddy.bin === 'string' && raw.caddy.bin.trim() ? raw.caddy.bin.trim() : base.caddy.bin,
      caddyfilePath: typeof raw.caddy.caddyfilePath === 'string' && raw.caddy.caddyfilePath.trim()
        ? raw.caddy.caddyfilePath.trim()
        : base.caddy.caddyfilePath,
      useSudo: typeof raw.caddy.useSudo === 'boolean' ? raw.caddy.useSudo : base.caddy.useSudo,
    };
  }
  if (Array.isArray(raw.extraConfigs)) {
    base.extraConfigs = raw.extraConfigs.filter((c) => c && typeof c === 'object' && c.id && c.path);
  }
  if (raw.notifications && typeof raw.notifications === 'object') {
    for (const k of Object.keys(DEFAULT_NOTIFICATIONS)) {
      if (typeof raw.notifications[k] === 'boolean') base.notifications[k] = raw.notifications[k];
    }
  }
  if (raw.watchdog && typeof raw.watchdog === 'object') {
    base.watchdog = {
      enabled: typeof raw.watchdog.enabled === 'boolean' ? raw.watchdog.enabled : DEFAULT_WATCHDOG.enabled,
      metricSustainSec: clampInt(raw.watchdog.metricSustainSec, 10, 600, DEFAULT_WATCHDOG.metricSustainSec),
      serviceSustainSec: clampInt(raw.watchdog.serviceSustainSec, 5, 300, DEFAULT_WATCHDOG.serviceSustainSec),
      cooldownMin: clampInt(raw.watchdog.cooldownMin, 1, 1440, DEFAULT_WATCHDOG.cooldownMin),
      sslWarnDays: clampInt(raw.watchdog.sslWarnDays, 1, 90, DEFAULT_WATCHDOG.sslWarnDays),
      pm2RestartLoopCount: clampInt(raw.watchdog.pm2RestartLoopCount, 2, 50, DEFAULT_WATCHDOG.pm2RestartLoopCount),
      pm2RestartWindowMin: clampInt(raw.watchdog.pm2RestartWindowMin, 1, 60, DEFAULT_WATCHDOG.pm2RestartWindowMin),
      notifyRecovery: typeof raw.watchdog.notifyRecovery === 'boolean' ? raw.watchdog.notifyRecovery : DEFAULT_WATCHDOG.notifyRecovery,
    };
  }
  if (Array.isArray(raw.commandPresets)) {
    base.commandPresets = clonePresets(raw.commandPresets);
  }
  return base;
}

function writeFileAtomic(filePath, content, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmpPath, content, { mode });
  fs.renameSync(tmpPath, filePath);
  if (mode !== undefined) {
    try {
      fs.chmodSync(filePath, mode);
    } catch {
      /* best effort */
    }
  }
}

function writeJsonAtomic(filePath, data, mode = 0o600) {
  writeFileAtomic(filePath, `${JSON.stringify(data, null, 2)}\n`, mode);
}

function createStore(dataDir, envRef = process.env) {
  const rootDir = path.resolve(dataDir);
  const backupDir = path.join(rootDir, 'backups');
  const deployLogsDir = path.join(rootDir, 'deploy-logs');
  const configFile = path.join(rootDir, 'config.json');
  const sessionsFile = path.join(rootDir, 'sessions.json');
  const watchdogFile = path.join(rootDir, 'watchdog.json');

  function ensureDir(dir = rootDir) {
    fs.mkdirSync(dir, { recursive: true });
  }

  function fileFor(name) {
    if (!/^[a-zA-Z0-9._-]+$/.test(name)) {
      throw new Error(`Invalid store filename: ${name}`);
    }
    return path.join(rootDir, name);
  }

  function readConfig() {
    try {
      const raw = JSON.parse(fs.readFileSync(configFile, 'utf8'));
      return mergeConfig(raw, envRef);
    } catch {
      return defaultConfig(envRef);
    }
  }

  function writeConfig(next) {
    const merged = mergeConfig(next, envRef);
    writeJsonAtomic(configFile, merged, 0o600);
    return merged;
  }

  function readSessions() {
    try {
      const raw = JSON.parse(fs.readFileSync(sessionsFile, 'utf8'));
      return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    } catch {
      return {};
    }
  }

  function writeSessions(mapObj) {
    writeJsonAtomic(sessionsFile, mapObj && typeof mapObj === 'object' ? mapObj : {}, 0o600);
  }

  function readWatchdogState() {
    try {
      const raw = JSON.parse(fs.readFileSync(watchdogFile, 'utf8'));
      if (raw && typeof raw === 'object') {
        return {
          alerts: raw.alerts && typeof raw.alerts === 'object' ? raw.alerts : {},
          history: Array.isArray(raw.history) ? raw.history : [],
          lastCheckAt: Number.isFinite(raw.lastCheckAt) ? raw.lastCheckAt : null,
          lastSslCheckAt: Number.isFinite(raw.lastSslCheckAt) ? raw.lastSslCheckAt : null,
        };
      }
    } catch {
      /* empty state */
    }
    return { alerts: {}, history: [], lastCheckAt: null, lastSslCheckAt: null };
  }

  function writeWatchdogState(obj) {
    const safe = {
      alerts: obj?.alerts && typeof obj.alerts === 'object' ? obj.alerts : {},
      history: Array.isArray(obj?.history) ? obj.history.slice(-50) : [],
      lastCheckAt: Number.isFinite(obj?.lastCheckAt) ? obj.lastCheckAt : null,
      lastSslCheckAt: Number.isFinite(obj?.lastSslCheckAt) ? obj.lastSslCheckAt : null,
    };
    writeJsonAtomic(watchdogFile, safe, 0o600);
    return safe;
  }

  function appendNdjson(name, obj) {
    const file = fileFor(name);
    ensureDir(path.dirname(file));
    fs.appendFileSync(file, `${JSON.stringify(obj)}\n`, { mode: 0o600 });
  }

  function readNdjson(name, { limit = 500, sinceTs = 0 } = {}) {
    const file = fileFor(name);
    let raw;
    try {
      raw = fs.readFileSync(file, 'utf8');
    } catch {
      return [];
    }
    const items = [];
    const lines = raw.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        const obj = JSON.parse(line);
        const ts = Number(obj.t ?? obj.ts ?? 0);
        if (sinceTs && ts < sinceTs) continue;
        items.push(obj);
      } catch {
        /* skip corrupt line */
      }
    }
    if (limit > 0 && items.length > limit) {
      return items.slice(items.length - limit);
    }
    return items;
  }

  function pruneNdjson(name, maxAgeMs, tsField = 't', nowMs = Date.now()) {
    const file = fileFor(name);
    let raw;
    try {
      raw = fs.readFileSync(file, 'utf8');
    } catch {
      return 0;
    }
    const cutoff = nowMs - maxAgeMs;
    const kept = [];
    let removed = 0;
    for (const line of raw.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const obj = JSON.parse(trimmed);
        const ts = Number(obj[tsField] ?? obj.t ?? obj.ts ?? 0);
        if (ts >= cutoff) kept.push(trimmed);
        else removed += 1;
      } catch {
        removed += 1;
      }
    }
    if (removed > 0) {
      writeFileAtomic(file, kept.length ? `${kept.join('\n')}\n` : '', 0o600);
    }
    return removed;
  }

  function writeAudit({ actor = 'system', ip = '', action, target = '', status = 'ok', detail = '' }) {
    const entry = {
      ts: Date.now(),
      actor: String(actor || 'system').slice(0, 64),
      ip: String(ip || '').slice(0, 64),
      action: String(action || 'unknown').slice(0, 64),
      target: String(target || '').slice(0, 128),
      status: String(status || 'ok').slice(0, 32),
      detail: String(detail || '').slice(0, 500),
    };
    appendNdjson('audit.ndjson', entry);
    return entry;
  }

  return {
    rootDir,
    backupDir,
    deployLogsDir,
    configFile,
    sessionsFile,
    watchdogFile,
    ensureDir,
    fileFor,
    readConfig,
    writeConfig,
    readSessions,
    writeSessions,
    readWatchdogState,
    writeWatchdogState,
    appendNdjson,
    readNdjson,
    pruneNdjson,
    writeAudit,
  };
}

module.exports = {
  DEFAULT_THRESHOLDS,
  DEFAULT_NOTIFICATIONS,
  DEFAULT_WATCHDOG,
  DEFAULT_PRESETS,
  defaultConfig,
  mergeConfig,
  clampThresholdPair,
  writeFileAtomic,
  writeJsonAtomic,
  createStore,
};
