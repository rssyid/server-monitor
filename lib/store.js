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

function defaultConfig() {
  return {
    thresholds: {
      cpu: { ...DEFAULT_THRESHOLDS.cpu },
      ram: { ...DEFAULT_THRESHOLDS.ram },
      swap: { ...DEFAULT_THRESHOLDS.swap },
      disk: { ...DEFAULT_THRESHOLDS.disk },
    },
    apps: [],
    hermes: {
      bin: '',
      home: '',
      logPath: '',
    },
    caddy: {
      bin: '',
      caddyfilePath: '/etc/caddy/Caddyfile',
      useSudo: false,
    },
    extraConfigs: [],
    notifications: { ...DEFAULT_NOTIFICATIONS },
  };
}

function clampThresholdPair(pair, fallback) {
  const watch = Number(pair?.watch);
  const high = Number(pair?.high);
  const w = Number.isFinite(watch) ? Math.max(1, Math.min(99, Math.round(watch))) : fallback.watch;
  const h = Number.isFinite(high) ? Math.max(w + 1 <= 100 ? w + 1 : 100, Math.min(100, Math.round(high))) : fallback.high;
  return { watch: Math.min(w, h - 1 >= 1 ? h - 1 : 1), high: h };
}

function mergeConfig(raw) {
  const base = defaultConfig();
  if (!raw || typeof raw !== 'object') return base;
  if (raw.thresholds && typeof raw.thresholds === 'object') {
    for (const k of ['cpu', 'ram', 'swap', 'disk']) {
      base.thresholds[k] = clampThresholdPair(raw.thresholds[k], DEFAULT_THRESHOLDS[k]);
    }
  }
  if (Array.isArray(raw.apps)) base.apps = raw.apps.filter((a) => a && typeof a === 'object' && a.id);
  if (raw.hermes && typeof raw.hermes === 'object') {
    base.hermes = {
      bin: typeof raw.hermes.bin === 'string' ? raw.hermes.bin : '',
      home: typeof raw.hermes.home === 'string' ? raw.hermes.home : '',
      logPath: typeof raw.hermes.logPath === 'string' ? raw.hermes.logPath : '',
    };
  }
  if (raw.caddy && typeof raw.caddy === 'object') {
    base.caddy = {
      bin: typeof raw.caddy.bin === 'string' ? raw.caddy.bin : '',
      caddyfilePath: typeof raw.caddy.caddyfilePath === 'string' && raw.caddy.caddyfilePath.trim()
        ? raw.caddy.caddyfilePath.trim()
        : '/etc/caddy/Caddyfile',
      useSudo: Boolean(raw.caddy.useSudo),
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

function createStore(dataDir) {
  const rootDir = path.resolve(dataDir);
  const backupDir = path.join(rootDir, 'backups');
  const deployLogsDir = path.join(rootDir, 'deploy-logs');
  const configFile = path.join(rootDir, 'config.json');
  const sessionsFile = path.join(rootDir, 'sessions.json');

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
      return mergeConfig(raw);
    } catch {
      return defaultConfig();
    }
  }

  function writeConfig(next) {
    const merged = mergeConfig(next);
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
    ensureDir,
    fileFor,
    readConfig,
    writeConfig,
    readSessions,
    writeSessions,
    appendNdjson,
    readNdjson,
    pruneNdjson,
    writeAudit,
  };
}

module.exports = {
  DEFAULT_THRESHOLDS,
  DEFAULT_NOTIFICATIONS,
  defaultConfig,
  mergeConfig,
  clampThresholdPair,
  writeFileAtomic,
  writeJsonAtomic,
  createStore,
};
