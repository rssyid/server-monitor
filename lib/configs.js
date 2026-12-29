'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { writeFileAtomic } = require('./store');

const SENSITIVE_KEY_RE = /(TOKEN|SECRET|KEY|PASS|PWD|AUTH|PRIVATE|COOKIE|CREDENTIAL|DATABASE_URL|DSN|WEBHOOK)/i;
const MASK_SENTINEL = '__SM_MASKED__';
const MAX_BACKUPS_PER_FILE = 20;
const MAX_CONFIG_BYTES = 512 * 1024;

function isSensitiveEnvKey(key) {
  return SENSITIVE_KEY_RE.test(String(key || ''));
}

function parseEnvLines(content) {
  const text = typeof content === 'string' ? content : '';
  if (!text) return [];
  const lines = text.split(/\r?\n/);
  // Trim single trailing empty element produced by trailing newline
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  return lines.map((raw, index) => {
    const trimmed = raw.trim();
    if (!trimmed) return { index, type: 'blank', raw };
    if (trimmed.startsWith('#')) return { index, type: 'comment', raw };
    const match = raw.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!match) return { index, type: 'raw', raw };
    const prefix = match[1];
    const key = match[2];
    const value = match[3];
    return {
      index,
      type: 'entry',
      prefix,
      key,
      value,
      sensitive: isSensitiveEnvKey(key),
      raw,
    };
  });
}

function getAllowedRoots(envRef = process.env) {
  const raw = envRef.CONFIG_ALLOWED_ROOTS;
  if (typeof raw === 'string' && raw.trim()) {
    return raw.split(',').map((p) => path.resolve(p.trim())).filter(Boolean);
  }
  return [path.resolve(os.homedir()), '/var/www', '/etc/caddy'];
}

function resolveCanonical(targetPath) {
  const resolved = path.resolve(targetPath);
  try {
    return fs.realpathSync(resolved);
  } catch {
    // Walk upward to the deepest existing ancestor so new files in symlinked dirs are still checked cleanly.
    const parts = [];
    let cur = resolved;
    while (true) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      parts.unshift(path.basename(cur));
      cur = parent;
      try {
        const realAncestor = fs.realpathSync(cur);
        return path.join(realAncestor, ...parts);
      } catch {
        /* keep climbing */
      }
    }
    return resolved;
  }
}

function isPathWithinRoots(targetPath, roots) {
  if (!targetPath || typeof targetPath !== 'string') return false;
  const canonicalTarget = resolveCanonical(targetPath);
  for (const root of roots) {
    if (!root) continue;
    const canonicalRoot = resolveCanonical(root);
    if (canonicalTarget === canonicalRoot) return true;
    const prefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
    if (canonicalTarget.startsWith(prefix)) return true;
  }
  return false;
}

function safeConfigIdForFile(configId) {
  return String(configId || '').replace(/[^a-zA-Z0-9._-]/g, '_');
}

function listAllowedConfigs(config, { hermesHome, allowedRoots }) {
  const items = [];
  const caddyPath = path.resolve(config?.caddy?.caddyfilePath || '/etc/caddy/Caddyfile');
  if (isPathWithinRoots(caddyPath, allowedRoots)) {
    items.push({
      id: 'caddy:main',
      group: 'Caddy',
      label: 'Caddyfile',
      path: caddyPath,
      kind: 'caddy',
      readOnly: false,
    });
  }

  const hermesEnvPath = path.resolve(path.join(hermesHome, '.env'));
  if (isPathWithinRoots(hermesEnvPath, allowedRoots)) {
    items.push({
      id: 'hermes:env',
      group: 'Hermes',
      label: 'Hermes .env',
      path: hermesEnvPath,
      kind: 'env',
      readOnly: false,
    });
  }
  const hermesCfgPath = path.resolve(path.join(hermesHome, 'config.yaml'));
  if (isPathWithinRoots(hermesCfgPath, allowedRoots)) {
    items.push({
      id: 'hermes:config',
      group: 'Hermes',
      label: 'Hermes config.yaml',
      path: hermesCfgPath,
      kind: 'yaml',
      readOnly: false,
    });
  }

  for (const app of config?.apps || []) {
    if (!app.envPath || !String(app.envPath).trim()) continue;
    const resolvedEnv = path.resolve(app.envPath.trim());
    if (!isPathWithinRoots(resolvedEnv, allowedRoots)) continue;
    items.push({
      id: `app:${app.id}:env`,
      group: 'Managed Apps',
      label: `${app.name} .env`,
      path: resolvedEnv,
      kind: 'env',
      readOnly: false,
      linkedAppId: app.id,
      pm2Name: app.pm2Name || null,
    });
  }

  for (const extra of config?.extraConfigs || []) {
    if (!extra.id || !extra.path) continue;
    const resolvedExtra = path.resolve(String(extra.path).trim());
    if (!isPathWithinRoots(resolvedExtra, allowedRoots)) continue;
    items.push({
      id: `extra:${safeConfigIdForFile(extra.id)}`,
      group: 'Extra',
      label: String(extra.label || path.basename(resolvedExtra)),
      path: resolvedExtra,
      kind: ['env', 'yaml', 'json', 'caddy', 'text'].includes(extra.kind) ? extra.kind : 'text',
      readOnly: Boolean(extra.readOnly),
    });
  }

  return items;
}

function listBackups(store, configId) {
  const prefix = `${safeConfigIdForFile(configId)}__`;
  try {
    const entries = fs.readdirSync(store.backupDir, { withFileTypes: true });
    return entries
      .filter((e) => e.isFile() && e.name.startsWith(prefix) && e.name.endsWith('.bak'))
      .map((e) => {
        const full = path.join(store.backupDir, e.name);
        const st = fs.statSync(full);
        return { name: e.name, size: st.size, mtimeMs: st.mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
  } catch {
    return [];
  }
}

function createBackup(store, configId, content) {
  fs.mkdirSync(store.backupDir, { recursive: true });
  const prefix = `${safeConfigIdForFile(configId)}__`;
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const fileName = `${prefix}${stamp}.bak`;
  const fullPath = path.join(store.backupDir, fileName);
  writeFileAtomic(fullPath, content, 0o600);

  const existing = listBackups(store, configId);
  if (existing.length > MAX_BACKUPS_PER_FILE) {
    for (const old of existing.slice(MAX_BACKUPS_PER_FILE)) {
      try { fs.unlinkSync(path.join(store.backupDir, old.name)); } catch { /* ignore */ }
    }
  }
  return fileName;
}

function checkWritable(filePath, useSudo, isCaddy) {
  try {
    fs.accessSync(filePath, fs.constants.W_OK);
    return true;
  } catch (err) {
    if (err.code === 'ENOENT') {
      try {
        fs.accessSync(path.dirname(filePath), fs.constants.W_OK);
        return true;
      } catch {
        return Boolean(isCaddy && useSudo);
      }
    }
    return Boolean(isCaddy && useSudo);
  }
}

function redactEnvContent(content) {
  const entries = parseEnvLines(content);
  return entries.map((e) => {
    if (e.type === 'entry' && e.sensitive) {
      return `${e.prefix || ''}${e.key}=${e.value ? MASK_SENTINEL : ''}`;
    }
    return e.raw;
  }).join('\n') + (String(content || '').endsWith('\n') ? '\n' : '');
}

function mergeMaskedEnvValues(newContent, existingContent) {
  const existingMap = new Map();
  for (const e of parseEnvLines(existingContent)) {
    if (e.type === 'entry') existingMap.set(e.key, e.value);
  }
  const hasTrailingNl = String(newContent || '').endsWith('\n');
  const lines = parseEnvLines(newContent).map((e) => {
    if (e.type === 'entry' && e.value === MASK_SENTINEL) {
      const preserved = existingMap.has(e.key) ? existingMap.get(e.key) : '';
      return `${e.prefix || ''}${e.key}=${preserved}`;
    }
    return e.raw;
  });
  return lines.join('\n') + (hasTrailingNl ? '\n' : '');
}

function computeLineDiff(oldText, newText, { maxLines = 400 } = {}) {
  const a = String(oldText || '').split(/\r?\n/);
  const b = String(newText || '').split(/\r?\n/);
  if (a.length && a[a.length - 1] === '') a.pop();
  if (b.length && b[b.length - 1] === '') b.pop();

  const m = a.length;
  const n = b.length;
  // Fall back to simple index comparison for very large files to keep CPU bounded
  if (m * n > 250000) {
    const out = [];
    const maxLen = Math.max(m, n);
    let additions = 0;
    let deletions = 0;
    for (let i = 0; i < maxLen && out.length < maxLines; i += 1) {
      if (i < m && i < n && a[i] === b[i]) out.push({ type: 'ctx', text: a[i] });
      else {
        if (i < m) { out.push({ type: 'del', text: a[i] }); deletions += 1; }
        if (i < n) { out.push({ type: 'add', text: b[i] }); additions += 1; }
      }
    }
    return { additions, deletions, truncated: maxLen > maxLines, lines: out };
  }

  const dp = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const full = [];
  let i = 0;
  let j = 0;
  let additions = 0;
  let deletions = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      full.push({ type: 'ctx', text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      full.push({ type: 'del', text: a[i] });
      deletions += 1;
      i += 1;
    } else {
      full.push({ type: 'add', text: b[j] });
      additions += 1;
      j += 1;
    }
  }
  while (i < m) { full.push({ type: 'del', text: a[i] }); deletions += 1; i += 1; }
  while (j < n) { full.push({ type: 'add', text: b[j] }); additions += 1; j += 1; }

  return {
    additions,
    deletions,
    truncated: full.length > maxLines,
    lines: full.slice(0, maxLines),
  };
}

function readConfigFile(configId, { store, config, hermesHome, allowedRoots }, { revealSecrets = false } = {}) {
  const allowed = listAllowedConfigs(config, { hermesHome, allowedRoots });
  const meta = allowed.find((item) => item.id === configId);
  if (!meta) {
    return { ok: false, status: 404, error: `Config "${configId}" is not in the allowlist.` };
  }

  let exists = false;
  let mtimeMs = null;
  let size = 0;
  let content = '';
  let readError = null;

  try {
    const st = fs.statSync(meta.path);
    exists = true;
    mtimeMs = Math.floor(st.mtimeMs);
    size = st.size;
    if (size > MAX_CONFIG_BYTES) {
      return { ok: false, status: 413, error: `Config file exceeds ${MAX_CONFIG_BYTES} bytes safety limit.` };
    }
    content = fs.readFileSync(meta.path, 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT') {
      readError = err.code === 'EACCES'
        ? `Permission denied reading ${meta.path}.`
        : err.message;
    }
  }

  const writable = !meta.readOnly && checkWritable(meta.path, config?.caddy?.useSudo, meta.kind === 'caddy');
  let envEntries = null;
  let clientContent = content;
  let secretsMasked = false;

  if (meta.kind === 'env') {
    const parsed = parseEnvLines(content);
    if (!revealSecrets) {
      secretsMasked = parsed.some((e) => e.type === 'entry' && e.sensitive && e.value);
      envEntries = parsed.map((e) => {
        if (e.type === 'entry' && e.sensitive) {
          return {
            ...e,
            hasValue: Boolean(e.value),
            masked: Boolean(e.value),
            value: '',
            raw: `${e.prefix || ''}${e.key}=${e.value ? MASK_SENTINEL : ''}`,
          };
        }
        return e.type === 'entry' ? { ...e, hasValue: Boolean(e.value), masked: false } : e;
      });
      clientContent = redactEnvContent(content);
    } else {
      envEntries = parsed.map((e) => (e.type === 'entry' ? { ...e, hasValue: Boolean(e.value), masked: false } : e));
    }
  }

  return {
    ok: true,
    meta,
    exists,
    writable,
    readError,
    mtimeMs,
    size,
    content: clientContent,
    secretsMasked,
    secretsRevealed: Boolean(revealSecrets),
    envEntries,
    backups: listBackups(store, configId),
  };
}

async function saveConfigFile(configId, newContent, options, ctx) {
  const { expectedMtimeMs = null, reloadCaddy = false, preserveMasked = true } = options || {};
  const { store, config, hermesHome, allowedRoots, caddy } = ctx;
  const allowed = listAllowedConfigs(config, { hermesHome, allowedRoots });
  const meta = allowed.find((item) => item.id === configId);
  if (!meta) {
    return { ok: false, status: 404, error: `Config "${configId}" is not in the allowlist.` };
  }
  if (meta.readOnly) {
    return { ok: false, status: 403, error: `Config "${meta.label}" is read-only.` };
  }
  if (typeof newContent !== 'string') {
    return { ok: false, status: 400, error: 'Content must be a string.' };
  }
  if (Buffer.byteLength(newContent, 'utf8') > MAX_CONFIG_BYTES) {
    return { ok: false, status: 413, error: `Content exceeds ${MAX_CONFIG_BYTES} bytes limit.` };
  }

  let currentExists = false;
  let currentMtimeMs = null;
  let currentContent = '';
  try {
    const st = fs.statSync(meta.path);
    currentExists = true;
    currentMtimeMs = Math.floor(st.mtimeMs);
    currentContent = fs.readFileSync(meta.path, 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT' && !(meta.kind === 'caddy' && config?.caddy?.useSudo)) {
      return { ok: false, status: 500, error: `Could not read current file: ${err.message}` };
    }
  }

  if (expectedMtimeMs !== null && expectedMtimeMs !== undefined && currentMtimeMs !== null) {
    if (Number(expectedMtimeMs) !== currentMtimeMs) {
      return {
        ok: false,
        status: 409,
        error: 'File changed on disk since you loaded it. Reload before saving to avoid overwriting SSH edits.',
        currentMtimeMs,
      };
    }
  }

  const finalContent = meta.kind === 'env' && preserveMasked && newContent.includes(MASK_SENTINEL)
    ? mergeMaskedEnvValues(newContent, currentContent)
    : newContent;

  let validation = null;
  if (meta.kind === 'caddy') {
    validation = await caddy.validateCaddyfile(finalContent, { caddyBin: config?.caddy?.bin });
    if (!validation.valid) {
      return {
        ok: false,
        status: 422,
        error: 'Caddyfile validation failed; nothing was written.',
        validation,
      };
    }
  }

  let backupName = null;
  if (currentExists) {
    backupName = createBackup(store, configId, currentContent);
  }

  if (meta.kind === 'caddy') {
    const written = await caddy.writeCaddyfile(meta.path, finalContent, { useSudo: Boolean(config?.caddy?.useSudo) });
    if (!written.ok) {
      return { ok: false, status: 500, error: written.error, backupName };
    }
  } else {
    try {
      const mode = meta.kind === 'env' ? 0o600 : 0o644;
      writeFileAtomic(meta.path, finalContent, mode);
    } catch (err) {
      return {
        ok: false,
        status: 500,
        error: err.code === 'EACCES' ? `Permission denied writing ${meta.path}.` : err.message,
        backupName,
      };
    }
  }

  let reloadResult = null;
  if (meta.kind === 'caddy' && reloadCaddy) {
    reloadResult = await caddy.reloadCaddy({
      caddyfilePath: meta.path,
      caddyBin: config?.caddy?.bin,
      useSudo: Boolean(config?.caddy?.useSudo),
    });
  }

  let nextMtimeMs = null;
  try {
    nextMtimeMs = Math.floor(fs.statSync(meta.path).mtimeMs);
  } catch {
    nextMtimeMs = null;
  }

  return {
    ok: true,
    meta,
    backupName,
    mtimeMs: nextMtimeMs,
    validation,
    reloadResult,
    backups: listBackups(store, configId),
  };
}

async function restoreBackup(configId, backupName, ctx) {
  const { store } = ctx;
  const prefix = `${safeConfigIdForFile(configId)}__`;
  if (
    typeof backupName !== 'string' ||
    backupName.includes('/') ||
    backupName.includes('\\') ||
    backupName.includes('..') ||
    !backupName.startsWith(prefix) ||
    !backupName.endsWith('.bak')
  ) {
    return { ok: false, status: 400, error: 'Invalid backup name.' };
  }
  const fullPath = path.join(store.backupDir, backupName);
  let snapshot;
  try {
    snapshot = fs.readFileSync(fullPath, 'utf8');
  } catch {
    return { ok: false, status: 404, error: 'Backup file not found.' };
  }
  return saveConfigFile(configId, snapshot, { reloadCaddy: false, preserveMasked: false }, ctx);
}

module.exports = {
  SENSITIVE_KEY_RE,
  MASK_SENTINEL,
  isSensitiveEnvKey,
  parseEnvLines,
  redactEnvContent,
  mergeMaskedEnvValues,
  computeLineDiff,
  getAllowedRoots,
  isPathWithinRoots,
  safeConfigIdForFile,
  listAllowedConfigs,
  listBackups,
  readConfigFile,
  saveConfigFile,
  restoreBackup,
};
