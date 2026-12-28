'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile, spawn } = require('child_process');
const { augmentedEnv } = require('./hermes');
const { inspectRepo, runShellStream } = require('./deploy');
const { writeFileAtomic } = require('./store');
const { disk } = require('./metrics');

const CRON_SPECIAL_RE = /^@(reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)$/i;
const CRON_FIELD_RE = /^[0-9*,/\-A-Za-z]+$/;
const PAUSED_PREFIX_RE = /^#\s*\[paused\]\s+/i;

function validateCronSchedule(schedule) {
  const s = String(schedule || '').trim();
  if (!s) return false;
  if (CRON_SPECIAL_RE.test(s)) return true;
  const parts = s.split(/\s+/);
  if (parts.length !== 5) return false;
  return parts.every((p) => CRON_FIELD_RE.test(p));
}

function splitCronLine(line) {
  const trimmed = line.trim();
  const special = trimmed.match(/^(@[A-Za-z]+)\s+(.+)$/);
  if (special && CRON_SPECIAL_RE.test(special[1])) {
    return { schedule: special[1], command: special[2].trim() };
  }
  const match = trimmed.match(/^(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$/);
  if (match && validateCronSchedule(match[1])) {
    return { schedule: match[1], command: match[2].trim() };
  }
  return null;
}

function parseCrontab(text) {
  const lines = String(text || '').split(/\r?\n/);
  // Drop single trailing empty line
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines.map((raw, index) => {
    const trimmed = raw.trim();
    if (!trimmed) return { index, raw, type: 'blank' };
    if (PAUSED_PREFIX_RE.test(trimmed)) {
      const inner = trimmed.replace(PAUSED_PREFIX_RE, '');
      const parsed = splitCronLine(inner);
      if (parsed) {
        return { index, raw, type: 'paused', schedule: parsed.schedule, command: parsed.command };
      }
      return { index, raw, type: 'comment' };
    }
    if (trimmed.startsWith('#')) return { index, raw, type: 'comment' };
    if (/^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(trimmed)) return { index, raw, type: 'env' };
    const parsed = splitCronLine(trimmed);
    if (parsed) {
      return { index, raw, type: 'job', schedule: parsed.schedule, command: parsed.command };
    }
    return { index, raw, type: 'raw' };
  });
}

function readCrontab() {
  return new Promise((resolve) => {
    execFile('crontab', ['-l'], { timeout: 5000, env: augmentedEnv() }, (err, stdout, stderr) => {
      if (err) {
        const msg = String(stderr || err.message || '');
        if (/no crontab for/i.test(msg)) {
          resolve({ available: true, raw: '', entries: [], error: null });
          return;
        }
        resolve({ available: false, raw: '', entries: [], error: msg.trim() || 'crontab unavailable' });
        return;
      }
      const raw = String(stdout || '');
      resolve({ available: true, raw, entries: parseCrontab(raw), error: null });
    });
  });
}

function backupCrontab(rawText, store) {
  if (!store || !rawText) return null;
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const fileName = `crontab__${stamp}.bak`;
  fs.mkdirSync(store.backupDir, { recursive: true });
  writeFileAtomic(path.join(store.backupDir, fileName), rawText, 0o600);
  return fileName;
}

function writeCrontab(rawText, store, previousRaw = '') {
  return new Promise((resolve) => {
    const backupName = backupCrontab(previousRaw, store);
    const child = spawn('crontab', ['-'], { stdio: ['pipe', 'pipe', 'pipe'], env: augmentedEnv() });
    let stderr = '';
    child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });
    child.on('error', (err) => resolve({ ok: false, error: err.message, backupName }));
    child.on('close', (code) => {
      if (code === 0) resolve({ ok: true, backupName });
      else resolve({ ok: false, error: stderr.trim() || `crontab exited ${code}`, backupName });
    });
    const finalText = rawText.endsWith('\n') || !rawText ? rawText : `${rawText}\n`;
    child.stdin.end(finalText);
  });
}

function walkDirSize(dirPath) {
  let bytes = 0;
  let fileCount = 0;
  const stack = [dirPath];
  while (stack.length > 0) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      const full = path.join(cur, ent.name);
      try {
        if (ent.isSymbolicLink()) continue;
        if (ent.isDirectory()) stack.push(full);
        else if (ent.isFile()) {
          bytes += fs.statSync(full).size;
          fileCount += 1;
        }
      } catch { /* ignore */ }
    }
  }
  return { bytes, fileCount };
}

function getDirectorySize(dirPath, label) {
  return new Promise((resolve) => {
    if (!dirPath || !fs.existsSync(dirPath)) {
      resolve({ label, path: dirPath, exists: false, bytes: 0, fileCount: 0 });
      return;
    }
    execFile('du', ['-sb', dirPath], { timeout: 5000, env: augmentedEnv() }, (err, stdout) => {
      if (!err && stdout) {
        const val = parseInt(String(stdout).trim().split(/\s+/)[0], 10);
        if (Number.isFinite(val)) {
          resolve({ label, path: dirPath, exists: true, bytes: val, fileCount: null });
          return;
        }
      }
      const walked = walkDirSize(dirPath);
      resolve({ label, path: dirPath, exists: true, bytes: walked.bytes, fileCount: walked.fileCount });
    });
  });
}

async function getStorageBreakdown({ store, hermesHome, pm2Home = path.join(os.homedir(), '.pm2') }) {
  const cfg = store.readConfig();
  const targets = [
    { label: 'Hermes logs', path: path.join(hermesHome, 'logs') },
    { label: 'PM2 logs', path: path.join(pm2Home, 'logs') },
    { label: 'Deploy logs', path: store.deployLogsDir },
    { label: 'Config backups', path: store.backupDir },
    { label: 'System /var/log', path: '/var/log' },
  ];
  for (const app of cfg.apps || []) {
    if (app.repoPath) targets.push({ label: `App: ${app.name}`, path: app.repoPath });
  }
  const seen = new Set();
  const uniqueTargets = targets.filter((t) => {
    if (!t.path || seen.has(t.path)) return false;
    seen.add(t.path);
    return true;
  });

  const dirs = await Promise.all(uniqueTargets.map((t) => getDirectorySize(t.path, t.label)));
  dirs.sort((a, b) => b.bytes - a.bytes);
  return {
    root: disk(),
    directories: dirs,
  };
}

function trimHermesLogs(hermesHome, minBytes = 5 * 1024 * 1024) {
  const trimmedFiles = [];
  let reclaimedBytes = 0;
  for (const dir of [hermesHome, path.join(hermesHome, 'logs')]) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (!ent.isFile() || !/\.(log|out|err)$/i.test(ent.name)) continue;
      const full = path.join(dir, ent.name);
      try {
        const st = fs.statSync(full);
        if (st.size > minBytes) {
          // Truncate in-place so running Hermes process retains its open file descriptor / inode.
          fs.truncateSync(full, 0);
          reclaimedBytes += st.size;
          trimmedFiles.push({ path: full, previousBytes: st.size });
        }
      } catch { /* ignore unreadable */ }
    }
  }
  return { ok: true, action: 'hermes-trim', trimmedFiles, reclaimedBytes };
}

function pruneStoreData(store, { keepDeployLogs = 30, keepBackupsPerPrefix = 10 } = {}) {
  let removedFiles = 0;
  let reclaimedBytes = 0;

  try {
    const logs = fs.readdirSync(store.deployLogsDir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith('.log'))
      .map((e) => {
        const full = path.join(store.deployLogsDir, e.name);
        const st = fs.statSync(full);
        return { full, size: st.size, mtimeMs: st.mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
    for (const old of logs.slice(keepDeployLogs)) {
      fs.unlinkSync(old.full);
      removedFiles += 1;
      reclaimedBytes += old.size;
    }
  } catch { /* dir missing */ }

  try {
    const groups = new Map();
    const backups = fs.readdirSync(store.backupDir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith('.bak'));
    for (const e of backups) {
      const prefix = e.name.split('__')[0] || 'other';
      const full = path.join(store.backupDir, e.name);
      const st = fs.statSync(full);
      if (!groups.has(prefix)) groups.set(prefix, []);
      groups.get(prefix).push({ full, size: st.size, mtimeMs: st.mtimeMs });
    }
    for (const list of groups.values()) {
      list.sort((a, b) => b.mtimeMs - a.mtimeMs);
      for (const old of list.slice(keepBackupsPerPrefix)) {
        fs.unlinkSync(old.full);
        removedFiles += 1;
        reclaimedBytes += old.size;
      }
    }
  } catch { /* dir missing */ }

  return { ok: true, action: 'prune-data', removedFiles, reclaimedBytes };
}

function runSafeCleanup(action, { store, hermesHome, pm2, minBytes = 5 * 1024 * 1024 }) {
  if (action === 'hermes-trim') {
    return Promise.resolve(trimHermesLogs(hermesHome, minBytes));
  }
  if (action === 'prune-data') {
    return Promise.resolve(pruneStoreData(store));
  }
  if (action === 'pm2-flush') {
    return new Promise((resolve) => {
      const binInfo = pm2.resolvePm2Bin ? pm2.resolvePm2Bin(process.env.PM2_BIN || '') : { found: false };
      if (!binInfo.found) {
        resolve({ ok: false, action, error: 'PM2 binary not found.' });
        return;
      }
      execFile(binInfo.bin, ['flush'], { timeout: 15000, env: augmentedEnv() }, (err, stdout, stderr) => {
        resolve({
          ok: !err,
          action,
          detail: String(stdout || stderr || (err ? err.message : 'PM2 logs flushed.')).trim(),
          error: err ? String(stderr || err.message).trim() : null,
        });
      });
    });
  }
  return Promise.resolve({ ok: false, action, error: `Unknown cleanup action: ${action}` });
}

function runPresetJob(preset, { store, deployManager, actor, ip }) {
  return deployManager.startStreamJob({
    jobPrefix: 'job',
    runner: async ({ writeLine }) => {
      writeLine(`Running preset: ${preset.label}`);
      if (preset.command === '__builtin:git-status-all__') {
        const cfg = store.readConfig();
        const gitApps = (cfg.apps || []).filter((a) => a.repoPath);
        if (!gitApps.length) {
          writeLine('No managed apps have a git repoPath configured.');
        }
        for (const app of gitApps) {
          const info = await inspectRepo(app.repoPath);
          if (!info.isGitRepo) {
            writeLine(`${app.name}: ${info.error}`);
          } else {
            writeLine(`${app.name}: ${info.branch} @ ${info.commit} (${info.dirty ? `${info.dirtyCount} dirty` : 'clean'}) — ${info.commitSubject}`);
          }
        }
        store.writeAudit({ actor, ip, action: 'ops.preset', target: preset.label, status: 'ok', detail: 'Built-in git status all' });
        return { status: 'success', label: preset.label };
      }

      writeLine(`$ ${preset.command}`);
      const res = await runShellStream(preset.command, os.homedir(), (line) => writeLine(line), 60000);
      store.writeAudit({
        actor,
        ip,
        action: 'ops.preset',
        target: preset.label,
        status: res.ok ? 'ok' : 'failed',
        detail: `exit=${res.exitCode}`,
      });
      if (!res.ok) throw new Error(`Preset exited with code ${res.exitCode}`);
      writeLine('Preset finished successfully.');
      return { status: 'success', label: preset.label };
    },
  });
}

function runCronJob(job, { store, deployManager, actor, ip }) {
  return deployManager.startStreamJob({
    jobPrefix: 'job',
    runner: async ({ writeLine }) => {
      writeLine(`Running cron job manually (${job.schedule})`);
      writeLine(`$ ${job.command}`);
      const res = await runShellStream(job.command, os.homedir(), (line) => writeLine(line), 120000);
      store.writeAudit({
        actor,
        ip,
        action: 'ops.cron_run',
        target: job.command.slice(0, 80),
        status: res.ok ? 'ok' : 'failed',
        detail: `exit=${res.exitCode}`,
      });
      if (!res.ok) throw new Error(`Cron command exited with code ${res.exitCode}`);
      writeLine('Cron command finished successfully.');
      return { status: 'success' };
    },
  });
}

module.exports = {
  validateCronSchedule,
  parseCrontab,
  readCrontab,
  writeCrontab,
  getDirectorySize,
  getStorageBreakdown,
  trimHermesLogs,
  pruneStoreData,
  runSafeCleanup,
  runPresetJob,
  runCronJob,
};
