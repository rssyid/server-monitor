'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const EventEmitter = require('events');
const { execFile, spawn } = require('child_process');
const { augmentedEnv } = require('./hermes');

const DEPLOY_ID_RE = /^dep_[0-9]+_[a-f0-9]+$/;
const BUILD_TIMEOUT_MS = 5 * 60 * 1000;
const CUSTOM_RESTART_TIMEOUT_MS = 60 * 1000;

function formatStamp(ts = Date.now()) {
  try {
    return new Intl.DateTimeFormat('en-GB', {
      timeZone: 'Asia/Jakarta',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(new Date(ts));
  } catch {
    return new Date(ts).toISOString().slice(11, 19);
  }
}

function execGit(args, cwd) {
  return new Promise((resolve) => {
    execFile('git', args, { cwd, timeout: 60000, maxBuffer: 2 * 1024 * 1024, env: augmentedEnv() }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        code: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        stdout: String(stdout || '').trim(),
        stderr: String(stderr || (err ? err.message : '')).trim(),
      });
    });
  });
}

async function inspectRepo(repoPath) {
  if (!repoPath || !fs.existsSync(repoPath)) {
    return { isGitRepo: false, error: 'Repository path not found' };
  }
  const inside = await execGit(['rev-parse', '--is-inside-work-tree'], repoPath);
  if (!inside.ok || inside.stdout !== 'true') {
    return { isGitRepo: false, error: 'Directory is not a git repository' };
  }
  const [branchRes, logRes, statusRes] = await Promise.all([
    execGit(['rev-parse', '--abbrev-ref', 'HEAD'], repoPath),
    execGit(['log', '-1', '--format=%h%n%s%n%cI'], repoPath),
    execGit(['status', '--porcelain'], repoPath),
  ]);
  const [commit, commitSubject, commitDate] = (logRes.stdout || '').split('\n');
  const dirtyLines = statusRes.stdout ? statusRes.stdout.split('\n').filter(Boolean) : [];
  return {
    isGitRepo: true,
    branch: branchRes.stdout || 'HEAD',
    commit: commit || '',
    commitSubject: commitSubject || '',
    commitDate: commitDate || '',
    dirty: dirtyLines.length > 0,
    dirtyCount: dirtyLines.length,
    dirtyFiles: dirtyLines.slice(0, 10),
  };
}

function runShellStream(command, cwd, onLine, timeoutMs) {
  return new Promise((resolve) => {
    const child = spawn('sh', ['-lc', command], {
      cwd,
      env: augmentedEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      setTimeout(() => {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }, 3000);
    }, timeoutMs);

    const buffers = { out: '', err: '' };
    const feed = (key, chunk) => {
      buffers[key] += chunk.toString('utf8');
      const lines = buffers[key].split(/\r?\n/);
      buffers[key] = lines.pop();
      for (const line of lines) {
        onLine(line);
      }
    };

    child.stdout.on('data', (chunk) => feed('out', chunk));
    child.stderr.on('data', (chunk) => feed('err', chunk));
    child.on('error', (err) => {
      clearTimeout(timer);
      onLine(`Process error: ${err.message}`);
      resolve({ ok: false, exitCode: 1, timedOut: false });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (buffers.out) onLine(buffers.out);
      if (buffers.err) onLine(buffers.err);
      if (timedOut) {
        onLine(`Command timed out after ${Math.round(timeoutMs / 1000)}s.`);
        resolve({ ok: false, exitCode: 124, timedOut: true });
        return;
      }
      resolve({ ok: code === 0, exitCode: code ?? 1, timedOut: false });
    });
  });
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function createDeployManager({ store, pm2, hermes, caddy, notify, fetchImpl = global.fetch }) {
  const activeByApp = new Map();
  const streamsByDeployId = new Map();

  function getLogPath(deployId) {
    if (!DEPLOY_ID_RE.test(String(deployId || ''))) return null;
    return path.join(store.deployLogsDir, `${deployId}.log`);
  }

  function isAppDeploying(appId) {
    return activeByApp.get(appId) || null;
  }

  function listDeploys(limit = 50) {
    return store.readNdjson('deploys.ndjson', { limit }).reverse();
  }

  function getDeployLog(deployId) {
    const file = getLogPath(deployId);
    if (!file) return { ok: false, status: 400, error: 'Invalid deploy ID.' };
    try {
      const content = fs.readFileSync(file, 'utf8');
      return { ok: true, deployId, content };
    } catch {
      return { ok: false, status: 404, error: 'Deploy log not found.' };
    }
  }

  function startDeploy(app, { forcePull = false, actor = 'admin', ip = '' } = {}) {
    if (!app || !app.id) {
      return { ok: false, status: 400, error: 'Invalid app record.' };
    }
    const existing = activeByApp.get(app.id);
    if (existing) {
      return { ok: false, status: 409, error: `Deploy already running for ${app.name} (${existing}).`, deployId: existing };
    }

    const deployId = `dep_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
    const logPath = getLogPath(deployId);
    fs.mkdirSync(store.deployLogsDir, { recursive: true });
    fs.writeFileSync(logPath, '', { mode: 0o600 });

    const emitter = new EventEmitter();
    emitter.setMaxListeners(20);
    streamsByDeployId.set(deployId, { emitter, done: false, result: null });
    activeByApp.set(app.id, deployId);

    const startedAt = Date.now();

    function writeLine(text) {
      const line = `[${formatStamp()}] ${text}`;
      try {
        fs.appendFileSync(logPath, `${line}\n`);
      } catch {
        /* ignore disk write failure */
      }
      emitter.emit('line', line);
    }

    function finalize({ status, oldCommit = '', newCommit = '', error = '', selfRestart = false }) {
      const endedAt = Date.now();
      const durationMs = endedAt - startedAt;
      const record = {
        deployId,
        appId: app.id,
        appName: app.name,
        branch: app.branch || 'main',
        forcePull: Boolean(forcePull),
        status,
        oldCommit,
        newCommit,
        durationMs,
        error: String(error || '').slice(0, 400),
        actor,
        startedAt,
        endedAt,
        selfRestart,
      };

      try {
        store.appendNdjson('deploys.ndjson', record);
      } catch {
        /* best effort */
      }
      try {
        store.writeAudit({
          actor,
          ip,
          action: 'app.deploy',
          target: app.name,
          status,
          detail: status === 'success'
            ? `${oldCommit || '?'} -> ${newCommit || '?'} (${Math.round(durationMs / 1000)}s)${selfRestart ? ' [self-restart scheduled]' : ''}`
            : error,
        });
      } catch {
        /* best effort */
      }

      if (notify) {
        const key = status === 'success' ? 'onDeploySuccess' : 'onDeployFail';
        const title = status === 'success' ? `Deploy succeeded: ${app.name}` : `Deploy failed: ${app.name}`;
        const lines = [
          `Branch: ${record.branch}${forcePull ? ' (force sync)' : ''}`,
          `Commit: ${oldCommit || 'n/a'} -> ${newCommit || 'n/a'}`,
          `Duration: ${(durationMs / 1000).toFixed(1)}s`,
        ];
        if (error) lines.push(`Error: ${error}`);
        if (selfRestart) lines.push('Note: self-restart triggered (server-monitor will reconnect shortly).');
        notify.notifyEvent(key, title, lines);
      }

      activeByApp.delete(app.id);
      const entry = streamsByDeployId.get(deployId);
      if (entry) {
        entry.done = true;
        entry.result = record;
      }
      emitter.emit('done', record);

      setTimeout(() => {
        streamsByDeployId.delete(deployId);
      }, 30000).unref();

      return record;
    }

    setImmediate(async () => {
      let oldCommit = '';
      let newCommit = '';
      const config = store.readConfig();
      try {
        writeLine(`Starting deploy for "${app.name}" (branch: ${app.branch || 'main'}, forceSync: ${Boolean(forcePull)})`);

        if (!app.repoPath || !fs.existsSync(app.repoPath)) {
          throw new Error(`Repository path does not exist: ${app.repoPath}`);
        }
        const inside = await execGit(['rev-parse', '--is-inside-work-tree'], app.repoPath);
        if (!inside.ok || inside.stdout !== 'true') {
          throw new Error(`Not a git repository: ${app.repoPath}`);
        }

        const oldRes = await execGit(['rev-parse', '--short', 'HEAD'], app.repoPath);
        oldCommit = oldRes.ok ? oldRes.stdout : '';

        const statusRes = await execGit(['status', '--porcelain'], app.repoPath);
        if (!statusRes.ok) throw new Error(`git status failed: ${statusRes.stderr}`);
        if (statusRes.stdout && !forcePull) {
          const sample = statusRes.stdout.split('\n').slice(0, 5).join(', ');
          throw new Error(`Working tree has uncommitted changes (${sample}). Clean them via SSH or re-run with Force Sync.`);
        }

        const branch = String(app.branch || 'main').trim();
        if (!/^[a-zA-Z0-9._/-]+$/.test(branch)) {
          throw new Error(`Invalid branch name: ${branch}`);
        }

        writeLine(`Step 1/4: git fetch origin ${branch}`);
        const fetchRes = await execGit(['fetch', 'origin', branch], app.repoPath);
        if (!fetchRes.ok) throw new Error(`git fetch failed: ${fetchRes.stderr}`);
        if (fetchRes.stdout) writeLine(fetchRes.stdout);

        const checkoutRes = await execGit(['checkout', branch], app.repoPath);
        if (!checkoutRes.ok) throw new Error(`git checkout ${branch} failed: ${checkoutRes.stderr}`);

        if (forcePull) {
          writeLine(`Step 2/4: git reset --hard origin/${branch}`);
          const resetRes = await execGit(['reset', '--hard', `origin/${branch}`], app.repoPath);
          if (!resetRes.ok) throw new Error(`git reset --hard failed: ${resetRes.stderr}`);
          if (resetRes.stdout) writeLine(resetRes.stdout);
        } else {
          writeLine(`Step 2/4: git pull --ff-only origin ${branch}`);
          const pullRes = await execGit(['pull', '--ff-only', 'origin', branch], app.repoPath);
          if (!pullRes.ok) throw new Error(`git pull --ff-only failed: ${pullRes.stderr}`);
          if (pullRes.stdout) writeLine(pullRes.stdout);
        }

        const newRes = await execGit(['rev-parse', '--short', 'HEAD'], app.repoPath);
        newCommit = newRes.ok ? newRes.stdout : '';
        writeLine(`Updated commit: ${oldCommit || '?'} -> ${newCommit || '?'}`);

        if (app.buildCommand && app.buildCommand.trim()) {
          writeLine(`Step 3/4: Build command -> ${app.buildCommand.trim()}`);
          const buildRes = await runShellStream(
            app.buildCommand.trim(),
            app.repoPath,
            (line) => writeLine(`  | ${line}`),
            BUILD_TIMEOUT_MS,
          );
          if (!buildRes.ok) {
            throw new Error(`Build command exited with code ${buildRes.exitCode}`);
          }
        } else {
          writeLine('Step 3/4: No build command configured (skipped).');
        }

        const restartType = app.restartType || 'none';
        writeLine(`Step 4/4: Restart target (${restartType})`);
        if (restartType === 'pm2') {
          if (!app.pm2Name) throw new Error('PM2 restart selected, but no pm2Name is configured.');
          const res = await pm2.controlProcess(app.pm2Name, 'restart', { bin: process.env.PM2_BIN || '' });
          if (!res.ok) throw new Error(res.error || 'PM2 restart failed.');
          if (res.selfRestart) {
            writeLine(`Self-deploy detected for "${app.pm2Name}". Closing stream and scheduling detached restart in 1s.`);
            finalize({ status: 'success', oldCommit, newCommit, selfRestart: true });
            res.triggerSelfRestart();
            return;
          }
          writeLine(res.stdout || `PM2 restarted "${app.pm2Name}".`);
        } else if (restartType === 'hermes') {
          const res = await hermes.runGatewayAction('restart', {
            bin: config.hermes.bin,
            hermesHome: hermes.defaultHermesHome(config.hermes.home),
          });
          if (!res.ok) throw new Error(res.stderr || 'Hermes restart failed.');
          writeLine(res.stdout || 'Hermes gateway restarted.');
        } else if (restartType === 'caddy') {
          const caddyPath = config.caddy.caddyfilePath || '/etc/caddy/Caddyfile';
          const content = fs.readFileSync(caddyPath, 'utf8');
          const val = await caddy.validateCaddyfile(content, { caddyBin: config.caddy.bin });
          if (!val.valid) throw new Error(`Caddy validation failed: ${val.output}`);
          const rel = await caddy.reloadCaddy({
            caddyfilePath: caddyPath,
            caddyBin: config.caddy.bin,
            useSudo: Boolean(config.caddy.useSudo),
          });
          if (!rel.ok) throw new Error(rel.output || 'Caddy reload failed.');
          writeLine(rel.output || 'Caddy reloaded.');
        } else if (restartType === 'custom') {
          if (!app.restartCommand || !app.restartCommand.trim()) {
            throw new Error('Custom restart selected, but restartCommand is empty.');
          }
          const customRes = await runShellStream(
            app.restartCommand.trim(),
            app.repoPath,
            (line) => writeLine(`  | ${line}`),
            CUSTOM_RESTART_TIMEOUT_MS,
          );
          if (!customRes.ok) throw new Error(`Custom restart exited with code ${customRes.exitCode}`);
        } else {
          writeLine('No restart step configured (static/skipped).');
        }

        if (app.healthUrl && app.healthUrl.trim()) {
          const url = app.healthUrl.trim();
          writeLine(`Health check: ${url}`);
          let passed = false;
          let lastErr = '';
          for (let attempt = 1; attempt <= 3; attempt += 1) {
            await delay(attempt === 1 ? 1500 : 2000);
            try {
              const t0 = Date.now();
              const resp = await fetchImpl(url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(5000) });
              const ms = Date.now() - t0;
              if (resp.body && typeof resp.body.cancel === 'function') resp.body.cancel().catch(() => {});
              writeLine(`  attempt ${attempt}/3: HTTP ${resp.status} (${ms}ms)`);
              if (resp.status < 500) {
                passed = true;
                break;
              }
              lastErr = `HTTP ${resp.status}`;
            } catch (err) {
              lastErr = err.message;
              writeLine(`  attempt ${attempt}/3: ${err.message}`);
            }
          }
          if (!passed) {
            throw new Error(`Health check failed after 3 attempts: ${lastErr}`);
          }
        }

        writeLine('Deploy finished successfully.');
        finalize({ status: 'success', oldCommit, newCommit });
      } catch (err) {
        writeLine(`FAILED: ${err.message}`);
        finalize({ status: 'failed', oldCommit, newCommit, error: err.message });
      }
    });

    return { ok: true, deployId, status: 'running' };
  }

  function subscribeStream(deployId, req, res) {
    const file = getLogPath(deployId);
    if (!file || !fs.existsSync(file)) {
      res.status(404).json({ error: 'Deploy log not found.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-store');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (typeof res.flushHeaders === 'function') res.flushHeaders();

    const sendEvent = (event, data) => {
      res.write(`event: ${event}\n`);
      res.write(`data: ${JSON.stringify(data)}\n\n`);
    };

    try {
      const existing = fs.readFileSync(file, 'utf8');
      for (const line of existing.split(/\r?\n/)) {
        if (line) sendEvent('line', { line });
      }
    } catch {
      /* ignore */
    }

    const active = streamsByDeployId.get(deployId);
    if (!active || active.done) {
      const record = active?.result || listDeploys(200).find((d) => d.deployId === deployId) || { deployId, status: 'unknown' };
      sendEvent('done', record);
      res.end();
      return;
    }

    const onLine = (line) => sendEvent('line', { line });
    const onDone = (record) => {
      sendEvent('done', record);
      cleanup();
      res.end();
    };
    const keepalive = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 15000);

    function cleanup() {
      clearInterval(keepalive);
      active.emitter.removeListener('line', onLine);
      active.emitter.removeListener('done', onDone);
    }

    active.emitter.on('line', onLine);
    active.emitter.on('done', onDone);
    req.on('close', cleanup);
  }

  return {
    isAppDeploying,
    listDeploys,
    getDeployLog,
    startDeploy,
    subscribeStream,
  };
}

module.exports = {
  DEPLOY_ID_RE,
  inspectRepo,
  createDeployManager,
};
