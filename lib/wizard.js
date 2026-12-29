'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { augmentedEnv } = require('./hermes');
const { runShellStream } = require('./deploy');
const { writeFileAtomic } = require('./store');

const FOLDER_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const BRANCH_RE = /^[a-zA-Z0-9._/-]{1,80}$/;
const DOMAIN_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
const REPO_URL_RE = /^(git@github\.com:[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+(?:\.git)?|https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+(?:\.git)?|\/[A-Za-z0-9._/-]+)$/;
const UNSAFE_CHARS_RE = /[;&|$`<>\\\r\n]/;

function execBin(bin, args, cwd, timeoutMs = 120000) {
  return new Promise((resolve) => {
    execFile(bin, args, { cwd, timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024, env: augmentedEnv() }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        code: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        stdout: String(stdout || '').trim(),
        stderr: String(stderr || (err ? err.message : '')).trim(),
      });
    });
  });
}

function validateProvisionInput(body, { baseDir = os.homedir() } = {}) {
  const repoUrl = String(body?.repoUrl || '').trim();
  if (!repoUrl || UNSAFE_CHARS_RE.test(repoUrl) || !REPO_URL_RE.test(repoUrl)) {
    return { error: 'Enter a valid GitHub SSH/HTTPS repository URL (e.g. git@github.com:user/repo.git or https://github.com/user/repo.git).' };
  }

  const rawFolder = String(body?.folderName || '').trim()
    || path.basename(repoUrl.replace(/\.git$/, '')).replace(/[^a-zA-Z0-9._-]/g, '-');
  if (!FOLDER_RE.test(rawFolder) || rawFolder.includes('..')) {
    return { error: 'Invalid folder name. Use letters, digits, dot, underscore, or hyphen.' };
  }

  const resolvedBase = path.resolve(baseDir);
  const targetDir = path.resolve(resolvedBase, rawFolder);
  if (!targetDir.startsWith(`${resolvedBase}${path.sep}`)) {
    return { error: 'Target folder must stay inside the allowed base directory.' };
  }

  if (fs.existsSync(targetDir)) {
    try {
      const entries = fs.readdirSync(targetDir);
      if (entries.length > 0) {
        return { error: `Directory "${targetDir}" already exists and is not empty.` };
      }
    } catch (err) {
      return { error: `Cannot inspect target directory: ${err.message}` };
    }
  }

  const branch = String(body?.branch || 'main').trim();
  if (!BRANCH_RE.test(branch)) return { error: 'Invalid branch name.' };

  const name = String(body?.name || rawFolder).trim().slice(0, 80);
  const pm2Name = String(body?.pm2Name || rawFolder.toLowerCase().replace(/[^a-z0-9._-]/g, '-')).trim();
  if (!/^[a-zA-Z0-9._-]+$/.test(pm2Name)) return { error: 'Invalid PM2 process name.' };

  const runtime = ['auto', 'node', 'python'].includes(body?.runtime) ? body.runtime : 'auto';
  const startCommand = String(body?.startCommand || '').trim().slice(0, 300);
  const buildCommand = String(body?.buildCommand || '').trim().slice(0, 400);
  const envContent = typeof body?.envContent === 'string' ? body.envContent : '';
  const caddyDomain = String(body?.caddyDomain || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  const portRaw = body?.port;
  const port = portRaw !== undefined && portRaw !== '' && portRaw !== null ? Number(portRaw) : null;

  if (caddyDomain) {
    if (!DOMAIN_RE.test(caddyDomain)) return { error: 'Invalid Caddy domain format.' };
    if (!Number.isInteger(port) || port < 1024 || port > 65535) {
      return { error: 'Local app port (1024–65535) is required when configuring a Caddy domain.' };
    }
  } else if (port !== null && (!Number.isInteger(port) || port < 1024 || port > 65535)) {
    return { error: 'Port must be an integer between 1024 and 65535.' };
  }

  const appId = pm2Name.toLowerCase().replace(/[^a-z0-9._-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 40)
    || `app-${crypto.randomBytes(3).toString('hex')}`;

  return {
    spec: {
      id: appId,
      name,
      pm2Name,
      repoUrl,
      folderName: rawFolder,
      targetDir,
      branch,
      runtime,
      startCommand,
      buildCommand,
      envContent,
      caddyDomain,
      port,
    },
  };
}

function detectRuntimeFromDir(dir, requested = 'auto') {
  if (requested === 'node' || requested === 'python') return requested;
  if (fs.existsSync(path.join(dir, 'requirements.txt')) || fs.existsSync(path.join(dir, 'pyproject.toml'))) {
    return 'python';
  }
  if (fs.existsSync(path.join(dir, 'package.json'))) {
    return 'node';
  }
  return 'other';
}

function detectNodeStart(dir, customStart) {
  if (customStart) return { script: 'sh', args: ['-c', customStart] };
  const pkgPath = path.join(dir, 'package.json');
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    if (pkg.scripts && typeof pkg.scripts.start === 'string') {
      return { script: 'npm', args: ['--', 'start'] };
    }
    if (pkg.main && fs.existsSync(path.join(dir, pkg.main))) {
      return { script: path.join(dir, pkg.main), args: [] };
    }
  } catch { /* fallback */ }
  for (const candidate of ['server.js', 'app.js', 'index.js']) {
    if (fs.existsSync(path.join(dir, candidate))) return { script: path.join(dir, candidate), args: [] };
  }
  return null;
}

function detectPythonStart(dir, customStart) {
  const venvPy = path.join(dir, '.venv', 'bin', 'python');
  const pyBin = fs.existsSync(venvPy) ? venvPy : 'python3';
  if (customStart) return { script: 'sh', args: ['-c', customStart], interpreter: 'none' };
  for (const candidate of ['app.py', 'main.py', 'server.py', 'run.py']) {
    if (fs.existsSync(path.join(dir, candidate))) {
      return { script: path.join(dir, candidate), args: [], interpreter: pyBin };
    }
  }
  return null;
}

function startProvision(spec, { store, deployManager, pm2, caddy, notify, actor = 'admin', ip = '', baseDir = os.homedir(), skipPm2 = false }) {
  const cfgCheck = store.readConfig();
  if (cfgCheck.apps.some((a) => a.id === spec.id)) {
    return { ok: false, status: 409, error: `An app with ID "${spec.id}" already exists.` };
  }

  return deployManager.startStreamJob({
    jobPrefix: 'prov',
    runner: async ({ writeLine }) => {
      const startedAt = Date.now();
      writeLine(`Provisioning "${spec.name}" from ${spec.repoUrl} (branch: ${spec.branch})`);
      writeLine(`Target directory: ${spec.targetDir}`);

      fs.mkdirSync(baseDir, { recursive: true });
      writeLine('Step 1/5: Cloning git repository...');
      const cloneRes = await execBin('git', ['clone', '--branch', spec.branch, spec.repoUrl, spec.targetDir], baseDir, 120000);
      if (!cloneRes.ok) throw new Error(`git clone failed: ${cloneRes.stderr || cloneRes.stdout}`);
      if (cloneRes.stderr) writeLine(`  | ${cloneRes.stderr}`);

      const runtime = detectRuntimeFromDir(spec.targetDir, spec.runtime);
      writeLine(`Step 2/5: Detected runtime -> ${runtime}`);

      let envPath = '';
      if (spec.envContent && spec.envContent.trim()) {
        envPath = path.join(spec.targetDir, '.env');
        writeFileAtomic(envPath, `${spec.envContent.trimEnd()}\n`, 0o600);
        writeLine(`Wrote initial .env (mode 0600) to ${envPath}`);
      } else if (fs.existsSync(path.join(spec.targetDir, '.env'))) {
        envPath = path.join(spec.targetDir, '.env');
      }

      writeLine('Step 3/5: Installing dependencies / building...');
      let effectiveBuildCmd = spec.buildCommand;
      if (runtime === 'node') {
        if (!effectiveBuildCmd && fs.existsSync(path.join(spec.targetDir, 'package.json'))) {
          let hasBuild = false;
          try {
            const pkg = JSON.parse(fs.readFileSync(path.join(spec.targetDir, 'package.json'), 'utf8'));
            hasBuild = Boolean(pkg.scripts && pkg.scripts.build);
          } catch { /* ignore */ }
          effectiveBuildCmd = hasBuild ? 'npm install && npm run build' : 'npm install';
        }
        if (effectiveBuildCmd) {
          writeLine(`  running: ${effectiveBuildCmd}`);
          const b = await runShellStream(effectiveBuildCmd, spec.targetDir, (l) => writeLine(`  | ${l}`), 5 * 60 * 1000);
          if (!b.ok) throw new Error(`Install/build failed with exit code ${b.exitCode}`);
        }
      } else if (runtime === 'python') {
        if (!fs.existsSync(path.join(spec.targetDir, '.venv'))) {
          writeLine('  creating .venv...');
          const v = await execBin('python3', ['-m', 'venv', '.venv'], spec.targetDir, 120000);
          if (!v.ok) throw new Error(`python3 -m venv failed: ${v.stderr}`);
        }
        if (!effectiveBuildCmd && fs.existsSync(path.join(spec.targetDir, 'requirements.txt'))) {
          effectiveBuildCmd = `${path.join(spec.targetDir, '.venv', 'bin', 'pip')} install -q -r requirements.txt`;
        }
        if (effectiveBuildCmd) {
          writeLine(`  running: ${effectiveBuildCmd}`);
          const b = await runShellStream(effectiveBuildCmd, spec.targetDir, (l) => writeLine(`  | ${l}`), 5 * 60 * 1000);
          if (!b.ok) throw new Error(`Python setup failed with exit code ${b.exitCode}`);
        }
      } else if (effectiveBuildCmd) {
        const b = await runShellStream(effectiveBuildCmd, spec.targetDir, (l) => writeLine(`  | ${l}`), 5 * 60 * 1000);
        if (!b.ok) throw new Error(`Build failed with exit code ${b.exitCode}`);
      } else {
        writeLine('  no build step detected (skipped).');
      }

      if (!skipPm2) {
        writeLine('Step 4/5: Starting PM2 process...');
        const pm2BinInfo = pm2.resolvePm2Bin ? pm2.resolvePm2Bin(process.env.PM2_BIN || '') : { found: false };
        if (pm2BinInfo.found) {
          const entry = runtime === 'python'
            ? detectPythonStart(spec.targetDir, spec.startCommand)
            : detectNodeStart(spec.targetDir, spec.startCommand);
          if (entry) {
            const args = ['start', entry.script, '--name', spec.pm2Name, '--cwd', spec.targetDir];
            if (entry.interpreter) args.push('--interpreter', entry.interpreter);
            if (entry.args && entry.args.length) args.push('--', ...entry.args);
            const startRes = await execBin(pm2BinInfo.bin, args, spec.targetDir, 30000);
            if (!startRes.ok) throw new Error(`pm2 start failed: ${startRes.stderr || startRes.stdout}`);
            writeLine(`  PM2 started "${spec.pm2Name}".`);
            await execBin(pm2BinInfo.bin, ['save'], spec.targetDir, 15000);
            writeLine('  PM2 process list saved.');
          } else {
            writeLine('  Warning: could not auto-detect start script. Start manually with PM2 or set startCommand.');
          }
        } else {
          writeLine('  Warning: PM2 binary not found; skipped PM2 start.');
        }
      } else {
        writeLine('Step 4/5: PM2 start skipped.');
      }

      const cfg = store.readConfig();
      if (spec.caddyDomain && spec.port) {
        writeLine(`Step 5/5: Adding Caddy HTTPS route (${spec.caddyDomain} -> 127.0.0.1:${spec.port})`);
        const caddyPath = cfg.caddy.caddyfilePath || '/etc/caddy/Caddyfile';
        const existingCaddy = fs.existsSync(caddyPath) ? fs.readFileSync(caddyPath, 'utf8') : '';
        const parsedRoutes = typeof caddy.parseCaddyfile === 'function' ? caddy.parseCaddyfile(existingCaddy) : [];
        const domainExists = parsedRoutes.some((r) => (r.domains || []).some((d) => String(d).toLowerCase() === spec.caddyDomain.toLowerCase()));
        if (!domainExists) {
          const nextCaddy = `${existingCaddy.trimEnd()}\n\n${spec.caddyDomain} {\n    reverse_proxy 127.0.0.1:${spec.port}\n}\n`;
          const val = await caddy.validateCaddyfile(nextCaddy, { caddyBin: cfg.caddy.bin });
          if (!val.valid) throw new Error(`Caddyfile validation failed: ${val.output}`);
          if (existingCaddy) {
            const stamp = new Date().toISOString().replace(/[:.]/g, '-');
            writeFileAtomic(path.join(store.backupDir, `caddy_main__${stamp}.bak`), existingCaddy, 0o600);
          }
          const wr = await caddy.writeCaddyfile(caddyPath, nextCaddy, { useSudo: Boolean(cfg.caddy.useSudo) });
          if (!wr.ok) throw new Error(wr.error);
          const rel = await caddy.reloadCaddy({ caddyfilePath: caddyPath, caddyBin: cfg.caddy.bin, useSudo: Boolean(cfg.caddy.useSudo) });
          if (!rel.ok) throw new Error(rel.output || 'Caddy reload failed');
          writeLine(`  Caddy route added and reloaded.`);
        } else {
          writeLine(`  Domain ${spec.caddyDomain} already exists in Caddyfile (skipped append).`);
        }
      } else {
        writeLine('Step 5/5: No Caddy domain requested (skipped).');
      }

      const now = Date.now();
      const record = {
        id: spec.id,
        name: spec.name,
        runtime,
        pm2Name: spec.pm2Name,
        repoPath: spec.targetDir,
        branch: spec.branch,
        buildCommand: effectiveBuildCmd || '',
        restartType: 'pm2',
        restartCommand: '',
        healthUrl: spec.port ? `http://127.0.0.1:${spec.port}` : '',
        caddyDomain: spec.caddyDomain || '',
        envPath,
        webhookEnabled: false,
        webhookSecret: '',
        createdAt: now,
        updatedAt: now,
      };
      cfg.apps.push(record);
      store.writeConfig(cfg);
      store.writeAudit({
        actor,
        ip,
        action: 'app.provision',
        target: record.name,
        status: 'ok',
        detail: `${runtime} cloned to ${spec.targetDir}${spec.caddyDomain ? ` (${spec.caddyDomain})` : ''}`,
      });
      if (notify) {
        notify.notifyEvent('onDeploySuccess', `New app provisioned: ${record.name}`, [
          `Runtime: ${runtime}`,
          `Path: ${spec.targetDir}`,
          spec.caddyDomain ? `Domain: https://${spec.caddyDomain}` : 'Domain: none',
        ]);
      }

      writeLine(`Provisioning complete in ${((Date.now() - startedAt) / 1000).toFixed(1)}s.`);
      return { status: 'success', app: record };
    },
  });
}

module.exports = {
  validateProvisionInput,
  detectRuntimeFromDir,
  startProvision,
};
