'use strict';

const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const { loadEnv } = require('./lib/env');
loadEnv(path.join(__dirname, '.env'));

const { createStore, clampThresholdPair, DEFAULT_THRESHOLDS } = require('./lib/store');
const { createAuth } = require('./lib/auth');
const {
  SAMPLE_MS,
  calcCpuPercent,
  parseMeminfo,
  createMetrics,
} = require('./lib/metrics');
const hermes = require('./lib/hermes');
const pm2 = require('./lib/pm2');
const caddy = require('./lib/caddy');
const configs = require('./lib/configs');
const { inspectRepo, createDeployManager } = require('./lib/deploy');
const { createNotifier } = require('./lib/notify');

const APP_ID_RE = /^[a-z0-9][a-z0-9._-]{0,48}$/;
const BRANCH_RE = /^[a-zA-Z0-9._/-]{1,80}$/;

function slugifyAppId(name) {
  const base = String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return base || `app-${crypto.randomBytes(3).toString('hex')}`;
}

function validateAppInput(body, { existingId = null } = {}) {
  const name = String(body?.name || '').trim();
  if (!name || name.length > 80) return { error: 'App name is required (max 80 chars).' };

  const id = existingId || (body?.id ? String(body.id).trim().toLowerCase() : slugifyAppId(name));
  if (!APP_ID_RE.test(id)) return { error: 'App ID must match [a-z0-9][a-z0-9._-]{0,48}.' };

  const runtime = ['node', 'python', 'other'].includes(body?.runtime) ? body.runtime : 'node';
  const restartType = ['pm2', 'hermes', 'caddy', 'custom', 'none'].includes(body?.restartType) ? body.restartType : 'pm2';
  const pm2Name = String(body?.pm2Name || '').trim();
  if (pm2Name && !pm2.PM2_NAME_RE.test(pm2Name)) {
    return { error: 'Invalid PM2 process name.' };
  }
  if (restartType === 'pm2' && !pm2Name) {
    return { error: 'PM2 process name is required when restart type is pm2.' };
  }

  const branch = String(body?.branch || 'main').trim();
  if (branch && !BRANCH_RE.test(branch)) {
    return { error: 'Invalid git branch name.' };
  }

  const healthUrl = String(body?.healthUrl || '').trim();
  if (healthUrl) {
    try {
      const parsed = new URL(healthUrl);
      if (!['http:', 'https:'].includes(parsed.protocol)) {
        return { error: 'Health URL must start with http:// or https://.' };
      }
    } catch {
      return { error: 'Health URL is not a valid URL.' };
    }
  }

  const repoPath = String(body?.repoPath || '').trim();
  const buildCommand = String(body?.buildCommand || '').trim().slice(0, 400);
  const restartCommand = String(body?.restartCommand || '').trim().slice(0, 400);
  const caddyDomain = String(body?.caddyDomain || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  const envPath = String(body?.envPath || '').trim();

  if (restartType === 'custom' && !restartCommand) {
    return { error: 'Restart command is required when restart type is custom.' };
  }

  return {
    app: {
      id,
      name,
      runtime,
      pm2Name,
      repoPath,
      branch: branch || 'main',
      buildCommand,
      restartType,
      restartCommand,
      healthUrl,
      caddyDomain,
      envPath,
    },
  };
}

function createApp(options = {}) {
  const envRef = options.env || process.env;
  const dataDir = options.dataDir || envRef.DATA_DIR || path.join(__dirname, 'data');
  const store = options.store || createStore(dataDir);
  const auth = options.auth || createAuth(store, envRef);
  const pm2Svc = options.pm2 || pm2;
  const hermesSvc = options.hermes || hermes;
  const caddySvc = options.caddy || caddy;
  const notify = options.notify || createNotifier({ store, envRef, fetchImpl: options.fetchImpl });
  const prober = options.prober || caddySvc.createSiteProber({ fetchImpl: options.fetchImpl });

  const getHermesHome = () => hermesSvc.defaultHermesHome(store.readConfig().hermes.home || envRef.HERMES_HOME);
  const getAllowedRoots = () => configs.getAllowedRoots(envRef);

  const metrics = createMetrics({
    store,
    getThresholds: () => store.readConfig().thresholds,
    getGateway: () => hermesSvc.gateway(getHermesHome()),
  });

  const deployManager = createDeployManager({
    store,
    pm2: pm2Svc,
    hermes: hermesSvc,
    caddy: caddySvc,
    notify,
    fetchImpl: options.fetchImpl,
  });

  const app = express();
  if (String(envRef.TRUST_PROXY || '').toLowerCase() === 'true') {
    app.set('trust proxy', 1);
  }
  app.disable('x-powered-by');
  app.use(express.json({ limit: '512kb' }));

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('X-Frame-Options', 'DENY');
    next();
  });

  app.use(express.static(path.join(__dirname, 'public'), { maxAge: 0, etag: false }));

  // ── Public health endpoint (contract unchanged) ──────────────────────────
  app.get('/api/stats', (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json(metrics.payload());
  });

  // ── Auth endpoints ───────────────────────────────────────────────────────
  app.get('/api/auth/me', (req, res) => {
    res.set('Cache-Control', 'no-store');
    const session = auth.getSession(req);
    const httpWarning = !auth.isHttpsRequest(req) && !auth.isLocalHost(req);
    res.json({
      authenticated: Boolean(session),
      username: session ? session.username : null,
      configured: auth.isConfigured(),
      httpWarning,
      sessionExpiresAt: session ? session.expiresAt : null,
    });
  });

  app.post('/api/auth/login', auth.requireCsrf, (req, res) => {
    res.set('Cache-Control', 'no-store');
    const ip = auth.getClientIp(req);
    if (!auth.isConfigured()) {
      return res.status(503).json({
        error: 'Authentication is not configured yet. Run npm run setup-auth on the VPS and restart server-monitor.',
      });
    }
    const limit = auth.checkRateLimit(ip);
    if (!limit.allowed) {
      res.set('Retry-After', String(limit.retryAfterSec));
      return res.status(429).json({
        error: `Too many failed sign-in attempts. Try again in ${Math.ceil(limit.retryAfterSec / 60)}m.`,
        retryAfterSec: limit.retryAfterSec,
      });
    }

    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    if (!auth.verifyCredentials(username, password)) {
      const fail = auth.recordLoginFailure(ip);
      store.writeAudit({
        actor: username || 'unknown',
        ip,
        action: 'auth.login',
        target: 'console',
        status: fail.locked ? 'locked' : 'failed',
        detail: `Failed attempt (${fail.failures}/5)`,
      });
      if (fail.locked) {
        res.set('Retry-After', String(fail.retryAfterSec));
        return res.status(429).json({
          error: 'Too many failed sign-in attempts. Account login locked for 15 minutes.',
          retryAfterSec: fail.retryAfterSec,
        });
      }
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    auth.clearLoginFailures(ip);
    const { token, expiresAt } = auth.createSession({
      username,
      ip,
      userAgent: req.get('user-agent') || '',
    });
    auth.setSessionCookie(req, res, token, Math.floor(auth.getSessionTtlMs() / 1000));
    store.writeAudit({ actor: username, ip, action: 'auth.login', target: 'console', status: 'ok', detail: 'Signed in' });
    return res.json({ authenticated: true, username, sessionExpiresAt: expiresAt });
  });

  app.post('/api/auth/logout', auth.requireCsrf, (req, res) => {
    res.set('Cache-Control', 'no-store');
    const session = auth.getSession(req);
    auth.destroySession(req);
    auth.clearSessionCookie(req, res);
    if (session) {
      store.writeAudit({ actor: session.username, ip: auth.getClientIp(req), action: 'auth.logout', target: 'console', status: 'ok', detail: 'Signed out' });
    }
    res.json({ ok: true });
  });

  // ── Protected Admin API ──────────────────────────────────────────────────
  const admin = express.Router();
  admin.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  admin.use(auth.requireAuth);
  admin.use(auth.requireCsrf);

  admin.post('/logout-all', (req, res) => {
    auth.destroyAllSessions();
    auth.clearSessionCookie(req, res);
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'auth.logout_all', target: 'sessions', status: 'ok', detail: 'Revoked all sessions' });
    res.json({ ok: true });
  });

  // Extended metrics history & network rates
  admin.get('/metrics', (req, res) => {
    const range = String(req.query.range || '5m');
    res.json(metrics.getRangeMetrics(range));
  });

  // Managed apps + hybrid discovery
  admin.get('/apps', async (req, res) => {
    const cfg = store.readConfig();
    const pm2Listing = await pm2Svc.listProcesses({ bin: envRef.PM2_BIN || '' });
    const caddyInfo = caddySvc.readCaddyRoutes(cfg.caddy.caddyfilePath || envRef.CADDYFILE_PATH || '/etc/caddy/Caddyfile');

    const pm2ByName = new Map(pm2Listing.processes.map((p) => [p.name, p]));
    const linkedPm2 = new Set();
    const linkedDomains = new Set();

    const domainsToProbe = [];
    for (const a of cfg.apps) {
      if (a.caddyDomain) domainsToProbe.push(a.caddyDomain);
      if (a.healthUrl) domainsToProbe.push(a.healthUrl);
    }
    for (const r of caddyInfo.routes) {
      for (const d of r.domains) domainsToProbe.push(d);
    }
    const probes = domainsToProbe.length > 0 && req.query.skipProbes !== '1'
      ? await prober.probeAll(domainsToProbe)
      : {};

    const deploys = deployManager.listDeploys(100);
    const enrichedApps = await Promise.all(
      cfg.apps.map(async (item) => {
        if (item.pm2Name) linkedPm2.add(item.pm2Name);
        if (item.caddyDomain) linkedDomains.add(item.caddyDomain.toLowerCase());
        const proc = item.pm2Name ? (pm2ByName.get(item.pm2Name) || null) : null;
        const git = item.repoPath ? await inspectRepo(item.repoPath) : { isGitRepo: false, error: 'No repo path' };
        const probe = item.caddyDomain ? (probes[item.caddyDomain] || null) : (item.healthUrl ? (probes[item.healthUrl] || null) : null);
        const lastDeploy = deploys.find((d) => d.appId === item.id) || null;
        return {
          ...item,
          pm2: proc,
          git,
          probe,
          lastDeploy,
          activeDeployId: deployManager.isAppDeploying(item.id),
        };
      }),
    );

    const unlinkedPm2 = pm2Listing.processes.filter((p) => !linkedPm2.has(p.name));
    const unlinkedCaddy = caddyInfo.routes
      .filter((r) => !r.domains.some((d) => linkedDomains.has(d.toLowerCase())))
      .map((r) => ({
        ...r,
        probe: r.domains[0] ? (probes[r.domains[0]] || null) : null,
      }));

    res.json({
      apps: enrichedApps,
      discovered: { pm2: unlinkedPm2, caddy: unlinkedCaddy },
      pm2Available: pm2Listing.available,
      pm2Error: pm2Listing.error,
      caddyAvailable: caddyInfo.available,
      caddyError: caddyInfo.error,
    });
  });

  admin.post('/apps', (req, res) => {
    const { app: nextApp, error } = validateAppInput(req.body);
    if (error) return res.status(400).json({ error });

    const cfg = store.readConfig();
    if (cfg.apps.some((a) => a.id === nextApp.id)) {
      return res.status(409).json({ error: `An app with ID "${nextApp.id}" already exists.` });
    }
    const now = Date.now();
    const record = { ...nextApp, createdAt: now, updatedAt: now };
    cfg.apps.push(record);
    store.writeConfig(cfg);
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'app.create', target: record.name, status: 'ok', detail: `id=${record.id}, restart=${record.restartType}` });
    return res.status(201).json({ app: record });
  });

  admin.put('/apps/:id', (req, res) => {
    const cfg = store.readConfig();
    const idx = cfg.apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'App not found.' });

    const { app: nextApp, error } = validateAppInput(req.body, { existingId: req.params.id });
    if (error) return res.status(400).json({ error });

    const record = {
      ...nextApp,
      createdAt: cfg.apps[idx].createdAt || Date.now(),
      updatedAt: Date.now(),
    };
    cfg.apps[idx] = record;
    store.writeConfig(cfg);
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'app.update', target: record.name, status: 'ok', detail: `id=${record.id}` });
    return res.json({ app: record });
  });

  admin.delete('/apps/:id', (req, res) => {
    const cfg = store.readConfig();
    const idx = cfg.apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'App not found.' });
    const [removed] = cfg.apps.splice(idx, 1);
    store.writeConfig(cfg);
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'app.delete', target: removed.name, status: 'ok', detail: `id=${removed.id}` });
    return res.json({ ok: true, id: removed.id });
  });

  // Deploy & SSE streaming
  admin.post('/apps/:id/deploy', (req, res) => {
    const cfg = store.readConfig();
    const targetApp = cfg.apps.find((a) => a.id === req.params.id);
    if (!targetApp) return res.status(404).json({ error: 'App not found.' });
    const forcePull = Boolean(req.body?.forcePull);
    const result = deployManager.startDeploy(targetApp, {
      forcePull,
      actor: req.session.username,
      ip: auth.getClientIp(req),
    });
    if (!result.ok) {
      return res.status(result.status || 400).json({ error: result.error, deployId: result.deployId || null });
    }
    return res.status(202).json(result);
  });

  admin.get('/deploys', (req, res) => {
    const limit = Math.max(1, Math.min(200, Number(req.query.limit) || 50));
    res.json({ deploys: deployManager.listDeploys(limit) });
  });

  admin.get('/deploys/:deployId/log', (req, res) => {
    const out = deployManager.getDeployLog(req.params.deployId);
    if (!out.ok) return res.status(out.status).json({ error: out.error });
    return res.json(out);
  });

  admin.get('/deploys/:deployId/stream', (req, res) => {
    deployManager.subscribeStream(req.params.deployId, req, res);
  });

  // PM2 process control & logs
  admin.post('/pm2/:name/:action', async (req, res) => {
    const { name, action } = req.params;
    const result = await pm2Svc.controlProcess(name, action, { bin: envRef.PM2_BIN || '' });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: `pm2.${action}`,
      target: name,
      status: result.ok ? 'ok' : 'failed',
      detail: result.error || (result.selfRestart ? 'self-restart scheduled' : 'completed'),
    });
    if (!result.ok) {
      return res.status(result.status || 500).json({ error: result.error });
    }
    notify.notifyEvent('onServiceAction', `PM2 ${action}: ${name}`, [
      `Actor: ${req.session.username}`,
      result.selfRestart ? 'Self-restart scheduled (1s delay).' : 'Action completed.',
    ]);
    if (result.selfRestart && typeof result.triggerSelfRestart === 'function') {
      res.json({ ok: true, selfRestart: true, action, name, stdout: result.stdout });
      result.triggerSelfRestart();
      return undefined;
    }
    return res.json({ ok: true, selfRestart: false, action, name, stdout: result.stdout });
  });

  admin.get('/pm2/:name/logs', async (req, res) => {
    const stream = ['out', 'err', 'both'].includes(req.query.stream) ? req.query.stream : 'both';
    const lines = Math.max(20, Math.min(500, Number(req.query.lines) || 200));
    const result = await pm2Svc.readProcessLogs(req.params.name, { stream, lines }, { bin: envRef.PM2_BIN || '' });
    if (!result.ok) return res.status(result.status || 404).json({ error: result.error });
    return res.json(result);
  });

  // Hermes gateway control & logs
  admin.get('/hermes', (req, res) => {
    const cfg = store.readConfig();
    const home = getHermesHome();
    const binInfo = hermesSvc.resolveHermesBin(cfg.hermes.bin);
    const logs = hermesSvc.listHermesLogs(home, cfg.hermes.logPath || envRef.HERMES_LOG_PATH || '');
    res.json({
      gateway: hermesSvc.gateway(home),
      home,
      bin: binInfo,
      logs,
    });
  });

  admin.post('/hermes/:action', async (req, res) => {
    const { action } = req.params;
    if (!['start', 'stop', 'restart'].includes(action)) {
      return res.status(400).json({ error: `Invalid Hermes action: ${action}` });
    }
    const cfg = store.readConfig();
    const home = getHermesHome();
    const result = await hermesSvc.runGatewayAction(action, { bin: cfg.hermes.bin, hermesHome: home });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: `hermes.${action}`,
      target: 'gateway',
      status: result.ok ? 'ok' : 'failed',
      detail: result.ok ? `state=${result.gateway.state}` : (result.stderr || `exit ${result.exitCode}`),
    });
    notify.notifyEvent('onServiceAction', `Hermes gateway ${action}: ${result.ok ? 'OK' : 'FAILED'}`, [
      `Actor: ${req.session.username}`,
      `Verified state: ${result.gateway.state}`,
      result.stderr ? `Stderr: ${result.stderr.slice(0, 200)}` : '',
    ].filter(Boolean));
    return res.status(result.ok ? 200 : 500).json(result);
  });

  admin.get('/hermes/logs', (req, res) => {
    const cfg = store.readConfig();
    const home = getHermesHome();
    const logs = hermesSvc.listHermesLogs(home, cfg.hermes.logPath || envRef.HERMES_LOG_PATH || '');
    if (!logs.length) {
      return res.json({ available: false, files: [], selected: null, content: '', error: `No log files found in ${home}. Set HERMES_LOG_PATH if stored elsewhere.` });
    }
    const wanted = String(req.query.file || '').trim();
    const selected = logs.find((f) => f.id === wanted || f.path === wanted) || logs[0];
    const lines = Math.max(20, Math.min(500, Number(req.query.lines) || 200));
    try {
      const tail = hermesSvc.readTailFile(selected.path, lines);
      return res.json({ available: true, files: logs, selected, ...tail });
    } catch (err) {
      return res.status(500).json({ available: false, files: logs, selected, error: err.message });
    }
  });

  // Allowlisted config editor
  admin.get('/configs', (req, res) => {
    const cfg = store.readConfig();
    const list = configs.listAllowedConfigs(cfg, { hermesHome: getHermesHome(), allowedRoots: getAllowedRoots() });
    const annotated = list.map((item) => {
      let exists = false;
      let size = 0;
      let mtimeMs = null;
      try {
        const st = fs.statSync(item.path);
        exists = true;
        size = st.size;
        mtimeMs = Math.floor(st.mtimeMs);
      } catch {
        exists = false;
      }
      return { ...item, exists, size, mtimeMs };
    });
    res.json({ configs: annotated, allowedRoots: getAllowedRoots() });
  });

  admin.get('/configs/:id', (req, res) => {
    const cfg = store.readConfig();
    const result = configs.readConfigFile(req.params.id, {
      store,
      config: cfg,
      hermesHome: getHermesHome(),
      allowedRoots: getAllowedRoots(),
    });
    if (!result.ok) return res.status(result.status).json({ error: result.error });
    return res.json(result);
  });

  admin.put('/configs/:id', async (req, res) => {
    const cfg = store.readConfig();
    const content = req.body?.content;
    const expectedMtimeMs = req.body?.expectedMtimeMs ?? null;
    const reloadCaddyFlag = Boolean(req.body?.reloadCaddy);
    const result = await configs.saveConfigFile(
      req.params.id,
      content,
      { expectedMtimeMs, reloadCaddy: reloadCaddyFlag },
      {
        store,
        config: cfg,
        hermesHome: getHermesHome(),
        allowedRoots: getAllowedRoots(),
        caddy: caddySvc,
      },
    );
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: reloadCaddyFlag && req.params.id === 'caddy:main' ? 'config.save_reload' : 'config.save',
      target: req.params.id,
      status: result.ok ? 'ok' : 'failed',
      detail: result.ok ? `backup=${result.backupName || 'none'}${result.reloadResult ? `, reload=${result.reloadResult.ok ? 'ok' : 'failed'}` : ''}` : result.error,
    });
    if (!result.ok) {
      return res.status(result.status || 400).json({ error: result.error, validation: result.validation || null, currentMtimeMs: result.currentMtimeMs ?? null });
    }
    if (result.meta.kind === 'caddy' && reloadCaddyFlag) {
      notify.notifyEvent('onCaddyReload', `Caddyfile updated & reloaded: ${result.reloadResult?.ok ? 'OK' : 'FAILED'}`, [
        `Actor: ${req.session.username}`,
        result.reloadResult?.output || '',
      ].filter(Boolean));
    } else {
      notify.notifyEvent('onConfigSave', `Config saved: ${result.meta.label}`, [
        `Actor: ${req.session.username}`,
        `Backup: ${result.backupName || 'none'}`,
      ]);
    }
    return res.json(result);
  });

  admin.post('/configs/:id/restore', async (req, res) => {
    const cfg = store.readConfig();
    const backupName = String(req.body?.backupName || '');
    const result = await configs.restoreBackup(req.params.id, backupName, {
      store,
      config: cfg,
      hermesHome: getHermesHome(),
      allowedRoots: getAllowedRoots(),
      caddy: caddySvc,
    });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'config.restore',
      target: req.params.id,
      status: result.ok ? 'ok' : 'failed',
      detail: result.ok ? `restored=${backupName}` : result.error,
    });
    if (!result.ok) return res.status(result.status || 400).json({ error: result.error, validation: result.validation || null });
    return res.json(result);
  });

  admin.post('/caddy/validate', async (req, res) => {
    const cfg = store.readConfig();
    let content = req.body?.content;
    if (typeof content !== 'string') {
      try {
        content = fs.readFileSync(cfg.caddy.caddyfilePath || '/etc/caddy/Caddyfile', 'utf8');
      } catch (err) {
        return res.status(400).json({ valid: false, output: err.message });
      }
    }
    const validation = await caddySvc.validateCaddyfile(content, { caddyBin: cfg.caddy.bin });
    return res.json(validation);
  });

  admin.post('/caddy/reload', async (req, res) => {
    const cfg = store.readConfig();
    const reloadResult = await caddySvc.reloadCaddy({
      caddyfilePath: cfg.caddy.caddyfilePath || '/etc/caddy/Caddyfile',
      caddyBin: cfg.caddy.bin,
      useSudo: Boolean(cfg.caddy.useSudo),
    });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'caddy.reload',
      target: 'caddy',
      status: reloadResult.ok ? 'ok' : 'failed',
      detail: reloadResult.output,
    });
    notify.notifyEvent('onCaddyReload', `Caddy reload: ${reloadResult.ok ? 'OK' : 'FAILED'}`, [
      `Actor: ${req.session.username}`,
      reloadResult.output,
    ]);
    return res.status(reloadResult.ok ? 200 : 500).json(reloadResult);
  });

  // Network, Caddy probes, SSL & per-process resources
  async function buildNetworkSnapshot(forceRefresh = false) {
    const cfg = store.readConfig();
    const caddyInfo = caddySvc.readCaddyRoutes(cfg.caddy.caddyfilePath || envRef.CADDYFILE_PATH || '/etc/caddy/Caddyfile');
    const allTargets = [];
    for (const r of caddyInfo.routes) {
      for (const d of r.domains) allTargets.push(d);
    }
    const [probes, portsInfo, pm2Listing] = await Promise.all([
      allTargets.length ? prober.probeAll(allTargets, { forceRefresh }) : Promise.resolve({}),
      caddySvc.listListeningPorts(),
      pm2Svc.listProcesses({ bin: envRef.PM2_BIN || '' }),
    ]);

    const sites = caddyInfo.routes.map((r) => ({
      ...r,
      probes: r.domains.map((d) => probes[d] || { target: d, reachable: false, statusCode: null, latencyMs: null, error: 'Not probed', tls: null }),
    }));

    return {
      ts: Date.now(),
      caddyAvailable: caddyInfo.available,
      caddyPath: caddyInfo.path,
      caddyError: caddyInfo.error,
      sites,
      ports: portsInfo,
      pm2: pm2Listing,
      net: metrics.getRangeMetrics('5m').net,
    };
  }

  admin.get('/network', async (req, res) => {
    res.json(await buildNetworkSnapshot(false));
  });

  admin.post('/network/refresh', async (req, res) => {
    res.json(await buildNetworkSnapshot(true));
  });

  // Audit & Settings
  admin.get('/audit', (req, res) => {
    const limit = Math.max(10, Math.min(500, Number(req.query.limit) || 100));
    const entries = store.readNdjson('audit.ndjson', { limit }).reverse();
    res.json({ entries });
  });

  admin.get('/settings', (req, res) => {
    const cfg = store.readConfig();
    res.json({
      thresholds: cfg.thresholds,
      hermes: cfg.hermes,
      caddy: cfg.caddy,
      extraConfigs: cfg.extraConfigs,
      notifications: cfg.notifications,
      telegram: notify.getStatus(),
      allowedRoots: getAllowedRoots(),
      defaults: { thresholds: DEFAULT_THRESHOLDS },
    });
  });

  admin.put('/settings', (req, res) => {
    const current = store.readConfig();
    const body = req.body || {};

    if (body.thresholds && typeof body.thresholds === 'object') {
      for (const k of ['cpu', 'ram', 'swap', 'disk']) {
        if (body.thresholds[k]) {
          current.thresholds[k] = clampThresholdPair(body.thresholds[k], current.thresholds[k]);
        }
      }
    }
    if (body.hermes && typeof body.hermes === 'object') {
      current.hermes = {
        bin: String(body.hermes.bin ?? current.hermes.bin).trim(),
        home: String(body.hermes.home ?? current.hermes.home).trim(),
        logPath: String(body.hermes.logPath ?? current.hermes.logPath).trim(),
      };
    }
    if (body.caddy && typeof body.caddy === 'object') {
      current.caddy = {
        bin: String(body.caddy.bin ?? current.caddy.bin).trim(),
        caddyfilePath: String(body.caddy.caddyfilePath ?? current.caddy.caddyfilePath).trim() || '/etc/caddy/Caddyfile',
        useSudo: typeof body.caddy.useSudo === 'boolean' ? body.caddy.useSudo : current.caddy.useSudo,
      };
    }
    if (Array.isArray(body.extraConfigs)) {
      const roots = getAllowedRoots();
      const validated = [];
      for (const item of body.extraConfigs) {
        if (!item || !item.path) continue;
        const p = path.resolve(String(item.path).trim());
        if (!configs.isPathWithinRoots(p, roots)) {
          return res.status(400).json({ error: `Path "${p}" is outside CONFIG_ALLOWED_ROOTS (${roots.join(', ')}).` });
        }
        validated.push({
          id: configs.safeConfigIdForFile(item.id || path.basename(p)),
          label: String(item.label || path.basename(p)).trim().slice(0, 80),
          path: p,
          kind: ['env', 'yaml', 'json', 'caddy', 'text'].includes(item.kind) ? item.kind : 'text',
          readOnly: Boolean(item.readOnly),
        });
      }
      current.extraConfigs = validated;
    }
    if (body.notifications && typeof body.notifications === 'object') {
      for (const k of Object.keys(current.notifications)) {
        if (typeof body.notifications[k] === 'boolean') current.notifications[k] = body.notifications[k];
      }
    }

    const saved = store.writeConfig(current);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'settings.update',
      target: 'config',
      status: 'ok',
      detail: 'Updated settings',
    });
    return res.json({
      thresholds: saved.thresholds,
      hermes: saved.hermes,
      caddy: saved.caddy,
      extraConfigs: saved.extraConfigs,
      notifications: saved.notifications,
      telegram: notify.getStatus(),
    });
  });

  admin.post('/settings/test-telegram', async (req, res) => {
    const html = notify.formatEvent('Server Monitor Test Notification', [
      `Triggered by: ${req.session.username}`,
      `Time: ${new Date().toISOString()}`,
      'Telegram integration is working.',
    ]);
    const out = await notify.sendMessage(html);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'telegram.test',
      target: 'telegram',
      status: out.ok ? 'ok' : 'failed',
      detail: out.error || 'Delivered',
    });
    return res.status(out.ok ? 200 : 400).json(out);
  });

  app.use('/api/admin', admin);

  return { app, metrics, store, auth, deployManager, notify };
}

// Keep top-level helpers exported for backwards compatibility with server.test.js.
const defaultMetrics = createMetrics({
  store: null,
  getThresholds: () => DEFAULT_THRESHOLDS,
  getGateway: () => hermes.gateway(hermes.defaultHermesHome()),
});

function payload() {
  return defaultMetrics.payload();
}

if (require.main === module) {
  const PORT = Number(process.env.PORT || 3001);
  const { app, metrics } = createApp();
  metrics.sample();
  metrics.pruneHistory();
  setInterval(() => metrics.sample(), SAMPLE_MS);
  setInterval(() => metrics.pruneHistory(), 60 * 60 * 1000).unref();
  app.listen(PORT, () => {
    console.log(`Server monitor on http://localhost:${PORT}`);
  });
}

module.exports = {
  calcCpuPercent,
  parseMeminfo,
  parseGatewayState: hermes.parseGatewayState,
  payload,
  createApp,
};
