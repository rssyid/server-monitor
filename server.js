'use strict';

const express = require('express');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const { loadEnv, upsertEnvVars } = require('./lib/env');
const DEFAULT_ENV_PATH = path.join(__dirname, '.env');
loadEnv(DEFAULT_ENV_PATH);

const { createStore, clampThresholdPair, DEFAULT_THRESHOLDS, DEFAULT_WATCHDOG, DEFAULT_PRESETS } = require('./lib/store');
const { createAuth, hashPassword } = require('./lib/auth');
const {
  securityHeadersMiddleware,
  createIpAllowlistMiddleware,
  createRateLimiter,
  createReplayGuard,
  validateProbeTarget,
  encryptSecret,
  decryptSecret,
  evaluateSecurityPosture,
  parseAllowedIps,
} = require('./lib/security');
const totp = require('./lib/totp');
const { renderQrSvg } = require('./lib/qr');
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
const {
  inspectRepo,
  listRecentCommits,
  verifyGithubSignature,
  createDeployManager,
} = require('./lib/deploy');
const { createNotifier } = require('./lib/notify');
const { createWatchdog } = require('./lib/watchdog');
const { createBot } = require('./lib/bot');
const wizard = require('./lib/wizard');
const { streamFileTail } = require('./lib/logs');
const ops = require('./lib/ops');
const { createWaRoutesManager } = require('./lib/wa-routes');

const APP_ID_RE = /^[a-z0-9][a-z0-9._-]{0,48}$/;
const BRANCH_RE = /^[a-zA-Z0-9._/-]{1,80}$/;
const UNSAFE_BIN_RE = /[;&|$`<>\\\r\n\0]/;

function slugifyAppId(name) {
  const base = String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return base || `app-${crypto.randomBytes(3).toString('hex')}`;
}

function maskSecret(secret) {
  const s = String(secret || '');
  if (!s) return '';
  if (s.length <= 8) return '********';
  return `${s.slice(0, 4)}…${s.slice(-4)}`;
}

function redactPublicStats(data) {
  return {
    ...data,
    publicMode: true,
    host: {
      hostname: 'VPS',
      platform: 'Linux',
      loadavg: null,
    },
    gateway: {
      ...data.gateway,
      pid: null,
      version: null,
      detail: data.gateway.state === 'running' ? 'active' : 'unavailable',
    },
  };
}

function validateAppInput(body, { existingId = null, existingApp = null, allowedRoots = null } = {}) {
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
    const check = validateProbeTarget(healthUrl);
    if (!check.ok) {
      return { error: `Invalid health URL: ${check.error}` };
    }
  }

  const repoPath = String(body?.repoPath || '').trim();
  if (repoPath && allowedRoots && allowedRoots.length > 0 && !configs.isPathWithinRoots(repoPath, allowedRoots)) {
    return { error: `Repository path "${repoPath}" is outside CONFIG_ALLOWED_ROOTS (${allowedRoots.join(', ')}).` };
  }
  const buildCommand = String(body?.buildCommand || '').trim().slice(0, 400);
  const restartCommand = String(body?.restartCommand || '').trim().slice(0, 400);
  const caddyDomain = String(body?.caddyDomain || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  const envPath = String(body?.envPath || '').trim();
  const webhookEnabled = typeof body?.webhookEnabled === 'boolean'
    ? body.webhookEnabled
    : Boolean(existingApp?.webhookEnabled);

  let webhookSecret = existingApp?.webhookSecret || '';
  if (webhookEnabled && !webhookSecret) {
    webhookSecret = crypto.randomBytes(32).toString('hex');
  }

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
      webhookEnabled,
      webhookSecret,
    },
  };
}

function sanitizeAppForClient(item) {
  const { webhookSecret, ...rest } = item;
  return {
    ...rest,
    webhookEnabled: Boolean(item.webhookEnabled),
    hasWebhookSecret: Boolean(webhookSecret),
    webhookSecretMasked: maskSecret(webhookSecret),
    webhookPath: `/api/webhooks/github/${encodeURIComponent(item.id)}`,
  };
}

function createApp(options = {}) {
  const envRef = options.env || process.env;
  const dataDir = options.dataDir || envRef.DATA_DIR || path.join(__dirname, 'data');
  const store = options.store || createStore(dataDir, envRef);
  const auth = options.auth || createAuth(store, envRef);
  const pm2Svc = options.pm2 || pm2;
  const hermesSvc = options.hermes || hermes;
  const caddySvc = options.caddy || caddy;
  const readCronFn = options.readCrontab || ops.readCrontab;
  const writeCronFn = options.writeCrontab || ops.writeCrontab;
  const waRoutes = options.waRoutes || createWaRoutesManager({
    store,
    hermes: hermesSvc,
    readCrontab: readCronFn,
    writeCrontab: writeCronFn,
    explicitRoutesPath: options.waRoutesPath || envRef.WA_ROUTES_FILE || '',
    hermesBinOverride: options.hermesBin || '',
    envRef,
    cooldownMs: options.waTestCooldownMs ?? 5000,
  });
  const notify = options.notify || createNotifier({ store, envRef, fetchImpl: options.fetchImpl, waRoutes });
  if (typeof notify.setWaRoutes === 'function') notify.setWaRoutes(waRoutes);
  const prober = options.prober || caddySvc.createSiteProber({ fetchImpl: options.fetchImpl });
  const baseDeployDir = options.baseDeployDir || envRef.APPS_BASE_DIR || os.homedir();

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

  const envPath = options.envPath || DEFAULT_ENV_PATH;
  const watchdog = options.watchdog || createWatchdog({
    store,
    pm2: pm2Svc,
    hermes: hermesSvc,
    caddy: caddySvc,
    prober,
    notify,
    waRoutes,
    envRef,
    warmupMs: options.watchdogWarmupMs ?? 15000,
  });

  const bot = options.bot || createBot({
    store,
    envRef,
    metrics,
    pm2: pm2Svc,
    hermes: hermesSvc,
    caddy: caddySvc,
    prober,
    deployManager,
    watchdog,
    auth,
    notify,
    ops,
  });

  const pendingTotpSetups = new Map(); // sessionId -> { secret, expiresAt }
  const ipAllowlist = createIpAllowlistMiddleware({ envRef, auth, store, notify });
  const publicStatsLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 120, maxKeys: 5000 });
  const githubWhLimiter = createRateLimiter({ windowMs: 5 * 60 * 1000, max: 30, maxKeys: 2000 });
  const telegramWhLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 120, maxKeys: 2000 });
  const adminMutateLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 60, maxKeys: 2000 });
  const waTestLimiter = createRateLimiter({ windowMs: 60 * 1000, max: options.waTestRateLimitMax ?? 10, maxKeys: 2000 });
  const githubReplayGuard = createReplayGuard({ ttlMs: 15 * 60 * 1000, maxEntries: 2000 });

  function getTotpState() {
    return store.readConfig().security?.totp || { enabled: false, secretEnc: '', recoveryHashes: [], enabledAt: null, lastUsedStep: null };
  }

  function verifyTotpOrRecovery(codeInput, recoveryInput) {
    const cfg = store.readConfig();
    const state = cfg.security?.totp || {};
    if (!state.enabled || !state.secretEnc) return { valid: false, error: 'TOTP not enabled.' };
    const keyMaterial = auth.getSessionSecret();
    const secret = decryptSecret(state.secretEnc, keyMaterial);

    const code = String(codeInput || '').replace(/\s+/g, '');
    if (code && /^\d{6}$/.test(code) && secret) {
      const check = totp.verifyTotp(secret, code, { lastUsedStep: state.lastUsedStep });
      if (check.valid) {
        cfg.security.totp.lastUsedStep = check.step;
        store.writeConfig(cfg);
        return { valid: true, usedRecovery: false };
      }
      if (check.replayed) {
        return { valid: false, error: 'That 2FA code was already used. Wait for the next code.' };
      }
    }

    const rec = String(recoveryInput || codeInput || '').trim();
    if (rec && /^[a-zA-Z0-9-]{8,12}$/.test(rec) && !/^\d{6}$/.test(rec)) {
      const checkRec = totp.consumeRecoveryCode(rec, state.recoveryHashes || [], keyMaterial);
      if (checkRec.valid) {
        cfg.security.totp.recoveryHashes = checkRec.remainingHashes;
        store.writeConfig(cfg);
        return { valid: true, usedRecovery: true, remainingRecovery: checkRec.remainingHashes.length };
      }
    }
    return { valid: false, error: 'Invalid 2FA verification code.' };
  }

  const app = express();
  if (String(envRef.TRUST_PROXY || '').toLowerCase() === 'true') {
    app.set('trust proxy', 1);
  }
  app.disable('x-powered-by');
  app.use(express.json({
    limit: '512kb',
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  }));

  app.use(securityHeadersMiddleware(auth));

  app.use(express.static(path.join(__dirname, 'public'), { maxAge: 0, etag: false }));

  // ── Public health endpoint (redacted when unauthenticated) ───────────────
  app.get('/api/stats', publicStatsLimiter.middleware((req) => auth.getClientIp(req)), (req, res) => {
    res.set('Cache-Control', 'no-store');
    const data = metrics.payload();
    const session = auth.getSession(req);
    if (!session) {
      return res.json(redactPublicStats(data));
    }
    return res.json({ ...data, publicMode: false });
  });

  // ── Telegram Bot Webhook (Secret-Token authenticated) ────────────────────
  app.post('/api/webhooks/telegram', telegramWhLimiter.middleware((req) => auth.getClientIp(req)), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const botCfg = store.readConfig().bot || {};
    if (!botCfg.enabled || botCfg.mode !== 'webhook') {
      return res.status(404).json({ error: 'Telegram webhook mode is not enabled.' });
    }
    const headerSecret = req.get('x-telegram-bot-api-secret-token') || '';
    if (!bot.verifyWebhookSecret(headerSecret)) {
      store.writeAudit({
        actor: 'telegram-webhook',
        ip: auth.getClientIp(req),
        action: 'bot.webhook_reject',
        target: 'telegram',
        status: 'failed',
        detail: 'Invalid X-Telegram-Bot-Api-Secret-Token',
      });
      return res.status(401).json({ error: 'Invalid Telegram webhook secret.' });
    }
    res.json({ ok: true });
    bot.handleUpdate(req.body).catch(() => {});
    return undefined;
  });

  // ── GitHub Auto-Deploy Webhook (HMAC-SHA256 + Replay Guard) ──────────────
  app.post('/api/webhooks/github/:appId', githubWhLimiter.middleware((req) => auth.getClientIp(req)), (req, res) => {
    res.set('Cache-Control', 'no-store');
    const cfg = store.readConfig();
    const targetApp = cfg.apps.find((a) => a.id === req.params.appId);
    if (!targetApp || !targetApp.webhookEnabled || !targetApp.webhookSecret) {
      return res.status(404).json({ error: 'Webhook not enabled for this app.' });
    }

    const sig = req.get('x-hub-signature-256') || '';
    const ip = auth.getClientIp(req);
    if (!verifyGithubSignature(req.rawBody, sig, targetApp.webhookSecret)) {
      store.writeAudit({
        actor: 'github-webhook',
        ip,
        action: 'webhook.reject',
        target: targetApp.name,
        status: 'failed',
        detail: 'Invalid HMAC-SHA256 signature',
      });
      return res.status(401).json({ error: 'Invalid webhook signature.' });
    }

    const deliveryId = String(req.get('x-github-delivery') || '').trim();
    if (deliveryId && githubReplayGuard.seenOrRecord(`${targetApp.id}:${deliveryId}`)) {
      store.writeAudit({
        actor: 'github-webhook',
        ip,
        action: 'webhook.replay',
        target: targetApp.name,
        status: 'blocked',
        detail: `Duplicate delivery ${deliveryId.slice(0, 48)}`,
      });
      return res.status(409).json({ error: 'Duplicate webhook delivery rejected.' });
    }

    const event = String(req.get('x-github-event') || '').toLowerCase();
    if (event === 'ping') {
      return res.json({ ok: true, pong: true, appId: targetApp.id });
    }
    if (event !== 'push') {
      return res.json({ ok: true, skipped: true, reason: `Ignored event: ${event || 'unknown'}` });
    }

    const expectedRef = `refs/heads/${targetApp.branch || 'main'}`;
    const pushedRef = String(req.body?.ref || '');
    if (pushedRef !== expectedRef) {
      return res.json({ ok: true, skipped: true, reason: `Ignored branch ref: ${pushedRef}` });
    }

    const result = deployManager.startDeploy(targetApp, {
      forcePull: false,
      actor: 'github-webhook',
      ip,
    });
    if (!result.ok) {
      return res.status(result.status || 409).json({ error: result.error, deployId: result.deployId || null });
    }
    return res.status(202).json(result);
  });

  // ── Auth endpoints ───────────────────────────────────────────────────────
  app.get('/api/auth/me', (req, res) => {
    res.set('Cache-Control', 'no-store');
    const session = auth.getSession(req);
    const httpWarning = !auth.isHttpsRequest(req) && !auth.isLocalHost(req);
    const totpEnabled = Boolean(getTotpState().enabled);
    res.json({
      authenticated: Boolean(session),
      username: session ? session.username : null,
      configured: auth.isConfigured(),
      httpWarning,
      totpEnabled,
      csrfToken: session ? session.csrfToken : null,
      sessionExpiresAt: session ? session.expiresAt : null,
    });
  });

  function issueLoginSession(req, res, { username, ip, userAgent, via = 'password' }) {
    const { token, csrfToken, expiresAt, isNewIp } = auth.createSession({ username, ip, userAgent });
    auth.setSessionCookie(req, res, token, Math.floor(auth.getSessionTtlMs() / 1000));
    store.writeAudit({ actor: username, ip, action: 'auth.login', target: 'console', status: 'ok', detail: `Signed in (${via})` });
    if (isNewIp && store.readConfig().notifications?.onLoginNewIp !== false) {
      notify.notifySecurity('Login from new IP address', [
        `User: ${username}`,
        `IP: ${ip}`,
        `UA: ${String(userAgent || '').slice(0, 100)}`,
      ], {
        inline_keyboard: [[{ text: 'Revoke All Sessions', callback_data: 'bot:act:security:revoke-all' }]],
      }).catch(() => {});
    }
    return { authenticated: true, username, csrfToken, sessionExpiresAt: expiresAt, isNewIp };
  }

  app.post('/api/auth/login', ipAllowlist, auth.requireCsrf, async (req, res) => {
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
    const ok = await auth.verifyCredentialsAsync(username, password);
    if (!ok) {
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
        notify.notifySecurity('Login locked after 5 failed attempts', [
          `IP: ${ip}`,
          `Username tried: ${username || 'unknown'}`,
          'Lock duration: 15 minutes',
        ]).catch(() => {});
        res.set('Retry-After', String(fail.retryAfterSec));
        return res.status(429).json({
          error: 'Too many failed sign-in attempts. Account login locked for 15 minutes.',
          retryAfterSec: fail.retryAfterSec,
        });
      }
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    auth.clearLoginFailures(ip);
    const userAgent = req.get('user-agent') || '';

    if (getTotpState().enabled) {
      const inlineTotp = String(req.body?.totpCode || '').trim();
      const inlineRecovery = String(req.body?.recoveryCode || '').trim();
      if (!inlineTotp && !inlineRecovery) {
        const ch = auth.createTotpChallenge({ username, ip, userAgent });
        return res.json({ requiresTotp: true, challengeToken: ch.challengeToken, expiresAt: ch.expiresAt });
      }
      const verified = verifyTotpOrRecovery(inlineTotp, inlineRecovery);
      if (!verified.valid) {
        store.writeAudit({ actor: username, ip, action: 'auth.totp', target: 'console', status: 'failed', detail: verified.error });
        return res.status(401).json({ error: verified.error });
      }
      return res.json(issueLoginSession(req, res, { username, ip, userAgent, via: verified.usedRecovery ? 'password+recovery' : 'password+totp' }));
    }

    return res.json(issueLoginSession(req, res, { username, ip, userAgent, via: 'password' }));
  });

  app.post('/api/auth/verify-totp', ipAllowlist, auth.requireCsrf, (req, res) => {
    res.set('Cache-Control', 'no-store');
    const ip = auth.getClientIp(req);
    const challengeToken = String(req.body?.challengeToken || '');
    const peek = auth.peekTotpChallenge(challengeToken, ip);
    if (!peek.ok) {
      return res.status(401).json({ error: peek.error });
    }
    const verified = verifyTotpOrRecovery(req.body?.code || req.body?.totpCode, req.body?.recoveryCode);
    if (!verified.valid) {
      auth.recordTotpChallengeFailure(challengeToken);
      store.writeAudit({ actor: peek.challenge.username, ip, action: 'auth.totp', target: 'console', status: 'failed', detail: verified.error });
      return res.status(401).json({ error: verified.error });
    }
    auth.consumeTotpChallenge(challengeToken);
    const payloadOut = issueLoginSession(req, res, {
      username: peek.challenge.username,
      ip,
      userAgent: peek.challenge.userAgent,
      via: verified.usedRecovery ? 'password+recovery' : 'password+totp',
    });
    if (verified.usedRecovery) payloadOut.remainingRecovery = verified.remainingRecovery;
    return res.json(payloadOut);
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
  admin.use(ipAllowlist);
  admin.use(auth.requireAuth);
  admin.use(auth.requireCsrf);
  admin.use((req, res, next) => {
    const m = String(req.method || 'GET').toUpperCase();
    if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return next();
    return adminMutateLimiter.middleware((r) => `${r.session.id}`)(req, res, next);
  });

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
        const gitUpdate = item.repoPath ? deployManager.getCachedUpdate(item.repoPath, item.branch || 'main') : null;
        return {
          ...sanitizeAppForClient(item),
          pm2: proc,
          git,
          gitUpdate,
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
      baseDeployDir,
    });
  });

  admin.post('/apps/check-updates', async (req, res) => {
    const cfg = store.readConfig();
    const force = Boolean(req.body?.force);
    const results = {};
    for (const item of cfg.apps) {
      if (!item.repoPath) continue;
      results[item.id] = await deployManager.checkRepoUpdates(item.repoPath, item.branch || 'main', { force });
    }
    res.json({ updates: results });
  });

  admin.post('/apps/provision', (req, res) => {
    const { spec, error } = wizard.validateProvisionInput(req.body, { baseDir: baseDeployDir });
    if (error) return res.status(400).json({ error });
    const out = wizard.startProvision(spec, {
      store,
      deployManager,
      pm2: pm2Svc,
      caddy: caddySvc,
      notify,
      actor: req.session.username,
      ip: auth.getClientIp(req),
      baseDir: baseDeployDir,
      skipPm2: Boolean(options.skipWizardPm2),
    });
    if (!out.ok) return res.status(out.status || 400).json({ error: out.error });
    return res.status(202).json(out);
  });

  admin.post('/apps', (req, res) => {
    const { app: nextApp, error } = validateAppInput(req.body, { allowedRoots: getAllowedRoots() });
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
    return res.status(201).json({ app: sanitizeAppForClient(record) });
  });

  admin.put('/apps/:id', (req, res) => {
    const cfg = store.readConfig();
    const idx = cfg.apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'App not found.' });

    const existing = cfg.apps[idx];
    const { app: nextApp, error } = validateAppInput(req.body, { existingId: req.params.id, existingApp: existing, allowedRoots: getAllowedRoots() });
    if (error) return res.status(400).json({ error });

    const record = {
      ...nextApp,
      createdAt: existing.createdAt || Date.now(),
      updatedAt: Date.now(),
    };
    cfg.apps[idx] = record;
    store.writeConfig(cfg);
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'app.update', target: record.name, status: 'ok', detail: `id=${record.id}` });
    return res.json({ app: sanitizeAppForClient(record) });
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

  // Per-app webhook secret reveal & rotate
  admin.get('/apps/:id/webhook-secret', (req, res) => {
    const cfg = store.readConfig();
    const item = cfg.apps.find((a) => a.id === req.params.id);
    if (!item) return res.status(404).json({ error: 'App not found.' });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'app.webhook_secret_reveal',
      target: item.name,
      status: 'ok',
      detail: `id=${item.id}`,
    });
    res.json({
      appId: item.id,
      webhookEnabled: Boolean(item.webhookEnabled),
      webhookSecret: item.webhookSecret || '',
      webhookPath: `/api/webhooks/github/${encodeURIComponent(item.id)}`,
    });
  });

  admin.post('/apps/:id/webhook/rotate', (req, res) => {
    const cfg = store.readConfig();
    const idx = cfg.apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'App not found.' });
    const secret = crypto.randomBytes(32).toString('hex');
    cfg.apps[idx].webhookSecret = secret;
    if (typeof req.body?.enabled === 'boolean') cfg.apps[idx].webhookEnabled = req.body.enabled;
    else cfg.apps[idx].webhookEnabled = true;
    cfg.apps[idx].updatedAt = Date.now();
    store.writeConfig(cfg);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'app.webhook_rotate',
      target: cfg.apps[idx].name,
      status: 'ok',
      detail: `enabled=${cfg.apps[idx].webhookEnabled}`,
    });
    return res.json({
      appId: cfg.apps[idx].id,
      webhookEnabled: cfg.apps[idx].webhookEnabled,
      webhookSecret: secret,
      webhookSecretMasked: maskSecret(secret),
      webhookPath: `/api/webhooks/github/${encodeURIComponent(cfg.apps[idx].id)}`,
    });
  });

  // Commits & Rollback
  admin.get('/apps/:id/commits', async (req, res) => {
    const cfg = store.readConfig();
    const targetApp = cfg.apps.find((a) => a.id === req.params.id);
    if (!targetApp) return res.status(404).json({ error: 'App not found.' });
    if (!targetApp.repoPath) return res.status(400).json({ error: 'No repository path linked for this app.' });
    const limit = Math.max(1, Math.min(30, Number(req.query.limit) || 10));
    const out = await listRecentCommits(targetApp.repoPath, limit);
    if (!out.ok) return res.status(400).json(out);
    return res.json(out);
  });

  admin.post('/apps/:id/rollback', (req, res) => {
    const cfg = store.readConfig();
    const targetApp = cfg.apps.find((a) => a.id === req.params.id);
    if (!targetApp) return res.status(404).json({ error: 'App not found.' });
    const targetCommit = String(req.body?.targetCommit || '').trim();
    const result = deployManager.startRollback(targetApp, {
      targetCommit,
      actor: req.session.username,
      ip: auth.getClientIp(req),
    });
    if (!result.ok) {
      return res.status(result.status || 400).json({ error: result.error, deployId: result.deployId || null });
    }
    return res.status(202).json(result);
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

  // PM2 process control & logs (including SSE live tail)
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

  admin.get('/pm2/:name/logs/stream', async (req, res) => {
    const listing = await pm2Svc.listProcesses({ bin: envRef.PM2_BIN || '' });
    if (!listing.available) return res.status(503).json({ error: listing.error || 'PM2 unavailable.' });
    const proc = listing.processes.find((p) => p.name === req.params.name);
    if (!proc) return res.status(404).json({ error: `PM2 process "${req.params.name}" not found.` });
    const sources = [];
    if (proc.outLog) sources.push({ label: 'OUT', path: proc.outLog });
    if (proc.errLog) sources.push({ label: 'ERR', path: proc.errLog });
    return streamFileTail(sources, req, res, { initialLines: 150, pollMs: 1000 });
  });

  // Hermes gateway control & logs (including SSE live tail)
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

  // WhatsApp notification routing, schedules & per-recipient tests (mounted before /hermes/:action)
  admin.get('/hermes/wa', async (_req, res) => {
    try {
      res.json(await waRoutes.getState());
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  admin.post('/hermes/wa/recipients', (req, res) => {
    const out = waRoutes.addRecipient(req.body || {});
    if (out.error) return res.status(400).json({ error: out.error });
    const r = out.recipient;
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_recipient_add',
      target: r.phone,
      status: 'ok',
      detail: `${r.name} (${r.subscriptions.length} subs)`,
    });
    notify.notifySecurity('WhatsApp recipient added', [
      `Actor: ${req.session.username}`,
      `Recipient: ${r.name} (${r.phone})`,
      `Subscriptions: ${r.subscriptions.length}`,
    ]);
    return res.status(201).json(out);
  });

  admin.put('/hermes/wa/recipients/:id', (req, res) => {
    const out = waRoutes.updateRecipient(req.params.id, req.body || {});
    if (out.notFound) return res.status(404).json({ error: out.error });
    if (out.error) return res.status(400).json({ error: out.error });
    const r = out.recipient;
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_recipient_update',
      target: r.phone,
      status: 'ok',
      detail: `${r.name} enabled=${r.enabled} (${r.subscriptions.length} subs)`,
    });
    notify.notifySecurity('WhatsApp recipient updated', [
      `Actor: ${req.session.username}`,
      `Recipient: ${r.name} (${r.phone})`,
      `Enabled: ${r.enabled}`,
    ]);
    return res.json(out);
  });

  admin.delete('/hermes/wa/recipients/:id', (req, res) => {
    const out = waRoutes.deleteRecipient(req.params.id);
    if (out.notFound) return res.status(404).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_recipient_delete',
      target: out.removed.phone,
      status: 'ok',
      detail: out.removed.name,
    });
    notify.notifySecurity('WhatsApp recipient removed', [
      `Actor: ${req.session.username}`,
      `Recipient: ${out.removed.name} (${out.removed.phone})`,
    ]);
    return res.json(out);
  });

  admin.post('/hermes/wa/recipients/:id/test', waTestLimiter.middleware((req) => auth.getClientIp(req)), async (req, res) => {
    const mode = req.body?.mode === 'live' ? 'live' : 'ping';
    const appId = String(req.body?.appId || '').trim().toLowerCase();
    const topicId = String(req.body?.topicId || '').trim().toLowerCase();
    const out = await waRoutes.testRecipient(req.params.id, { mode, appId, topicId });
    if (out.notFound) return res.status(404).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: `hermes.wa_test_${mode}`,
      target: out.phone || req.params.id,
      status: out.ok ? 'ok' : 'failed',
      detail: appId ? `${appId}/${topicId}` : 'ping',
    });
    const statusCode = out.status || (out.ok ? 200 : 500);
    return res.status(statusCode).json(out);
  });

  admin.put('/hermes/wa/rkh-personal', (req, res) => {
    const out = waRoutes.updateRkhPersonal(req.body || {});
    if (out.error) return res.status(400).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_rkh_personal_update',
      target: out.rkhPersonal.mode,
      status: out.rkhPersonal.mode === 'live' ? 'watch' : 'ok',
      detail: `prev=${out.prevMode} override=${out.rkhPersonal.overridePhone || '-'} areas=${out.rkhPersonal.areas.join(',') || 'ALL'}`,
    });
    if (out.rkhPersonal.mode === 'live' || out.prevMode === 'live') {
      notify.notifySecurity('RKH Personal WA mode changed', [
        `Actor: ${req.session.username}`,
        `Transition: ${out.prevMode} -> ${out.rkhPersonal.mode}`,
        `Areas: ${out.rkhPersonal.areas.join(', ') || 'ALL'}`,
      ]);
    }
    return res.json(out);
  });

  admin.post('/hermes/wa/rkh-personal/preview', waTestLimiter.middleware((req) => auth.getClientIp(req)), async (_req, res) => {
    const out = await waRoutes.previewRkhPersonalDryRun();
    return res.status(out.ok ? 200 : 500).json(out);
  });

  admin.post('/hermes/wa/apps', (req, res) => {
    const out = waRoutes.addApp(req.body || {});
    if (out.error) return res.status(400).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_app_add',
      target: out.app.id,
      status: 'ok',
      detail: `${out.app.name} (${out.app.command} inside ${out.app.workdir})`,
    });
    notify.notifySecurity('Custom WhatsApp app source added', [
      `Actor: ${req.session.username}`,
      `App: ${out.app.id} (${out.app.name})`,
      `Workdir: ${out.app.workdir}`,
    ]);
    return res.status(201).json(out);
  });

  admin.put('/hermes/wa/apps/:id', (req, res) => {
    const out = waRoutes.updateApp(req.params.id, req.body || {});
    if (out.notFound) return res.status(404).json({ error: out.error });
    if (out.error) return res.status(400).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_app_update',
      target: out.app.id,
      status: 'ok',
      detail: `${out.app.name} workdir=${out.app.workdir || '-'}`,
    });
    if (!out.app.builtin) {
      notify.notifySecurity('Custom WhatsApp app source updated', [
        `Actor: ${req.session.username}`,
        `App: ${out.app.id} (${out.app.name})`,
        `Workdir: ${out.app.workdir}`,
      ]);
    }
    return res.json(out);
  });

  admin.delete('/hermes/wa/apps/:id', async (req, res) => {
    const out = await waRoutes.deleteApp(req.params.id);
    if (out.notFound) return res.status(404).json({ error: out.error });
    if (out.error) return res.status(400).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_app_delete',
      target: req.params.id,
      status: out.sync?.ok === false ? 'watch' : 'ok',
      detail: out.removed.name,
    });
    notify.notifySecurity('Custom WhatsApp app source deleted', [
      `Actor: ${req.session.username}`,
      `App: ${req.params.id}`,
    ]);
    return res.json(out);
  });

  admin.post('/hermes/wa/schedules', async (req, res) => {
    const out = await waRoutes.addSchedule(req.body || {});
    if (out.error) return res.status(400).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_schedule_add',
      target: out.schedule.id,
      status: out.sync?.ok === false ? 'watch' : 'ok',
      detail: `${out.schedule.label} (${out.schedule.days} @ ${out.schedule.times.join(',')})`,
    });
    return res.status(201).json(out);
  });

  admin.put('/hermes/wa/schedules/:id', async (req, res) => {
    const out = await waRoutes.updateSchedule(req.params.id, req.body || {});
    if (out.notFound) return res.status(404).json({ error: out.error });
    if (out.error) return res.status(400).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_schedule_update',
      target: out.schedule.id,
      status: out.sync?.ok === false ? 'watch' : 'ok',
      detail: `${out.schedule.label} (${out.schedule.days} @ ${out.schedule.times.join(',')})`,
    });
    return res.json(out);
  });

  admin.post('/hermes/wa/schedules/:id/toggle', async (req, res) => {
    const out = await waRoutes.toggleSchedule(req.params.id);
    if (out.notFound) return res.status(404).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: out.schedule.enabled ? 'hermes.wa_schedule_resume' : 'hermes.wa_schedule_pause',
      target: out.schedule.id,
      status: out.sync?.ok === false ? 'watch' : 'ok',
      detail: out.schedule.label,
    });
    return res.json(out);
  });

  admin.delete('/hermes/wa/schedules/:id', async (req, res) => {
    const out = await waRoutes.deleteSchedule(req.params.id);
    if (out.notFound) return res.status(404).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_schedule_delete',
      target: req.params.id,
      status: out.sync?.ok === false ? 'watch' : 'ok',
      detail: out.removed.label,
    });
    return res.json(out);
  });

  admin.post('/hermes/wa/schedules/:id/run', waTestLimiter.middleware((req) => auth.getClientIp(req)), async (req, res) => {
    const out = await waRoutes.runScheduleNow(req.params.id);
    if (out.notFound) return res.status(404).json({ error: out.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_schedule_run',
      target: req.params.id,
      status: out.ok ? 'ok' : 'failed',
      detail: out.ok ? 'manual run ok' : (out.error || 'failed').slice(0, 160),
    });
    return res.status(out.status || (out.ok ? 200 : 500)).json(out);
  });

  admin.post('/hermes/wa/legacy-crons/pause', async (req, res) => {
    const out = await waRoutes.pauseLegacyCrons();
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'hermes.wa_legacy_crons_pause',
      target: 'crontab',
      status: out.ok ? 'ok' : 'failed',
      detail: out.ok ? `paused=${out.paused}` : (out.error || 'failed'),
    });
    return res.status(out.ok ? 200 : 500).json(out);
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

  admin.get('/hermes/logs/stream', (req, res) => {
    const cfg = store.readConfig();
    const home = getHermesHome();
    const logs = hermesSvc.listHermesLogs(home, cfg.hermes.logPath || envRef.HERMES_LOG_PATH || '');
    if (!logs.length) return res.status(404).json({ error: 'No Hermes log files found.' });
    const wanted = String(req.query.file || '').trim();
    const selected = logs.find((f) => f.id === wanted || f.path === wanted) || logs[0];
    return streamFileTail([{ label: selected.label, path: selected.path }], req, res, { initialLines: 200, pollMs: 1000 });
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
    const revealSecrets = req.query.reveal === '1' || req.query.reveal === 'true';
    const result = configs.readConfigFile(req.params.id, {
      store,
      config: cfg,
      hermesHome: getHermesHome(),
      allowedRoots: getAllowedRoots(),
    }, { revealSecrets });
    if (!result.ok) return res.status(result.status).json({ error: result.error });
    if (revealSecrets && result.meta.kind === 'env') {
      store.writeAudit({
        actor: req.session.username,
        ip: auth.getClientIp(req),
        action: 'config.reveal_secrets',
        target: req.params.id,
        status: 'ok',
        detail: result.meta.label,
      });
    }
    return res.json(result);
  });

  admin.post('/configs/:id/diff', (req, res) => {
    const cfg = store.readConfig();
    const draft = req.body?.content;
    if (typeof draft !== 'string') return res.status(400).json({ error: 'Content must be a string.' });
    const revealSecrets = Boolean(req.body?.revealSecrets);
    const current = configs.readConfigFile(req.params.id, {
      store,
      config: cfg,
      hermesHome: getHermesHome(),
      allowedRoots: getAllowedRoots(),
    }, { revealSecrets });
    if (!current.ok) return res.status(current.status).json({ error: current.error });
    const comparableDraft = current.meta.kind === 'env' && !revealSecrets
      ? configs.redactEnvContent(draft)
      : draft;
    const diff = configs.computeLineDiff(current.content || '', comparableDraft);
    return res.json({ ok: true, label: current.meta.label, exists: current.exists, ...diff });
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

  // ── Ops Tab (Cron Jobs, Storage Cleanup, Command Presets) ────────────────
  admin.get('/ops/cron', async (req, res) => {
    const cron = await readCronFn();
    res.json(cron);
  });

  admin.post('/ops/cron', async (req, res) => {
    const schedule = String(req.body?.schedule || '').trim();
    const command = String(req.body?.command || '').trim();
    if (!ops.validateCronSchedule(schedule)) {
      return res.status(400).json({ error: 'Invalid cron schedule (use 5 fields or @hourly/@daily/@weekly/@reboot).' });
    }
    if (!command || command.includes('\n') || command.includes('\r')) {
      return res.status(400).json({ error: 'Command must be a non-empty single line.' });
    }
    const cron = await readCronFn();
    if (!cron.available) return res.status(500).json({ error: cron.error || 'crontab unavailable.' });
    const nextRaw = `${cron.raw ? `${cron.raw.trimEnd()}\n` : ''}${schedule} ${command}\n`;
    const wr = await writeCronFn(nextRaw, store, cron.raw);
    if (!wr.ok) return res.status(500).json({ error: wr.error });
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'ops.cron_add', target: schedule, status: 'ok', detail: command });
    return res.status(201).json(await readCronFn());
  });

  admin.post('/ops/cron/:index/toggle', async (req, res) => {
    const idx = parseInt(req.params.index, 10);
    const cron = await readCronFn();
    if (!cron.available) return res.status(500).json({ error: cron.error || 'crontab unavailable.' });
    const lines = cron.raw.split(/\r?\n/);
    if (lines.length && lines[lines.length - 1] === '') lines.pop();
    const entry = cron.entries.find((e) => e.index === idx);
    if (!entry || (entry.type !== 'job' && entry.type !== 'paused')) {
      return res.status(404).json({ error: 'Cron job line not found.' });
    }
    lines[idx] = entry.type === 'job'
      ? `# [paused] ${entry.schedule} ${entry.command}`
      : `${entry.schedule} ${entry.command}`;
    const wr = await writeCronFn(`${lines.join('\n')}\n`, store, cron.raw);
    if (!wr.ok) return res.status(500).json({ error: wr.error });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: entry.type === 'job' ? 'ops.cron_pause' : 'ops.cron_resume',
      target: entry.schedule,
      status: 'ok',
      detail: entry.command,
    });
    return res.json(await readCronFn());
  });

  admin.delete('/ops/cron/:index', async (req, res) => {
    const idx = parseInt(req.params.index, 10);
    const cron = await readCronFn();
    if (!cron.available) return res.status(500).json({ error: cron.error || 'crontab unavailable.' });
    const lines = cron.raw.split(/\r?\n/);
    if (lines.length && lines[lines.length - 1] === '') lines.pop();
    const entry = cron.entries.find((e) => e.index === idx);
    if (!entry || (entry.type !== 'job' && entry.type !== 'paused')) {
      return res.status(404).json({ error: 'Cron job line not found.' });
    }
    lines.splice(idx, 1);
    const wr = await writeCronFn(lines.length ? `${lines.join('\n')}\n` : '', store, cron.raw);
    if (!wr.ok) return res.status(500).json({ error: wr.error });
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'ops.cron_delete', target: entry.schedule, status: 'ok', detail: entry.command });
    return res.json(await readCronFn());
  });

  admin.post('/ops/cron/:index/run', async (req, res) => {
    const idx = parseInt(req.params.index, 10);
    const cron = await readCronFn();
    if (!cron.available) return res.status(500).json({ error: cron.error || 'crontab unavailable.' });
    const entry = cron.entries.find((e) => e.index === idx);
    if (!entry || (entry.type !== 'job' && entry.type !== 'paused')) {
      return res.status(404).json({ error: 'Cron job line not found.' });
    }
    const out = ops.runCronJob(entry, { store, deployManager, actor: req.session.username, ip: auth.getClientIp(req) });
    return res.status(202).json(out);
  });

  admin.get('/ops/storage', async (req, res) => {
    const out = await ops.getStorageBreakdown({ store, hermesHome: getHermesHome() });
    res.json(out);
  });

  admin.post('/ops/cleanup/:action', async (req, res) => {
    const action = req.params.action;
    if (!['pm2-flush', 'hermes-trim', 'prune-data'].includes(action)) {
      return res.status(400).json({ error: `Invalid cleanup action: ${action}` });
    }
    const result = await ops.runSafeCleanup(action, {
      store,
      hermesHome: getHermesHome(),
      pm2: pm2Svc,
      minBytes: options.hermesTrimMinBytes,
    });
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: `ops.cleanup_${action}`,
      target: action,
      status: result.ok ? 'ok' : 'failed',
      detail: result.error || `reclaimed=${result.reclaimedBytes || 0}B`,
    });
    return res.status(result.ok ? 200 : 500).json(result);
  });

  admin.get('/ops/presets', (req, res) => {
    res.json({ presets: store.readConfig().commandPresets });
  });

  admin.post('/ops/presets', (req, res) => {
    const label = String(req.body?.label || '').trim().slice(0, 80);
    const command = String(req.body?.command || '').trim().slice(0, 600);
    const description = String(req.body?.description || '').trim().slice(0, 200);
    if (!label || !command) return res.status(400).json({ error: 'Label and command are required.' });
    const cfg = store.readConfig();
    const id = slugifyAppId(label);
    if (cfg.commandPresets.some((p) => p.id === id)) {
      return res.status(409).json({ error: `Preset "${id}" already exists.` });
    }
    const preset = { id, label, command, description };
    cfg.commandPresets.push(preset);
    store.writeConfig(cfg);
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'ops.preset_add', target: label, status: 'ok', detail: command });
    return res.status(201).json({ preset, presets: cfg.commandPresets });
  });

  admin.delete('/ops/presets/:id', (req, res) => {
    const cfg = store.readConfig();
    const idx = cfg.commandPresets.findIndex((p) => p.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Preset not found.' });
    const [removed] = cfg.commandPresets.splice(idx, 1);
    store.writeConfig(cfg);
    store.writeAudit({ actor: req.session.username, ip: auth.getClientIp(req), action: 'ops.preset_delete', target: removed.label, status: 'ok' });
    return res.json({ ok: true, presets: cfg.commandPresets });
  });

  admin.post('/ops/presets/:id/run', (req, res) => {
    const cfg = store.readConfig();
    const preset = cfg.commandPresets.find((p) => p.id === req.params.id);
    if (!preset) return res.status(404).json({ error: 'Preset not found.' });
    const out = ops.runPresetJob(preset, { store, deployManager, actor: req.session.username, ip: auth.getClientIp(req) });
    return res.status(202).json(out);
  });

  // ── Watchdog Status, Snooze & Manual SSL Check ───────────────────────────
  admin.get('/watchdog', (req, res) => {
    res.json(watchdog.getStatus());
  });

  admin.post('/watchdog/snooze', (req, res) => {
    const minutes = Math.max(0, Math.min(1440, Math.round(Number(req.body?.minutes) || 0)));
    const until = minutes > 0 ? watchdog.snooze(minutes) : watchdog.clearSnooze();
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'watchdog.snooze',
      target: minutes > 0 ? `${minutes}m` : 'resume',
      status: 'ok',
      detail: until > 0 ? `Muted until ${new Date(until).toISOString()}` : 'Alerts resumed',
    });
    return res.json({ ok: true, status: watchdog.getStatus() });
  });

  admin.post('/watchdog/check-ssl', async (req, res) => {
    const out = await watchdog.evaluateSsl();
    res.json({ ...out, status: watchdog.getStatus() });
  });

  // ── Security Center (Posture, TOTP 2FA, Sessions, Password) ──────────────
  admin.get('/security', (req, res) => {
    const cfg = store.readConfig();
    const tState = cfg.security?.totp || {};
    const auditRecent = store.readNdjson('audit.ndjson', { limit: 200 }).reverse();
    const securityEvents = auditRecent.filter((a) => (
      String(a.action || '').startsWith('security.')
      || String(a.action || '').startsWith('auth.')
      || a.action === 'bot.unauthorized'
      || a.action === 'webhook.reject'
      || a.action === 'webhook.replay'
      || a.action === 'config.reveal_secrets'
      || a.action === 'app.webhook_secret_reveal'
    )).slice(0, 30);

    res.json({
      posture: evaluateSecurityPosture({ req, auth, store, envRef, bot, envFilePath: envPath }),
      totp: {
        enabled: Boolean(tState.enabled),
        enabledAt: tState.enabledAt || null,
        recoveryRemaining: Array.isArray(tState.recoveryHashes) ? tState.recoveryHashes.length : 0,
      },
      sessions: auth.listSessions(req.session.id),
      ipAllowlist: {
        configured: Boolean(String(envRef.ADMIN_ALLOWED_IPS || '').trim()),
        rulesCount: parseAllowedIps(String(envRef.ADMIN_ALLOWED_IPS || '')).length,
      },
      idleTimeoutMin: cfg.security?.idleTimeoutMin ?? 480,
      bot: bot.getStatus(),
      watchdog: watchdog.getStatus(),
      securityEvents,
    });
  });

  admin.post('/security/totp/setup', (req, res) => {
    const current = getTotpState();
    if (current.enabled) {
      return res.status(409).json({ error: 'TOTP 2FA is already enabled. Disable it first to re-enroll.' });
    }
    const secret = totp.generateSecret(20);
    const account = auth.getAdminUsername();
    const otpauthUri = totp.buildOtpAuthUri({ issuer: 'Server Monitor', account, secret });
    const qrSvg = renderQrSvg(otpauthUri, { size: 180, quietZone: 4 });
    pendingTotpSetups.set(req.session.id, { secret, expiresAt: Date.now() + 10 * 60 * 1000 });
    return res.json({ secret, otpauthUri, qrSvg, expiresInSec: 600 });
  });

  admin.post('/security/totp/confirm', (req, res) => {
    const pending = pendingTotpSetups.get(req.session.id);
    if (!pending || Date.now() >= pending.expiresAt) {
      pendingTotpSetups.delete(req.session.id);
      return res.status(400).json({ error: 'TOTP setup expired. Generate a new QR code and try again.' });
    }
    const code = String(req.body?.code || '').trim();
    const check = totp.verifyTotp(pending.secret, code);
    if (!check.valid) {
      return res.status(400).json({ error: 'Invalid 6-digit code. Check your device clock and try again.' });
    }
    const keyMaterial = auth.getSessionSecret();
    const secretEnc = encryptSecret(pending.secret, keyMaterial);
    const { codes, hashes } = totp.generateRecoveryCodes(8, keyMaterial);
    const cfg = store.readConfig();
    cfg.security.totp = {
      enabled: true,
      secretEnc,
      recoveryHashes: hashes,
      enabledAt: Date.now(),
      lastUsedStep: check.step,
    };
    store.writeConfig(cfg);
    pendingTotpSetups.delete(req.session.id);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'security.totp_enable',
      target: 'totp',
      status: 'ok',
      detail: 'TOTP 2FA enabled (8 recovery codes generated)',
    });
    notify.notifySecurity('TOTP 2FA enabled', [`Actor: ${req.session.username}`, `IP: ${auth.getClientIp(req)}`]).catch(() => {});
    return res.json({ ok: true, recoveryCodes: codes });
  });

  admin.post('/security/totp/disable', async (req, res) => {
    const password = String(req.body?.password || '');
    const code = String(req.body?.code || '');
    const passOk = await auth.verifyCredentialsAsync(req.session.username, password);
    if (!passOk) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
    const tState = getTotpState();
    if (!tState.enabled) {
      return res.json({ ok: true, alreadyDisabled: true });
    }
    const verified = verifyTotpOrRecovery(code, code);
    if (!verified.valid) {
      return res.status(401).json({ error: verified.error || 'Valid 2FA or recovery code required.' });
    }
    const cfg = store.readConfig();
    cfg.security.totp = { enabled: false, secretEnc: '', recoveryHashes: [], enabledAt: null, lastUsedStep: null };
    store.writeConfig(cfg);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'security.totp_disable',
      target: 'totp',
      status: 'ok',
      detail: 'TOTP 2FA disabled',
    });
    notify.notifySecurity('TOTP 2FA disabled', [`Actor: ${req.session.username}`, `IP: ${auth.getClientIp(req)}`]).catch(() => {});
    return res.json({ ok: true });
  });

  admin.post('/security/password', async (req, res) => {
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');
    const code = String(req.body?.code || '');
    if (newPassword.length < 10) {
      return res.status(400).json({ error: 'New password must be at least 10 characters long.' });
    }
    const passOk = await auth.verifyCredentialsAsync(req.session.username, currentPassword);
    if (!passOk) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
    if (getTotpState().enabled) {
      const verified = verifyTotpOrRecovery(code, code);
      if (!verified.valid) {
        return res.status(401).json({ error: verified.error || '2FA code required to change password.' });
      }
    }
    const nextHash = hashPassword(newPassword);
    try {
      upsertEnvVars(envPath, { ADMIN_PASSWORD_HASH: nextHash });
      envRef.ADMIN_PASSWORD_HASH = nextHash;
    } catch (err) {
      return res.status(500).json({ error: `Could not update .env: ${err.message}` });
    }
    const revoked = auth.revokeOtherSessions(req.session.id);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'security.password_change',
      target: 'admin',
      status: 'ok',
      detail: `Password changed (${revoked} other session(s) revoked)`,
    });
    notify.notifySecurity('Admin password changed', [
      `Actor: ${req.session.username}`,
      `IP: ${auth.getClientIp(req)}`,
      `Other sessions revoked: ${revoked}`,
    ]).catch(() => {});
    return res.json({ ok: true, revokedSessions: revoked });
  });

  admin.delete('/security/sessions/:idPrefix', (req, res) => {
    const prefix = String(req.params.idPrefix || '').trim();
    const ok = auth.revokeSessionByPrefix(prefix);
    if (!ok) return res.status(404).json({ error: 'Session not found.' });
    const isSelf = req.session.id.startsWith(prefix.toLowerCase());
    if (isSelf) auth.clearSessionCookie(req, res);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'security.session_revoke',
      target: prefix,
      status: 'ok',
      detail: isSelf ? 'Revoked current session' : 'Revoked device session',
    });
    return res.json({ ok: true, isSelf, sessions: isSelf ? [] : auth.listSessions(req.session.id) });
  });

  admin.post('/security/sessions/revoke-others', (req, res) => {
    const removed = auth.revokeOtherSessions(req.session.id);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'security.sessions_revoke_others',
      target: 'sessions',
      status: 'ok',
      detail: `Revoked ${removed} other session(s)`,
    });
    return res.json({ ok: true, removed, sessions: auth.listSessions(req.session.id) });
  });

  // ── Interactive Telegram Bot Control ─────────────────────────────────────
  admin.get('/bot', (req, res) => {
    res.json(bot.getStatus());
  });

  admin.put('/bot', async (req, res) => {
    const cfg = store.readConfig();
    const body = req.body || {};
    if (body.mode && ['polling', 'webhook', 'off'].includes(body.mode)) cfg.bot.mode = body.mode;
    if (typeof body.enabled === 'boolean') cfg.bot.enabled = body.enabled;
    if (typeof body.allowMutations === 'boolean') cfg.bot.allowMutations = body.allowMutations;
    if (typeof body.alertUnauthorized === 'boolean') cfg.bot.alertUnauthorized = body.alertUnauthorized;
    if (cfg.bot.mode === 'webhook' && !cfg.bot.webhookSecret) {
      cfg.bot.webhookSecret = crypto.randomBytes(32).toString('hex');
    }
    store.writeConfig(cfg);
    if (!options.disableBotAutoRestart) {
      await bot.restart();
    }
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'bot.config_update',
      target: 'telegram-bot',
      status: 'ok',
      detail: `mode=${cfg.bot.mode}, enabled=${cfg.bot.enabled}, mutations=${cfg.bot.allowMutations}`,
    });
    return res.json(bot.getStatus());
  });

  admin.post('/bot/restart', async (req, res) => {
    const out = await bot.restart();
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'bot.restart',
      target: 'telegram-bot',
      status: out.ok ? 'ok' : 'failed',
      detail: `state=${out.state}`,
    });
    return res.json({ ...out, bot: bot.getStatus() });
  });

  admin.post('/bot/webhook/rotate', (req, res) => {
    const cfg = store.readConfig();
    const secret = crypto.randomBytes(32).toString('hex');
    cfg.bot.webhookSecret = secret;
    store.writeConfig(cfg);
    store.writeAudit({
      actor: req.session.username,
      ip: auth.getClientIp(req),
      action: 'bot.webhook_rotate',
      target: 'telegram-bot',
      status: 'ok',
    });
    return res.json({ ok: true, webhookSecret: secret, webhookPath: '/api/webhooks/telegram' });
  });

  // Audit & Settings (with filtering)
  admin.get('/audit', (req, res) => {
    const limit = Math.max(10, Math.min(500, Number(req.query.limit) || 100));
    const q = String(req.query.q || '').trim().toLowerCase();
    const statusFilter = String(req.query.status || '').trim().toLowerCase();
    const actionFilter = String(req.query.action || '').trim().toLowerCase();
    let entries = store.readNdjson('audit.ndjson', { limit: Math.max(limit, 500) }).reverse();
    if (statusFilter) entries = entries.filter((e) => String(e.status || '').toLowerCase() === statusFilter);
    if (actionFilter) entries = entries.filter((e) => String(e.action || '').toLowerCase().includes(actionFilter));
    if (q) {
      entries = entries.filter((e) => (
        `${e.action} ${e.target} ${e.actor} ${e.detail} ${e.ip}`.toLowerCase().includes(q)
      ));
    }
    res.json({ entries: entries.slice(0, limit) });
  });

  admin.get('/settings', (req, res) => {
    const cfg = store.readConfig();
    res.json({
      thresholds: cfg.thresholds,
      hermes: cfg.hermes,
      caddy: cfg.caddy,
      extraConfigs: cfg.extraConfigs,
      notifications: cfg.notifications,
      watchdog: cfg.watchdog,
      security: { idleTimeoutMin: cfg.security?.idleTimeoutMin ?? 480 },
      telegram: notify.getStatus(),
      bot: bot.getStatus(),
      allowedRoots: getAllowedRoots(),
      defaults: { thresholds: DEFAULT_THRESHOLDS, watchdog: DEFAULT_WATCHDOG, presets: DEFAULT_PRESETS },
    });
  });

  admin.put('/settings', (req, res) => {
    const current = store.readConfig();
    const body = req.body || {};
    const roots = getAllowedRoots();

    if (body.thresholds && typeof body.thresholds === 'object') {
      for (const k of ['cpu', 'ram', 'swap', 'disk']) {
        if (body.thresholds[k]) {
          current.thresholds[k] = clampThresholdPair(body.thresholds[k], current.thresholds[k]);
        }
      }
    }
    if (body.hermes && typeof body.hermes === 'object') {
      const nextBin = String(body.hermes.bin ?? current.hermes.bin).trim();
      const nextHome = String(body.hermes.home ?? current.hermes.home).trim();
      const nextLog = String(body.hermes.logPath ?? current.hermes.logPath).trim();
      if (nextBin && UNSAFE_BIN_RE.test(nextBin)) {
        return res.status(400).json({ error: 'HERMES_BIN contains unsafe characters.' });
      }
      if (nextHome && !configs.isPathWithinRoots(nextHome, roots)) {
        return res.status(400).json({ error: `HERMES_HOME "${nextHome}" is outside CONFIG_ALLOWED_ROOTS.` });
      }
      if (nextLog && !configs.isPathWithinRoots(nextLog, roots)) {
        return res.status(400).json({ error: `HERMES_LOG_PATH "${nextLog}" is outside CONFIG_ALLOWED_ROOTS.` });
      }
      current.hermes = { bin: nextBin, home: nextHome, logPath: nextLog };
    }
    if (body.caddy && typeof body.caddy === 'object') {
      const nextBin = String(body.caddy.bin ?? current.caddy.bin).trim();
      const nextFile = String(body.caddy.caddyfilePath ?? current.caddy.caddyfilePath).trim() || '/etc/caddy/Caddyfile';
      if (nextBin && UNSAFE_BIN_RE.test(nextBin)) {
        return res.status(400).json({ error: 'CADDY_BIN contains unsafe characters.' });
      }
      if (!configs.isPathWithinRoots(nextFile, roots)) {
        return res.status(400).json({ error: `Caddyfile path "${nextFile}" is outside CONFIG_ALLOWED_ROOTS.` });
      }
      current.caddy = {
        bin: nextBin,
        caddyfilePath: nextFile,
        useSudo: typeof body.caddy.useSudo === 'boolean' ? body.caddy.useSudo : current.caddy.useSudo,
      };
    }
    if (body.watchdog && typeof body.watchdog === 'object') {
      current.watchdog = { ...current.watchdog, ...body.watchdog };
    }
    if (body.security && typeof body.security === 'object') {
      if (body.security.idleTimeoutMin !== undefined) {
        current.security.idleTimeoutMin = Number(body.security.idleTimeoutMin);
      }
    }
    if (Array.isArray(body.extraConfigs)) {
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
      watchdog: saved.watchdog,
      security: { idleTimeoutMin: saved.security?.idleTimeoutMin ?? 480 },
      telegram: notify.getStatus(),
      bot: bot.getStatus(),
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

  return { app, metrics, store, auth, deployManager, notify, watchdog, bot };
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
  const { app, metrics, watchdog, bot } = createApp();
  metrics.sample();
  metrics.pruneHistory();
  setInterval(() => {
    metrics.sample();
    watchdog.evaluateMetricsAndGateway(metrics.payload());
  }, SAMPLE_MS);
  setInterval(() => {
    watchdog.evaluatePm2().catch(() => {});
  }, 30 * 1000).unref();
  setInterval(() => {
    watchdog.evaluateSsl().catch(() => {});
  }, 6 * 60 * 60 * 1000).unref();
  setTimeout(() => {
    watchdog.evaluateSsl().catch(() => {});
  }, 30 * 1000).unref();
  setInterval(() => metrics.pruneHistory(), 60 * 60 * 1000).unref();
  bot.start().catch(() => {});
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
