'use strict';

const crypto = require('crypto');
const { escapeHtml, maskChatId } = require('./notify');
const { createRateLimiter, redactSecrets } = require('./security');
const { safeEqualStrings } = require('./auth');
const opsDefault = require('./ops');

const NUMERIC_ID_RE = /^-?\d+$/;
const CONFIRM_TTL_MS = 60 * 1000;
const CONFIRM_MAX_ENTRIES = 100;

const BOT_COMMANDS = [
  { command: 'menu', description: 'Open quick control menu' },
  { command: 'status', description: 'Server health & metrics snapshot' },
  { command: 'apps', description: 'Managed apps & actions' },
  { command: 'hermes', description: 'Hermes gateway status & control' },
  { command: 'logs', description: 'Tail Hermes or PM2 logs' },
  { command: 'net', description: 'Caddy routes & SSL expiry' },
  { command: 'watchdog', description: 'Alerts, snooze & SSL check' },
  { command: 'ops', description: 'Storage & safe cleanup' },
  { command: 'security', description: 'Sessions, 2FA & lock controls' },
  { command: 'help', description: 'List available commands' },
];

function progressBar(pct, width = 8) {
  const safe = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  const filled = Math.round((safe / 100) * width);
  return `[${'█'.repeat(filled)}${'░'.repeat(width - filled)}] ${safe}%`;
}

function fmtBytes(n) {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const v = n / 1024 ** i;
  return `${v >= 10 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

function fmtDur(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

function createBot({
  store,
  envRef = process.env,
  metrics,
  pm2,
  hermes,
  caddy,
  prober,
  deployManager,
  watchdog,
  auth,
  notify,
  ops = opsDefault,
}) {
  const cmdLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 15, maxKeys: 200 });
  const unauthAlertLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 3, maxKeys: 200 });
  const pendingConfirms = new Map();
  const recentCommands = [];

  let state = 'stopped'; // stopped | polling | webhook | conflict | error | disabled
  let running = false;
  let pollAbort = null;
  let pollTimer = null;
  let lastPollAt = null;
  let lastError = null;
  let commandsHandled = 0;
  let commandsRegistered = false;
  let backoffMs = 2000;

  function recordCommand({ userId, chatId, command, status = 'ok', detail = '' }) {
    recentCommands.unshift({
      ts: Date.now(),
      userId: maskChatId(userId),
      chatId: maskChatId(chatId),
      command: String(command || '').slice(0, 64),
      status,
      detail: redactSecrets(detail).slice(0, 120),
    });
    if (recentCommands.length > 25) recentCommands.length = 25;
  }

  function getAllowedIds() {
    const ids = new Set();
    const primary = String(envRef.TELEGRAM_CHAT_ID || '').trim();
    if (NUMERIC_ID_RE.test(primary)) ids.add(primary);
    const extra = String(envRef.TELEGRAM_ALLOWED_USER_IDS || '').trim();
    if (extra) {
      for (const tok of extra.split(',')) {
        const clean = tok.trim();
        if (NUMERIC_ID_RE.test(clean)) ids.add(clean);
      }
    }
    return ids;
  }

  function isAuthorized(chatId, fromId) {
    const allowed = getAllowedIds();
    if (allowed.size === 0) return false;
    const c = String(chatId ?? '').trim();
    const f = String(fromId ?? '').trim();
    if (!NUMERIC_ID_RE.test(c) || !NUMERIC_ID_RE.test(f)) return false;
    return allowed.has(c) && allowed.has(f);
  }

  function getConfig() {
    const cfg = store.readConfig();
    return cfg.bot || { mode: 'polling', enabled: true, webhookSecret: '', allowMutations: true, alertUnauthorized: true, lastUpdateId: 0 };
  }

  function getStatus() {
    const creds = notify.getCredentials();
    const botCfg = getConfig();
    const allowed = getAllowedIds();
    const sec = botCfg.webhookSecret || '';
    return {
      configured: creds.configured,
      enabled: Boolean(botCfg.enabled),
      mode: botCfg.mode || 'polling',
      state: !creds.configured ? 'unconfigured' : (!botCfg.enabled || botCfg.mode === 'off' ? 'disabled' : state),
      allowedCount: allowed.size,
      allowMutations: botCfg.allowMutations !== false,
      alertUnauthorized: botCfg.alertUnauthorized !== false,
      lastPollAt,
      lastError,
      commandsHandled,
      recentCommands: recentCommands.slice(0, 20),
      webhookSecretMasked: sec ? `${sec.slice(0, 4)}…${sec.slice(-4)}` : '',
      hasWebhookSecret: Boolean(sec),
      webhookPath: '/api/webhooks/telegram',
    };
  }

  function verifyWebhookSecret(headerValue) {
    const secret = getConfig().webhookSecret;
    if (!secret || typeof headerValue !== 'string' || !headerValue) return false;
    return safeEqualStrings(headerValue.trim(), secret);
  }

  function createConfirm({ chatId, userId, action, params = {}, label }, nowMs = Date.now()) {
    for (const [k, v] of pendingConfirms.entries()) {
      if (nowMs >= v.expiresAt) pendingConfirms.delete(k);
    }
    while (pendingConfirms.size >= CONFIRM_MAX_ENTRIES) {
      const oldest = pendingConfirms.keys().next().value;
      if (oldest === undefined) break;
      pendingConfirms.delete(oldest);
    }
    const nonce = crypto.randomBytes(8).toString('hex');
    pendingConfirms.set(nonce, {
      chatId: String(chatId),
      userId: String(userId),
      action,
      params,
      label,
      expiresAt: nowMs + CONFIRM_TTL_MS,
    });
    return nonce;
  }

  function takeConfirm(nonce, chatId, userId, nowMs = Date.now()) {
    const entry = pendingConfirms.get(nonce);
    if (!entry) return { ok: false, error: 'Confirmation expired or already used.' };
    if (nowMs >= entry.expiresAt) {
      pendingConfirms.delete(nonce);
      return { ok: false, error: 'Confirmation expired (60s limit).' };
    }
    if (entry.chatId !== String(chatId) || entry.userId !== String(userId)) {
      return { ok: false, error: 'Confirmation belongs to another operator.' };
    }
    pendingConfirms.delete(nonce);
    return { ok: true, entry };
  }

  function buildMainMenu() {
    const text = [
      '<b>SERVER MONITOR — GATE BOARD</b>',
      'Select a panel or send a command (/status, /apps, /hermes, /logs, /net, /watchdog, /ops, /security).',
    ].join('\n');
    const replyMarkup = {
      inline_keyboard: [
        [
          { text: 'Status', callback_data: 'bot:view:status' },
          { text: 'Apps', callback_data: 'bot:view:apps' },
        ],
        [
          { text: 'Hermes', callback_data: 'bot:view:hermes' },
          { text: 'Net & SSL', callback_data: 'bot:view:net' },
        ],
        [
          { text: 'Watchdog', callback_data: 'bot:view:watchdog' },
          { text: 'Ops', callback_data: 'bot:view:ops' },
        ],
        [
          { text: 'Security', callback_data: 'bot:view:security' },
          { text: 'Help', callback_data: 'bot:view:help' },
        ],
      ],
    };
    return { text, replyMarkup };
  }

  async function buildStatusView() {
    const snap = metrics.payload();
    const gw = snap.gateway || {};
    const wd = watchdog.getStatus();
    let pm2Summary = 'unavailable';
    if (pm2 && typeof pm2.listProcesses === 'function') {
      try {
        const listing = await pm2.listProcesses({ bin: envRef.PM2_BIN || '' });
        if (listing.available) {
          const online = listing.processes.filter((p) => p.status === 'online').length;
          pm2Summary = `${online}/${listing.processes.length} online`;
        }
      } catch { /* ignore */ }
    }
    const alertsCount = wd.activeAlerts.length;
    const verdict = gw.state === 'stopped' ? 'HIGH — Gateway stopped'
      : (alertsCount > 0 ? `ALERT — ${alertsCount} active watchdog alert(s)` : 'OK — Operational');
    const loadStr = Array.isArray(snap.host?.loadavg) ? snap.host.loadavg.map((n) => n.toFixed(2)).join(' / ') : 'n/a';
    const lines = [
      `<b>STATUS: ${escapeHtml(verdict)}</b>`,
      `<pre>CPU   ${progressBar(snap.cpu?.value)}`,
      `RAM   ${progressBar(snap.ram?.percent)} (${fmtBytes(snap.ram?.used)}/${fmtBytes(snap.ram?.total)})`,
      `SWAP  ${progressBar(snap.swap?.percent)}`,
      `DISK  ${progressBar(snap.disk?.percent)} (${fmtBytes(snap.disk?.used)}/${fmtBytes(snap.disk?.total)})</pre>`,
      `Host: <code>${escapeHtml(snap.host?.hostname || 'VPS')}</code> · Up ${fmtDur(snap.uptime?.seconds)} · Load ${escapeHtml(loadStr)}`,
      `Hermes: <b>${escapeHtml(String(gw.state || 'unknown').toUpperCase())}</b>${gw.pid ? ` (pid ${gw.pid})` : ''} · TG: ${escapeHtml(gw.telegram || 'none')} · WA: ${escapeHtml(gw.whatsapp || 'none')}`,
      `PM2: ${escapeHtml(pm2Summary)} · Alerts: ${alertsCount}${wd.snoozed ? ' (SNOOZED)' : ''}`,
    ];
    return {
      text: lines.join('\n'),
      replyMarkup: {
        inline_keyboard: [
          [
            { text: 'Refresh', callback_data: 'bot:view:status' },
            { text: 'Apps', callback_data: 'bot:view:apps' },
            { text: 'Hermes', callback_data: 'bot:view:hermes' },
          ],
          [
            { text: 'Security', callback_data: 'bot:view:security' },
            { text: 'Menu', callback_data: 'bot:view:menu' },
          ],
        ],
      },
    };
  }

  async function buildAppsView() {
    const cfg = store.readConfig();
    const apps = cfg.apps || [];
    if (!apps.length) {
      return {
        text: '<b>MANAGED APPS</b>\nNo managed apps registered yet.',
        replyMarkup: { inline_keyboard: [[{ text: 'Menu', callback_data: 'bot:view:menu' }]] },
      };
    }
    const pm2Listing = pm2 ? await pm2.listProcesses({ bin: envRef.PM2_BIN || '' }).catch(() => ({ available: false, processes: [] })) : { available: false, processes: [] };
    const byName = new Map((pm2Listing.processes || []).map((p) => [p.name, p]));
    const lines = ['<b>MANAGED APPS</b>'];
    const keyboard = [];

    for (const app of apps.slice(0, 10)) {
      const proc = app.pm2Name ? byName.get(app.pm2Name) : null;
      const st = proc ? proc.status.toUpperCase() : app.restartType.toUpperCase();
      const upd = app.repoPath && deployManager?.getCachedUpdate?.(app.repoPath, app.branch || 'main');
      const updTxt = upd?.behindCount > 0 ? ` [${upd.behindCount} UPD]` : '';
      lines.push(`• <b>${escapeHtml(app.name)}</b> — ${escapeHtml(st)}${escapeHtml(updTxt)}`);
      const row = [];
      if (app.repoPath) row.push({ text: `Deploy ${app.name.slice(0, 12)}`, callback_data: `bot:act:deploy:${app.id}` });
      if (app.pm2Name && pm2Listing.available) {
        row.push({ text: 'Restart', callback_data: `bot:act:pm2:restart:${app.pm2Name}` });
        row.push({ text: 'Logs', callback_data: `bot:view:logs:pm2:${app.pm2Name}` });
      }
      if (row.length) keyboard.push(row);
    }
    keyboard.push([
      { text: 'Refresh', callback_data: 'bot:view:apps' },
      { text: 'Menu', callback_data: 'bot:view:menu' },
    ]);
    return { text: lines.join('\n'), replyMarkup: { inline_keyboard: keyboard } };
  }

  async function buildHermesView() {
    const cfg = store.readConfig();
    const home = hermes.defaultHermesHome(cfg.hermes?.home || envRef.HERMES_HOME);
    const gw = hermes.gateway(home);
    const binInfo = hermes.resolveHermesBin(cfg.hermes?.bin);
    const lines = [
      `<b>HERMES GATEWAY: ${escapeHtml(String(gw.state || 'unknown').toUpperCase())}</b>`,
      `PID: <code>${gw.pid ?? 'none'}</code> · Up: ${gw.processUptimeSec !== null ? fmtDur(gw.processUptimeSec) : 'n/a'}`,
      `Version: <code>${escapeHtml(gw.version || 'unknown')}</code>`,
      `Telegram: ${escapeHtml(gw.telegram || 'none')} · WhatsApp: ${escapeHtml(gw.whatsapp || 'none')}`,
      `Binary: ${binInfo.found ? `<code>${escapeHtml(binInfo.bin)}</code>` : 'not found'}`,
    ];
    return {
      text: lines.join('\n'),
      replyMarkup: {
        inline_keyboard: [
          [
            { text: 'Start', callback_data: 'bot:act:hermes:start' },
            { text: 'Restart', callback_data: 'bot:act:hermes:restart' },
            { text: 'Stop', callback_data: 'bot:act:hermes:stop' },
          ],
          [
            { text: 'Logs', callback_data: 'bot:view:logs:hermes' },
            { text: 'Refresh', callback_data: 'bot:view:hermes' },
            { text: 'Menu', callback_data: 'bot:view:menu' },
          ],
        ],
      },
    };
  }

  async function buildLogsView(target = 'hermes') {
    const cfg = store.readConfig();
    let title = 'Hermes logs';
    let raw = '';

    if (!target || target === 'hermes') {
      const home = hermes.defaultHermesHome(cfg.hermes?.home || envRef.HERMES_HOME);
      const files = hermes.listHermesLogs(home, cfg.hermes?.logPath || envRef.HERMES_LOG_PATH || '');
      if (!files.length) raw = 'No Hermes log files found.';
      else {
        title = `Hermes: ${files[0].label}`;
        raw = hermes.readTailFile(files[0].path, 35).content || '(empty)';
      }
    } else if (pm2 && typeof pm2.readProcessLogs === 'function') {
      const pm2Name = target.replace(/^pm2:/, '');
      title = `PM2: ${pm2Name}`;
      const res = await pm2.readProcessLogs(pm2Name, { stream: 'both', lines: 30 }, { bin: envRef.PM2_BIN || '' });
      if (!res.ok) raw = res.error || 'Could not read PM2 logs.';
      else {
        raw = (res.streams || [])
          .map((s) => `=== ${s.stream.toUpperCase()} ===\n${s.error || s.content || '(empty)'}`)
          .join('\n');
      }
    } else {
      raw = 'Log source unavailable.';
    }

    const safe = redactSecrets(raw).split(/\r?\n/).slice(-35).join('\n');
    const clipped = safe.length > 3400 ? `…${safe.slice(-3400)}` : safe;
    return {
      text: `<b>${escapeHtml(title)}</b>\n<pre>${escapeHtml(clipped || '(empty)')}</pre>`,
      replyMarkup: {
        inline_keyboard: [[
          { text: 'Refresh', callback_data: `bot:view:logs:${target || 'hermes'}` },
          { text: 'Menu', callback_data: 'bot:view:menu' },
        ]],
      },
    };
  }

  async function buildNetView() {
    const cfg = store.readConfig();
    const caddyInfo = caddy.readCaddyRoutes(cfg.caddy?.caddyfilePath || envRef.CADDYFILE_PATH || '/etc/caddy/Caddyfile');
    const domains = [];
    for (const r of caddyInfo.routes || []) for (const d of r.domains || []) domains.push(d);
    const probes = domains.length && prober ? await prober.probeAll(domains, { forceRefresh: false }) : {};
    const portsInfo = caddy.listListeningPorts ? await caddy.listListeningPorts() : { available: false, ports: [] };
    const lines = [`<b>NETWORK &amp; SSL</b> (${domains.length} route(s), ${portsInfo.available ? `${portsInfo.ports.length} listening port(s)` : 'ss n/a'})`];
    for (const d of domains.slice(0, 12)) {
      const p = probes[d];
      const http = p?.reachable ? `HTTP ${p.statusCode}` : 'DOWN';
      const tls = p?.tls?.daysRemaining != null ? `${p.tls.daysRemaining}d TLS` : 'no TLS';
      lines.push(`• <code>${escapeHtml(d)}</code> — ${escapeHtml(http)} · ${escapeHtml(tls)}`);
    }
    if (!domains.length) lines.push('No Caddy routes configured.');
    return {
      text: lines.join('\n'),
      replyMarkup: {
        inline_keyboard: [[
          { text: 'Check SSL now', callback_data: 'bot:act:ssl-check' },
          { text: 'Menu', callback_data: 'bot:view:menu' },
        ]],
      },
    };
  }

  function buildWatchdogView() {
    const wd = watchdog.getStatus();
    const lines = [
      `<b>WATCHDOG: ${wd.enabled ? (wd.snoozed ? 'SNOOZED' : 'ACTIVE') : 'DISABLED'}</b>`,
      `Active alerts: <b>${wd.activeAlerts.length}</b>`,
    ];
    if (wd.snoozed) {
      const mins = Math.max(1, Math.ceil((wd.snoozedUntil - Date.now()) / 60000));
      lines.push(`Muted for ~${mins}m.`);
    }
    for (const a of wd.activeAlerts.slice(0, 8)) {
      lines.push(`• <b>${escapeHtml(a.title)}</b> — ${escapeHtml(a.detail)}`);
    }
    const buttons = wd.snoozed
      ? [[{ text: 'Resume Alerts', callback_data: 'bot:snooze:0' }, { text: 'Check SSL', callback_data: 'bot:act:ssl-check' }]]
      : [[{ text: 'Snooze 1h', callback_data: 'bot:snooze:60' }, { text: 'Snooze 4h', callback_data: 'bot:snooze:240' }]];
    buttons.push([{ text: 'Refresh', callback_data: 'bot:view:watchdog' }, { text: 'Menu', callback_data: 'bot:view:menu' }]);
    return { text: lines.join('\n'), replyMarkup: { inline_keyboard: buttons } };
  }

  async function buildOpsView() {
    const st = await ops.getStorageBreakdown({
      store,
      hermesHome: hermes.defaultHermesHome(store.readConfig().hermes?.home || envRef.HERMES_HOME),
    });
    const root = st.root || {};
    const lines = [
      '<b>OPERATIONS &amp; STORAGE</b>',
      root.total ? `Root /: ${fmtBytes(root.used)} / ${fmtBytes(root.total)} (${root.percent}%)` : 'Root / unavailable',
    ];
    for (const d of (st.directories || []).slice(0, 6)) {
      lines.push(`• ${escapeHtml(d.label)}: ${fmtBytes(d.bytes)}`);
    }
    return {
      text: lines.join('\n'),
      replyMarkup: {
        inline_keyboard: [
          [
            { text: 'PM2 Flush', callback_data: 'bot:act:cleanup:pm2-flush' },
            { text: 'Trim Hermes', callback_data: 'bot:act:cleanup:hermes-trim' },
          ],
          [
            { text: 'Prune Data', callback_data: 'bot:act:cleanup:prune-data' },
            { text: 'Menu', callback_data: 'bot:view:menu' },
          ],
        ],
      },
    };
  }

  function buildSecurityView() {
    const cfg = store.readConfig();
    const sessions = auth.listSessions(null);
    const cutoff = Date.now() - 24 * 60 * 60 * 1000;
    const recentAudit = store.readNdjson('audit.ndjson', { limit: 200, sinceTs: cutoff });
    const failedLogins = recentAudit.filter((a) => a.action === 'auth.login' && (a.status === 'failed' || a.status === 'locked')).length;
    const blockedBot = recentAudit.filter((a) => a.action === 'bot.unauthorized').length;
    const ipRules = String(envRef.ADMIN_ALLOWED_IPS || '').trim() ? 'Restricted' : 'Open';
    const lines = [
      '<b>SECURITY OVERVIEW</b>',
      `TOTP 2FA: <b>${cfg.security?.totp?.enabled ? 'ENABLED' : 'OFF'}</b>`,
      `Active web sessions: <b>${sessions.length}</b>`,
      `Failed logins (24h): <b>${failedLogins}</b>`,
      `Blocked bot probes (24h): <b>${blockedBot}</b>`,
      `IP Allowlist: <b>${ipRules}</b>`,
    ];
    return {
      text: lines.join('\n'),
      replyMarkup: {
        inline_keyboard: [
          [{ text: 'Revoke All Web Sessions', callback_data: 'bot:act:security:revoke-all' }],
          [{ text: 'Refresh', callback_data: 'bot:view:security' }, { text: 'Menu', callback_data: 'bot:view:menu' }],
        ],
      },
    };
  }

  function buildHelpView() {
    const lines = [
      '<b>COMMANDS</b>',
      ...BOT_COMMANDS.map((c) => `/${c.command} — ${escapeHtml(c.description)}`),
      '',
      'All mutating actions require a 2-step inline confirmation (60s expiry).',
    ];
    return { text: lines.join('\n'), replyMarkup: { inline_keyboard: [[{ text: 'Menu', callback_data: 'bot:view:menu' }]] } };
  }

  async function executeConfirmedAction(entry) {
    const { action, params } = entry;
    const actor = 'telegram-bot';
    const ip = `tg:${maskChatId(entry.userId)}`;

    if (action === 'hermes') {
      const cfg = store.readConfig();
      const home = hermes.defaultHermesHome(cfg.hermes?.home || envRef.HERMES_HOME);
      const res = await hermes.runGatewayAction(params.subAction, { bin: cfg.hermes?.bin, hermesHome: home });
      store.writeAudit({ actor, ip, action: `hermes.${params.subAction}`, target: 'gateway', status: res.ok ? 'ok' : 'failed', detail: res.ok ? `state=${res.gateway.state}` : (res.stderr || 'failed') });
      return { ok: res.ok, text: `<b>Hermes ${escapeHtml(params.subAction)}: ${res.ok ? 'OK' : 'FAILED'}</b>\nState: ${escapeHtml(res.gateway?.state || 'unknown')}` };
    }
    if (action === 'pm2') {
      const res = await pm2.controlProcess(params.name, params.subAction, { bin: envRef.PM2_BIN || '' });
      store.writeAudit({ actor, ip, action: `pm2.${params.subAction}`, target: params.name, status: res.ok ? 'ok' : 'failed', detail: res.error || 'completed' });
      if (res.ok && res.selfRestart && typeof res.triggerSelfRestart === 'function') res.triggerSelfRestart();
      return { ok: res.ok, text: `<b>PM2 ${escapeHtml(params.subAction)} ${escapeHtml(params.name)}: ${res.ok ? 'OK' : 'FAILED'}</b>\n${escapeHtml(res.error || (res.selfRestart ? 'Self-restart scheduled.' : 'Completed.'))}` };
    }
    if (action === 'deploy') {
      const cfg = store.readConfig();
      const app = cfg.apps.find((a) => a.id === params.appId);
      if (!app) return { ok: false, text: 'App not found.' };
      const res = deployManager.startDeploy(app, { forcePull: false, actor, ip });
      return { ok: res.ok, text: res.ok ? `<b>Deploy started: ${escapeHtml(app.name)}</b>\nID: <code>${escapeHtml(res.deployId)}</code>` : `<b>Deploy rejected:</b> ${escapeHtml(res.error)}` };
    }
    if (action === 'cleanup') {
      const res = await ops.runSafeCleanup(params.kind, {
        store,
        hermesHome: hermes.defaultHermesHome(store.readConfig().hermes?.home || envRef.HERMES_HOME),
        pm2,
      });
      store.writeAudit({ actor, ip, action: `ops.cleanup_${params.kind}`, target: params.kind, status: res.ok ? 'ok' : 'failed', detail: res.error || `reclaimed=${res.reclaimedBytes || 0}B` });
      return { ok: res.ok, text: `<b>Cleanup ${escapeHtml(params.kind)}: ${res.ok ? 'OK' : 'FAILED'}</b>\n${res.reclaimedBytes ? `Reclaimed ${fmtBytes(res.reclaimedBytes)}` : escapeHtml(res.error || res.detail || 'Done')}` };
    }
    if (action === 'security:revoke-all') {
      auth.destroyAllSessions();
      store.writeAudit({ actor, ip, action: 'auth.logout_all', target: 'sessions', status: 'ok', detail: 'Panic revoke via Telegram bot' });
      return { ok: true, text: '<b>ALL WEB SESSIONS REVOKED</b>\nAll browsers must sign in again.' };
    }
    return { ok: false, text: 'Unknown action.' };
  }

  function promptConfirm({ chatId, userId, action, params, label }) {
    if (getConfig().allowMutations === false) {
      return { text: '<b>Action blocked:</b> Bot mutating commands are disabled in Security &amp; Bot settings.', replyMarkup: { inline_keyboard: [[{ text: 'Menu', callback_data: 'bot:view:menu' }]] } };
    }
    const nonce = createConfirm({ chatId, userId, action, params, label });
    return {
      text: `<b>CONFIRM ACTION (60s)</b>\n${escapeHtml(label)}`,
      replyMarkup: {
        inline_keyboard: [[
          { text: 'Confirm', callback_data: `bot:confirm:${nonce}` },
          { text: 'Cancel', callback_data: `bot:cancel:${nonce}` },
        ]],
      },
    };
  }

  function alertUnauthorized({ chatId, fromId, username, summary }) {
    try {
      store.writeAudit({
        actor: `tg:${fromId || 'unknown'}`,
        ip: `chat:${chatId || 'unknown'}`,
        action: 'bot.unauthorized',
        target: 'telegram-bot',
        status: 'blocked',
        detail: `${username ? `@${username} ` : ''}${summary}`.slice(0, 200),
      });
    } catch { /* ignore */ }
    if (getConfig().alertUnauthorized !== false) {
      const check = unauthAlertLimiter.check(String(fromId || chatId || 'unknown'));
      if (check.allowed) {
        notify.notifySecurity('Unauthorized Telegram bot attempt', [
          `From ID: ${fromId || 'unknown'}${username ? ` (@${username})` : ''}`,
          `Chat ID: ${chatId || 'unknown'}`,
          `Input: ${summary.slice(0, 120)}`,
        ]).catch(() => {});
      }
    }
  }

  async function renderAndRespond(chatId, messageId, payload, edit = false) {
    if (edit && messageId) {
      const res = await notify.editMessageText(chatId, messageId, payload.text, payload.replyMarkup);
      if (res.ok) return res;
    }
    return notify.sendMessage(payload.text, { chatId, replyMarkup: payload.replyMarkup });
  }

  async function handleCommand(chatId, fromId, text) {
    const clean = String(text || '').trim();
    const [rawCmd, ...args] = clean.split(/\s+/);
    const cmd = rawCmd.toLowerCase().replace(/@[a-z0-9_]+$/i, '');
    commandsHandled += 1;

    let payload;
    if (cmd === '/start' || cmd === '/menu') payload = buildMainMenu();
    else if (cmd === '/help') payload = buildHelpView();
    else if (cmd === '/status') payload = await buildStatusView();
    else if (cmd === '/apps') payload = await buildAppsView();
    else if (cmd === '/hermes') payload = await buildHermesView();
    else if (cmd === '/logs') payload = await buildLogsView(args[0] || 'hermes');
    else if (cmd === '/net' || cmd === '/ssl') payload = await buildNetView();
    else if (cmd === '/watchdog') payload = buildWatchdogView();
    else if (cmd === '/ops') payload = await buildOpsView();
    else if (cmd === '/security') payload = buildSecurityView();
    else payload = { text: 'Unknown command. Send /menu or /help.', replyMarkup: buildMainMenu().replyMarkup };

    recordCommand({ userId: fromId, chatId, command: cmd, status: 'ok' });
    if (store.readConfig().notifications?.onBotCommand) {
      store.writeAudit({ actor: `tg:${fromId}`, ip: `chat:${chatId}`, action: 'bot.command', target: cmd, status: 'ok' });
    }
    return notify.sendMessage(payload.text, { chatId, replyMarkup: payload.replyMarkup });
  }

  async function handleCallback(cb) {
    const data = String(cb?.data || '');
    const fromId = cb?.from?.id;
    const chatId = cb?.message?.chat?.id;
    const msgId = cb?.message?.message_id;

    if (!isAuthorized(chatId, fromId)) {
      alertUnauthorized({ chatId, fromId, username: cb?.from?.username, summary: `callback:${data}` });
      await notify.answerCallbackQuery(cb.id, 'Unauthorized.', true);
      return { ok: false, unauthorized: true };
    }

    const rate = cmdLimiter.check(String(fromId));
    if (!rate.allowed) {
      await notify.answerCallbackQuery(cb.id, `Rate limit (${rate.retryAfterSec}s).`, false);
      return { ok: false, rateLimited: true };
    }

    commandsHandled += 1;

    if (data.startsWith('bot:confirm:')) {
      const nonce = data.slice('bot:confirm:'.length);
      const taken = takeConfirm(nonce, chatId, fromId);
      if (!taken.ok) {
        await notify.answerCallbackQuery(cb.id, taken.error, true);
        return { ok: false, error: taken.error };
      }
      await notify.answerCallbackQuery(cb.id, 'Executing…');
      const res = await executeConfirmedAction(taken.entry);
      recordCommand({ userId: fromId, chatId, command: `confirm:${taken.entry.action}`, status: res.ok ? 'ok' : 'failed' });
      return renderAndRespond(chatId, msgId, { text: res.text, replyMarkup: { inline_keyboard: [[{ text: 'Status', callback_data: 'bot:view:status' }, { text: 'Menu', callback_data: 'bot:view:menu' }]] } }, true);
    }

    if (data.startsWith('bot:cancel:')) {
      const nonce = data.slice('bot:cancel:'.length);
      pendingConfirms.delete(nonce);
      await notify.answerCallbackQuery(cb.id, 'Cancelled.');
      return renderAndRespond(chatId, msgId, { text: '<b>Action cancelled.</b>', replyMarkup: buildMainMenu().replyMarkup }, true);
    }

    if (data.startsWith('bot:snooze:')) {
      const mins = Number(data.slice('bot:snooze:'.length)) || 0;
      if (mins > 0) watchdog.snooze(mins);
      else watchdog.clearSnooze();
      store.writeAudit({ actor: 'telegram-bot', ip: `tg:${maskChatId(fromId)}`, action: 'watchdog.snooze', target: `${mins}m`, status: 'ok' });
      await notify.answerCallbackQuery(cb.id, mins > 0 ? `Alerts snoozed ${mins}m.` : 'Alerts resumed.');
      return renderAndRespond(chatId, msgId, buildWatchdogView(), true);
    }

    if (data === 'bot:act:ssl-check') {
      await notify.answerCallbackQuery(cb.id, 'Checking SSL…');
      await watchdog.evaluateSsl();
      return renderAndRespond(chatId, msgId, await buildNetView(), true);
    }

    if (data === 'bot:act:security:revoke-all') {
      await notify.answerCallbackQuery(cb.id);
      return renderAndRespond(chatId, msgId, promptConfirm({
        chatId, userId: fromId, action: 'security:revoke-all', label: 'Revoke ALL active web sessions immediately?',
      }), false);
    }

    if (data.startsWith('bot:act:hermes:')) {
      const sub = data.slice('bot:act:hermes:'.length);
      if (!['start', 'stop', 'restart'].includes(sub)) return { ok: false };
      await notify.answerCallbackQuery(cb.id);
      return renderAndRespond(chatId, msgId, promptConfirm({
        chatId, userId: fromId, action: 'hermes', params: { subAction: sub }, label: `Run hermes gateway ${sub}?`,
      }), false);
    }

    if (data.startsWith('bot:act:pm2:')) {
      const rest = data.slice('bot:act:pm2:'.length);
      const colon = rest.indexOf(':');
      if (colon === -1) return { ok: false };
      const sub = rest.slice(0, colon);
      const name = rest.slice(colon + 1);
      if (!['start', 'stop', 'restart'].includes(sub)) return { ok: false };
      await notify.answerCallbackQuery(cb.id);
      return renderAndRespond(chatId, msgId, promptConfirm({
        chatId, userId: fromId, action: 'pm2', params: { subAction: sub, name }, label: `Run pm2 ${sub} ${name}?`,
      }), false);
    }

    if (data.startsWith('bot:act:deploy:')) {
      const appId = data.slice('bot:act:deploy:'.length);
      const app = store.readConfig().apps.find((a) => a.id === appId);
      if (!app) {
        await notify.answerCallbackQuery(cb.id, 'App not found.', true);
        return { ok: false };
      }
      await notify.answerCallbackQuery(cb.id);
      return renderAndRespond(chatId, msgId, promptConfirm({
        chatId, userId: fromId, action: 'deploy', params: { appId }, label: `Deploy "${app.name}" (git pull --ff-only)?`,
      }), false);
    }

    if (data.startsWith('bot:act:cleanup:')) {
      const kind = data.slice('bot:act:cleanup:'.length);
      if (!['pm2-flush', 'hermes-trim', 'prune-data'].includes(kind)) return { ok: false };
      await notify.answerCallbackQuery(cb.id);
      return renderAndRespond(chatId, msgId, promptConfirm({
        chatId, userId: fromId, action: 'cleanup', params: { kind }, label: `Run safe cleanup: ${kind}?`,
      }), false);
    }

    // View callbacks
    await notify.answerCallbackQuery(cb.id);
    let viewPayload;
    if (data === 'bot:view:menu') viewPayload = buildMainMenu();
    else if (data === 'bot:view:status') viewPayload = await buildStatusView();
    else if (data === 'bot:view:apps') viewPayload = await buildAppsView();
    else if (data === 'bot:view:hermes') viewPayload = await buildHermesView();
    else if (data === 'bot:view:net') viewPayload = await buildNetView();
    else if (data === 'bot:view:watchdog') viewPayload = buildWatchdogView();
    else if (data === 'bot:view:ops') viewPayload = await buildOpsView();
    else if (data === 'bot:view:security') viewPayload = buildSecurityView();
    else if (data === 'bot:view:help') viewPayload = buildHelpView();
    else if (data.startsWith('bot:view:logs:')) viewPayload = await buildLogsView(data.slice('bot:view:logs:'.length));
    else viewPayload = buildMainMenu();

    recordCommand({ userId: fromId, chatId, command: data, status: 'ok' });
    return renderAndRespond(chatId, msgId, viewPayload, true);
  }

  async function handleUpdate(update) {
    if (!update || typeof update !== 'object') return { ok: false };
    const updId = Number(update.update_id);
    if (Number.isFinite(updId) && updId > 0) {
      const cfg = store.readConfig();
      if (updId > (cfg.bot?.lastUpdateId || 0)) {
        cfg.bot.lastUpdateId = updId;
        store.writeConfig(cfg);
      }
    }

    if (update.callback_query) {
      return handleCallback(update.callback_query);
    }

    const msg = update.message;
    if (!msg || typeof msg.text !== 'string') return { ok: true, skipped: true };
    const chatId = msg.chat?.id;
    const fromId = msg.from?.id;

    if (!isAuthorized(chatId, fromId)) {
      alertUnauthorized({ chatId, fromId, username: msg.from?.username, summary: msg.text });
      return { ok: false, unauthorized: true };
    }

    const rate = cmdLimiter.check(String(fromId));
    if (!rate.allowed) {
      return notify.sendMessage(`Rate limit exceeded. Retry in ${rate.retryAfterSec}s.`, { chatId });
    }

    return handleCommand(chatId, fromId, msg.text);
  }

  async function registerCommands() {
    if (commandsRegistered) return;
    const res = await notify.callTelegramApi('setMyCommands', { commands: BOT_COMMANDS });
    if (res.ok) commandsRegistered = true;
  }

  async function pollOnce() {
    if (!running) return;
    const cfg = getConfig();
    if (!cfg.enabled || cfg.mode !== 'polling') {
      stop();
      return;
    }
    const offset = (cfg.lastUpdateId || 0) + 1;
    pollAbort = new AbortController();
    const res = await notify.callTelegramApi('getUpdates', {
      offset,
      timeout: 20,
      allowed_updates: ['message', 'callback_query'],
    }, { timeoutMs: 28000, signal: pollAbort.signal });

    lastPollAt = Date.now();
    if (!running) return;

    if (!res.ok) {
      if (res.status === 409) {
        state = 'conflict';
        lastError = '409 Conflict: another process (e.g. Hermes) is already polling this bot token. Use a dedicated TELEGRAM_BOT_TOKEN for Server Monitor.';
        running = false;
        return;
      }
      state = 'error';
      lastError = res.error || 'Polling error';
      backoffMs = Math.min(30000, backoffMs * 2);
      pollTimer = setTimeout(pollOnce, backoffMs);
      pollTimer.unref?.();
      return;
    }

    state = 'polling';
    lastError = null;
    backoffMs = 2000;
    const updates = Array.isArray(res.result) ? res.result : [];
    for (const upd of updates) {
      try {
        await handleUpdate(upd);
      } catch (err) {
        lastError = err.message;
      }
    }
    if (running) {
      pollTimer = setTimeout(pollOnce, 300);
      pollTimer.unref?.();
    }
  }

  async function start() {
    stop();
    const creds = notify.getCredentials();
    const cfg = getConfig();
    if (!creds.configured) {
      state = 'unconfigured';
      return { ok: false, state };
    }
    if (!cfg.enabled || cfg.mode === 'off') {
      state = 'disabled';
      return { ok: true, state };
    }
    if (cfg.mode === 'webhook') {
      state = 'webhook';
      lastError = null;
      registerCommands().catch(() => {});
      return { ok: true, state };
    }
    // Default: Long Polling
    running = true;
    state = 'polling';
    lastError = null;
    registerCommands().catch(() => {});
    pollTimer = setTimeout(pollOnce, 500);
    pollTimer.unref?.();
    return { ok: true, state };
  }

  function stop() {
    running = false;
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (pollAbort) {
      try { pollAbort.abort(); } catch { /* ignore */ }
      pollAbort = null;
    }
    const cfg = getConfig();
    if (cfg.mode === 'off' || !cfg.enabled) state = 'disabled';
    else state = 'stopped';
  }

  async function restart() {
    stop();
    return start();
  }

  return {
    BOT_COMMANDS,
    isAuthorized,
    getAllowedIds,
    verifyWebhookSecret,
    handleUpdate,
    start,
    stop,
    restart,
    getStatus,
  };
}

module.exports = {
  BOT_COMMANDS,
  progressBar,
  createBot,
};
