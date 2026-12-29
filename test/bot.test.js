'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createStore } = require('../lib/store');
const { createWatchdog } = require('../lib/watchdog');
const { createBot } = require('../lib/bot');

function makeFixture(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-bot-test-'));
  const store = createStore(path.join(dir, 'data'));
  const envRef = {
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN_ABCDEFGHIJKLMNOP',
    TELEGRAM_CHAT_ID: '111222333',
    TELEGRAM_ALLOWED_USER_IDS: '444555666',
    ...(overrides.env || {}),
  };

  const sent = [];
  const edited = [];
  const answered = [];
  const securityAlerts = [];
  const pm2Calls = [];
  const hermesCalls = [];

  const notify = {
    getCredentials: () => ({
      configured: Boolean(envRef.TELEGRAM_BOT_TOKEN && envRef.TELEGRAM_CHAT_ID),
      token: envRef.TELEGRAM_BOT_TOKEN || '',
      chatId: envRef.TELEGRAM_CHAT_ID || '',
    }),
    formatEvent: (title, lines = []) => [title, ...lines].join('\n'),
    callTelegramApi: async () => ({ ok: true, result: [] }),
    sendMessage: async (text, opts = {}) => { sent.push({ text, opts }); return { ok: true }; },
    editMessageText: async (chatId, msgId, text, opts = {}) => { edited.push({ chatId, msgId, text, opts }); return { ok: true }; },
    answerCallbackQuery: async (id, text, showAlert = false) => { answered.push({ id, text, showAlert }); return { ok: true }; },
    notifySecurity: async (title, lines = []) => { securityAlerts.push({ title, lines }); return { ok: true }; },
  };

  const pm2 = {
    listProcesses: async () => ({
      available: true,
      processes: [
        { name: 'web-app', status: 'online', cpu: 3, memory: 64 * 1024 * 1024, uptimeSec: 3600, restarts: 0, isSelf: false },
      ],
    }),
    controlProcess: async (name, action) => {
      pm2Calls.push({ name, action });
      return { ok: true, name, action, selfRestart: false };
    },
    readProcessLogs: async () => ({ ok: true, streams: [{ stream: 'out', content: 'ready on :3000' }] }),
  };

  const hermes = {
    gateway: () => ({ state: 'running', pid: 4242, processUptimeSec: 1200, version: '1.0', telegram: 'connected', whatsapp: 'disconnected' }),
    resolveHermesBin: () => ({ found: true, bin: '/usr/local/bin/hermes' }),
    runGatewayAction: async (action) => {
      hermesCalls.push(action);
      return { ok: true, gateway: { state: 'running' } };
    },
    defaultHermesHome: () => dir,
    listHermesLogs: () => [{ label: 'gateway.log', path: path.join(dir, 'gateway.log') }],
    readTailFile: () => ({ available: true, content: 'gateway ok\n' }),
  };

  const caddy = {
    readCaddyRoutes: () => ({ available: true, routes: [{ domains: ['app.example.com'], upstreams: ['127.0.0.1:3000'] }] }),
  };

  const prober = {
    probeAll: async (targets) => Object.fromEntries(targets.map((t) => [t, { reachable: true, statusCode: 200, latencyMs: 14, tls: { daysRemaining: 60 } }])),
  };

  const metrics = {
    payload: () => ({
      host: { hostname: 'vps-test', loadavg: [0.1, 0.2, 0.15] },
      uptime: { seconds: 9000 },
      cpu: { value: 18 },
      ram: { percent: 41, used: 1024 * 1024 * 1024, total: 2 * 1024 * 1024 * 1024 },
      swap: { percent: 0 },
      disk: { percent: 33, used: 10 * 1024 * 1024 * 1024, total: 30 * 1024 * 1024 * 1024 },
      net: { rxRate: 1024, txRate: 2048 },
      gateway: { state: 'running', pid: 4242, telegram: 'connected' },
    }),
  };

  const auth = {
    listSessions: () => [{ idPrefix: 'abcdef1234', username: 'admin', ip: '1.2.3.4' }],
    destroyAllSessions: () => {},
  };

  const watchdog = createWatchdog({
    store,
    pm2,
    hermes,
    caddy,
    prober,
    notify,
    envRef,
    warmupMs: 0,
  });

  const bot = createBot({
    store,
    envRef,
    metrics,
    pm2,
    hermes,
    caddy,
    prober,
    deployManager: null,
    watchdog,
    auth,
    notify,
  });

  return {
    dir,
    store,
    envRef,
    bot,
    watchdog,
    sent,
    edited,
    answered,
    securityAlerts,
    pm2Calls,
    hermesCalls,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

test('bot enforces zero-trust numeric authorization on both chat.id and from.id', async () => {
  const f = makeFixture();
  try {
    assert.equal(f.bot.isAuthorized(111222333, 111222333), true);
    assert.equal(f.bot.isAuthorized(111222333, 444555666), true);
    // Mismatched or unknown IDs must be rejected
    assert.equal(f.bot.isAuthorized(999999999, 111222333), false);
    assert.equal(f.bot.isAuthorized(111222333, 999999999), false);
    assert.equal(f.bot.isAuthorized('111222333', 'not-a-number'), false);

    const drop = await f.bot.handleUpdate({
      update_id: 1,
      message: { chat: { id: 999999999 }, from: { id: 888888888, username: 'intruder' }, text: '/status' },
    });
    assert.equal(drop.unauthorized, true);
    assert.equal(f.sent.length, 0);
    assert.equal(f.securityAlerts.length, 1);

    const audit = f.store.readNdjson('audit.ndjson');
    assert.ok(audit.some((a) => a.action === 'bot.unauthorized'));
  } finally {
    f.cleanup();
  }
});

test('bot handles commands and enforces 2-step single-use owner-bound confirmations', async () => {
  const f = makeFixture();
  try {
    const initCfg = f.store.readConfig();
    initCfg.apps = [{ id: 'app-1', name: 'Web App', pm2Name: 'web-app', restartType: 'pm2', runtime: 'node' }];
    f.store.writeConfig(initCfg);

    for (const cmd of ['/menu', '/status', '/apps', '/hermes', '/logs hermes', '/net', '/watchdog', '/ops', '/security', '/help']) {
      await f.bot.handleUpdate({
        update_id: f.sent.length + 10,
        message: { chat: { id: 111222333 }, from: { id: 111222333 }, text: cmd },
      });
    }
    assert.equal(f.sent.length, 10);
    assert.ok(f.sent[1].text.includes('vps-test'));
    assert.ok(f.sent[2].text.includes('Web App') && f.sent[2].text.includes('ONLINE'));

    // Trigger PM2 restart -> must ask for confirmation, NOT execute immediately
    await f.bot.handleUpdate({
      update_id: 100,
      callback_query: {
        id: 'cb1',
        from: { id: 111222333 },
        message: { chat: { id: 111222333 }, message_id: 50 },
        data: 'bot:act:pm2:restart:web-app',
      },
    });
    assert.equal(f.pm2Calls.length, 0);
    const confirmMsg = f.sent[f.sent.length - 1];
    const confirmBtn = confirmMsg.opts.replyMarkup.inline_keyboard[0][0];
    assert.ok(confirmBtn.callback_data.startsWith('bot:confirm:'));

    // Another authorized operator cannot execute someone else's confirmation nonce
    const wrongUser = await f.bot.handleUpdate({
      update_id: 101,
      callback_query: {
        id: 'cb2',
        from: { id: 444555666 },
        message: { chat: { id: 111222333 }, message_id: 51 },
        data: confirmBtn.callback_data,
      },
    });
    assert.equal(wrongUser.ok, false);
    assert.equal(f.pm2Calls.length, 0);

    // Owner confirms -> executes once
    await f.bot.handleUpdate({
      update_id: 102,
      callback_query: {
        id: 'cb3',
        from: { id: 111222333 },
        message: { chat: { id: 111222333 }, message_id: 51 },
        data: confirmBtn.callback_data,
      },
    });
    assert.equal(f.pm2Calls.length, 1);
    assert.deepEqual(f.pm2Calls[0], { name: 'web-app', action: 'restart' });

    // Replaying the same nonce fails
    const replay = await f.bot.handleUpdate({
      update_id: 103,
      callback_query: {
        id: 'cb4',
        from: { id: 111222333 },
        message: { chat: { id: 111222333 }, message_id: 51 },
        data: confirmBtn.callback_data,
      },
    });
    assert.equal(replay.ok, false);
    assert.equal(f.pm2Calls.length, 1);

    // Disabling allowMutations blocks confirmations
    const cfg = f.store.readConfig();
    cfg.bot.allowMutations = false;
    f.store.writeConfig(cfg);
    await f.bot.handleUpdate({
      update_id: 104,
      callback_query: {
        id: 'cb5',
        from: { id: 111222333 },
        message: { chat: { id: 111222333 }, message_id: 52 },
        data: 'bot:act:hermes:restart',
      },
    });
    assert.equal(f.hermesCalls.length, 0);
    assert.ok(f.sent[f.sent.length - 1].text.toLowerCase().includes('disabled'));

    // Webhook secret check is timing-safe
    cfg.bot.webhookSecret = 'super-webhook-secret-123456';
    f.store.writeConfig(cfg);
    assert.equal(f.bot.verifyWebhookSecret('super-webhook-secret-123456'), true);
    assert.equal(f.bot.verifyWebhookSecret('wrong-secret'), false);
    assert.equal(f.bot.verifyWebhookSecret(''), false);
  } finally {
    f.cleanup();
  }
});

test('watchdog snooze silences alerts and opt-in auto-heal enforces hourly cap', async () => {
  const f = makeFixture();
  try {
    const cfg = f.store.readConfig();
    cfg.watchdog.serviceSustainSec = 5;
    cfg.watchdog.autoHealHermes = true;
    cfg.watchdog.autoHealMaxPerHour = 1;
    f.store.writeConfig(cfg);

    // Snooze suppresses notification & auto-heal even after sustain window elapses
    f.watchdog.snooze(60, 10000);
    assert.equal(f.watchdog.isSnoozed(15000), true);
    f.watchdog.evaluateMetricsAndGateway({ gateway: { state: 'stopped' } }, 15000);
    f.watchdog.evaluateMetricsAndGateway({ gateway: { state: 'stopped' } }, 21000);
    assert.equal(f.sent.length, 0);
    assert.equal(f.hermesCalls.length, 0);

    // Clear snooze + recover + fail past 5s sustain window -> auto-heal fires once
    f.watchdog.clearSnooze();
    f.watchdog.evaluateMetricsAndGateway({ gateway: { state: 'running', pid: 1 } }, 25000);
    f.watchdog.evaluateMetricsAndGateway({ gateway: { state: 'stopped' } }, 30000);
    f.watchdog.evaluateMetricsAndGateway({ gateway: { state: 'stopped' } }, 36000);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(f.hermesCalls.length, 1);

    // Second failure within the same hour must be capped by autoHealMaxPerHour=1
    f.watchdog.evaluateMetricsAndGateway({ gateway: { state: 'running', pid: 2 } }, 40000);
    f.watchdog.evaluateMetricsAndGateway({ gateway: { state: 'stopped' } }, 45000);
    f.watchdog.evaluateMetricsAndGateway({ gateway: { state: 'stopped' } }, 51000);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(f.hermesCalls.length, 1);
  } finally {
    f.cleanup();
  }
});
