'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../server');
const { hashPassword } = require('../lib/auth');
const { parseCrontab } = require('../lib/ops');
const {
  normalizeWaPhone,
  isValidIndoWaPhone,
  validateSafeCommand,
  compileScheduleLines,
  detectLegacyWaCrons,
  readAllowedWhatsAppUsers,
  writeJsonAtomic0600,
  createWaRoutesManager,
} = require('../lib/wa-routes');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sm-wa-test-'));
}

function makeMockHermes(dir, logFile) {
  const bin = path.join(dir, 'mock-hermes');
  fs.writeFileSync(
    bin,
    `#!/usr/bin/env bash
PAYLOAD="$(cat)"
echo "CALL $* :: $PAYLOAD" >> "${logFile}"
echo '{"success": true}'
`,
    { mode: 0o755 },
  );
  return bin;
}

test('phone normalization and strict Indonesian validation', () => {
  assert.equal(normalizeWaPhone('0812-3456-7890'), '6281234567890');
  assert.equal(normalizeWaPhone('+62 812 3456 7890'), '6281234567890');
  assert.equal(normalizeWaPhone('8123456789'), '628123456789');
  assert.equal(isValidIndoWaPhone('6281234567890'), true);
  assert.equal(isValidIndoWaPhone('6221123456'), false);
  assert.equal(isValidIndoWaPhone('12345'), false);
});

test('validateSafeCommand sandboxes custom scripts inside workdir', () => {
  const dir = makeTempDir();
  const appDir = path.join(dir, 'app');
  fs.mkdirSync(appDir);
  const okScript = path.join(appDir, 'send.sh');
  fs.writeFileSync(okScript, '#!/bin/sh\necho ok\n', { mode: 0o755 });
  const outsideScript = path.join(dir, 'outside.sh');
  fs.writeFileSync(outsideScript, '#!/bin/sh\necho bad\n', { mode: 0o755 });

  const ok = validateSafeCommand({ workdir: appDir, command: 'bash', args: ['send.sh'] });
  assert.equal(ok.ok, true);

  const traversal = validateSafeCommand({ workdir: appDir, command: 'bash', args: ['../outside.sh'] });
  assert.equal(traversal.ok, false);

  const inlineFlag = validateSafeCommand({ workdir: appDir, command: 'bash', args: ['-c', 'whoami'] });
  assert.equal(inlineFlag.ok, false);

  const evalFlag = validateSafeCommand({ workdir: appDir, command: 'node', args: ['-e', 'process.exit(0)'] });
  assert.equal(evalFlag.ok, false);
});

test('schedule compiler emits only safe static dispatcher and detects legacy crons', () => {
  const lines = compileScheduleLines([
    { id: 'sched_abcd1234', appId: 'rkh', topicId: 'pengingat', days: '1-6', times: ['15:00', '16:30'], enabled: true },
    { id: 'sched_efgh5678', appId: 'tmat', topicId: 'laporan_harian', days: '*', times: ['07:15'], enabled: false },
  ], { nodeBin: '/usr/bin/node', dispatcherPath: '/opt/sm/scripts/run-wa-schedule.js' });

  assert.equal(lines.length, 3);
  assert.ok(lines[0].includes('/usr/bin/node /opt/sm/scripts/run-wa-schedule.js sched_abcd1234 # server-monitor:wa-schedule:sched_abcd1234'));
  assert.ok(lines[2].startsWith('# [paused] '));

  const rawCron = [
    '0 3 * * * /home/ubuntu/backup.sh',
    '15 7,16 * * * /home/ubuntu/vps-tmat-netra/kirim_wa.sh >> logs/wa.log 2>&1',
    lines[0],
  ].join('\n');
  const legacy = detectLegacyWaCrons(parseCrontab(rawCron));
  assert.equal(legacy.length, 1);
  assert.equal(legacy[0].index, 1);
});

test('wa-routes enforces 0600 permissions, rejects symlinks, and reads WHATSAPP_ALLOWED_USERS read-only', () => {
  const dir = makeTempDir();
  const hermesHome = path.join(dir, 'hermes');
  fs.mkdirSync(hermesHome);
  fs.writeFileSync(path.join(hermesHome, '.env'), 'WHATSAPP_ALLOWED_USERS="081234567890, 628111222333"\n');

  const allowed = readAllowedWhatsAppUsers(hermesHome);
  assert.equal(allowed.has('6281234567890'), true);
  assert.equal(allowed.has('628111222333'), true);

  const routesFile = path.join(hermesHome, 'wa-routes.json');
  writeJsonAtomic0600(routesFile, { version: 1, recipients: [] });
  const mode = fs.statSync(routesFile).mode & 0o777;
  assert.equal(mode, 0o600);

  const linkFile = path.join(dir, 'link.json');
  fs.symlinkSync(routesFile, linkFile);
  const mgr = createWaRoutesManager({ explicitRoutesPath: linkFile });
  assert.throws(() => mgr.load(), /symlink/i);
});

test('dispatchMonitorAlert sends to subscribers and skips service:hermes', async () => {
  const dir = makeTempDir();
  const hermesHome = path.join(dir, 'hermes');
  fs.mkdirSync(hermesHome);
  const logFile = path.join(dir, 'hermes.log');
  const mockBin = makeMockHermes(dir, logFile);
  const routesPath = path.join(hermesHome, 'wa-routes.json');

  const audits = [];
  const mgr = createWaRoutesManager({
    store: { readConfig: () => ({}), writeAudit: (e) => audits.push(e) },
    explicitRoutesPath: routesPath,
    hermesBinOverride: mockBin,
    envRef: { HERMES_HOME: hermesHome },
    cooldownMs: 0,
  });
  mgr.addRecipient({
    name: 'Owner',
    phone: '081234567890',
    enabled: true,
    subscriptions: [{ appId: 'server-monitor', topicId: 'watchdog', filters: [] }],
  });

  const skipped = await mgr.dispatchMonitorAlert('watchdog', 'Hermes down', ['down'], { skipKey: 'service:hermes' });
  assert.equal(skipped.skipped, true);
  assert.equal(fs.existsSync(logFile), false);

  const sent = await mgr.dispatchMonitorAlert('watchdog', 'CPU High', ['CPU 95%'], { skipKey: 'metric:cpu' });
  assert.equal(sent.sent, 1);
  const logged = fs.readFileSync(logFile, 'utf8');
  assert.ok(logged.includes('whatsapp:6281234567890'));
  assert.ok(logged.includes('CPU High'));
  assert.equal(audits.length, 1);
  assert.equal(audits[0].actor, 'watchdog');
  assert.equal(audits[0].action, 'wa.send');
  assert.equal(audits[0].status, 'ok');
  assert.equal(audits[0].target, '6281234567890');
  assert.ok(audits[0].detail.includes('watchdog'));
});

test('Express API protects /api/admin/hermes/wa/* with auth/CSRF, writes audit & security alerts, and keeps /api/stats public clean', async () => {
  const dir = makeTempDir();
  const hermesHome = path.join(dir, 'hermes');
  fs.mkdirSync(hermesHome);
  fs.writeFileSync(path.join(hermesHome, '.env'), 'WHATSAPP_ALLOWED_USERS=6281234567890\n');
  const logFile = path.join(dir, 'hermes.log');
  const mockBin = makeMockHermes(dir, logFile);
  const securityAlerts = [];
  let mockCronRaw = '0 3 * * * /home/ubuntu/job.sh\n15 7 * * * /home/ubuntu/vps-tmat-netra/kirim_wa.sh\n';

  const env = {
    ADMIN_USERNAME: 'admin',
    ADMIN_PASSWORD_HASH: hashPassword('TestPass123!'),
    SESSION_SECRET: 'test-session-secret-0123456789abcdef',
    COOKIE_SECURE: 'auto',
    HERMES_HOME: hermesHome,
  };

  const { app, store } = createApp({
    dataDir: path.join(dir, 'data'),
    env,
    hermesBin: mockBin,
    waRoutesPath: path.join(hermesHome, 'wa-routes.json'),
    waTestCooldownMs: 5000,
    watchdogWarmupMs: 0,
    readCrontab: async () => ({ available: true, raw: mockCronRaw, entries: parseCrontab(mockCronRaw), error: null }),
    writeCrontab: async (next) => { mockCronRaw = next; return { ok: true, backupName: 'crontab__test.bak' }; },
    notify: {
      getCredentials: () => ({ configured: true, token: 't', chatId: '1' }),
      getStatus: () => ({ configured: true, enabled: true, events: {} }),
      formatEvent: (t, l) => `${t}\n${l.join('\n')}`,
      sendMessage: async () => ({ ok: true }),
      notifyEvent: async () => ({ ok: true }),
      notifySecurity: async (title, lines) => { securityAlerts.push({ title, lines }); return { ok: true }; },
      setWaRoutes: () => {},
    },
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // Public /api/stats stays free of WA routing data
    const pubStats = await fetch(`${baseUrl}/api/stats`).then((r) => r.json());
    assert.equal(pubStats.publicMode, true);
    assert.equal('waRoutes' in pubStats, false);

    // Unauthenticated blocked
    const unauth = await fetch(`${baseUrl}/api/admin/hermes/wa`);
    assert.equal(unauth.status, 401);

    // Login
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'server-monitor',
        Origin: baseUrl,
      },
      body: JSON.stringify({ username: 'admin', password: 'TestPass123!' }),
    });
    assert.equal(loginRes.status, 200);
    const cookie = loginRes.headers.getSetCookie()[0].split(';')[0];
    const loginJson = await loginRes.json();
    const headers = {
      'Content-Type': 'application/json',
      Cookie: cookie,
      'X-Requested-With': 'server-monitor',
      'X-CSRF-Token': loginJson.csrfToken,
      Origin: baseUrl,
    };

    // GET state detects legacy cron and allowed phone
    const state1 = await fetch(`${baseUrl}/api/admin/hermes/wa`, { headers }).then((r) => r.json());
    assert.deepEqual(state1.allowedPhones, ['6281234567890']);
    assert.equal(state1.legacyCrons.length, 1);

    // Missing CSRF rejected on mutation
    const noCsrf = await fetch(`${baseUrl}/api/admin/hermes/wa/recipients`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-Requested-With': 'server-monitor', Origin: baseUrl },
      body: JSON.stringify({ name: 'X', phone: '081234567890', subscriptions: [] }),
    });
    assert.equal(noCsrf.status, 403);

    // Add recipient -> security alert + audit
    const addRes = await fetch(`${baseUrl}/api/admin/hermes/wa/recipients`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'Rasyid',
        phone: '081234567890',
        enabled: true,
        subscriptions: [{ appId: 'tmat', topicId: 'laporan_harian', filters: ['THIP'] }],
      }),
    });
    assert.equal(addRes.status, 201);
    const rcptId = (await addRes.json()).recipient.id;
    assert.ok(securityAlerts.some((a) => /recipient added/i.test(a.title)));

    // Test ping calls mock hermes
    const pingRes = await fetch(`${baseUrl}/api/admin/hermes/wa/recipients/${rcptId}/test`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ mode: 'ping' }),
    });
    assert.equal(pingRes.status, 200);
    assert.ok(fs.readFileSync(logFile, 'utf8').includes('TEST PING'));

    // Immediate second test ping hits per-phone cooldown (429)
    const cooldownRes = await fetch(`${baseUrl}/api/admin/hermes/wa/recipients/${rcptId}/test`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ mode: 'ping' }),
    });
    assert.equal(cooldownRes.status, 429);

    // Pause legacy cron
    const pauseRes = await fetch(`${baseUrl}/api/admin/hermes/wa/legacy-crons/pause`, { method: 'POST', headers });
    assert.equal(pauseRes.status, 200);
    assert.ok(mockCronRaw.includes('# [paused] 15 7 * * * /home/ubuntu/vps-tmat-netra/kirim_wa.sh'));

    // Add schedule -> syncs managed dispatcher line preserving manual line
    const schedRes = await fetch(`${baseUrl}/api/admin/hermes/wa/schedules`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ label: 'RKH Pagi', appId: 'rkh', topicId: 'rekap', days: '1-6', times: ['08:00'], enabled: true }),
    });
    assert.equal(schedRes.status, 201);
    assert.ok(mockCronRaw.includes('0 3 * * * /home/ubuntu/job.sh'));
    assert.ok(mockCronRaw.includes('run-wa-schedule.js'));

    // Custom app + schedule -> deleting custom app prunes its schedule from crontab
    const customAppDir = path.join(dir, 'custom-app');
    fs.mkdirSync(customAppDir);
    fs.writeFileSync(path.join(customAppDir, 'notify.sh'), '#!/bin/sh\necho hi\n', { mode: 0o755 });
    const addAppRes = await fetch(`${baseUrl}/api/admin/hermes/wa/apps`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        id: 'custom-uji',
        name: 'Custom Uji',
        workdir: customAppDir,
        command: 'bash',
        args: ['notify.sh'],
        topics: [{ id: 'daily', label: 'Daily', filterType: '' }],
      }),
    });
    assert.equal(addAppRes.status, 201);
    const addCustomSched = await fetch(`${baseUrl}/api/admin/hermes/wa/schedules`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ label: 'Custom Daily', appId: 'custom-uji', topicId: 'daily', days: '*', times: ['09:00'], enabled: true }),
    });
    assert.equal(addCustomSched.status, 201);
    const customSchedId = (await addCustomSched.json()).schedule.id;
    assert.ok(mockCronRaw.includes(customSchedId));

    const delAppRes = await fetch(`${baseUrl}/api/admin/hermes/wa/apps/custom-uji`, {
      method: 'DELETE',
      headers,
    });
    assert.equal(delAppRes.status, 200);
    assert.equal(mockCronRaw.includes(customSchedId), false);
    assert.ok(mockCronRaw.includes('run-wa-schedule.js'));

    // Switching RKH Personal to LIVE fires security alert
    const liveRes = await fetch(`${baseUrl}/api/admin/hermes/wa/rkh-personal`, {
      method: 'PUT',
      headers,
      body: JSON.stringify({ mode: 'live', areas: ['THIP'], exclude: [] }),
    });
    assert.equal(liveRes.status, 200);
    assert.ok(securityAlerts.some((a) => /RKH Personal WA mode/i.test(a.title)));

    const auditRes = await fetch(`${baseUrl}/api/admin/audit?limit=30`, { headers }).then((r) => r.json());
    const audits = auditRes.entries || [];
    assert.ok(audits.some((e) => e.action === 'hermes.wa_recipient_add'));
    assert.ok(audits.some((e) => e.action === 'hermes.wa_schedule_add'));
    assert.ok(audits.some((e) => e.action === 'hermes.wa_app_delete'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scripts/run-wa-schedule.js runs sandboxed custom app with expected env', () => {
  const { execFileSync } = require('child_process');
  const dir = makeTempDir();
  try {
    const hermesHome = path.join(dir, 'hermes');
    fs.mkdirSync(hermesHome);
    const appDir = path.join(dir, 'my-app');
    fs.mkdirSync(appDir);
    const outFile = path.join(appDir, 'env-out.txt');
    const scriptPath = path.join(appDir, 'run.sh');
    fs.writeFileSync(
      scriptPath,
      `#!/usr/bin/env bash\nprintf '%s|%s|%s\n' "$WA_ROUTES_FILE" "$WA_APP_ID" "$WA_TOPIC_ID" > "${outFile}"\n`,
      { mode: 0o755 },
    );
    const routesFile = path.join(hermesHome, 'wa-routes.json');
    writeJsonAtomic0600(routesFile, {
      version: 1,
      apps: [
        {
          id: 'demo-app',
          name: 'Demo',
          builtin: false,
          workdir: appDir,
          command: 'bash',
          args: ['run.sh'],
          testArgs: ['run.sh'],
          topics: [{ id: 'digest', label: 'Digest', filterType: '' }],
        },
      ],
      schedules: [
        {
          id: 'sched_demo01',
          label: 'Demo Digest',
          appId: 'demo-app',
          topicId: 'digest',
          days: '*',
          times: ['09:00'],
          enabled: true,
        },
      ],
      recipients: [],
    });

    const dispatcher = path.resolve(__dirname, '..', 'scripts', 'run-wa-schedule.js');
    execFileSync(process.execPath, [dispatcher, 'sched_demo01'], {
      env: { ...process.env, HERMES_HOME: hermesHome, WA_ROUTES_FILE: routesFile },
      timeout: 5000,
    });
    const recorded = fs.readFileSync(outFile, 'utf8').trim();
    assert.equal(recorded, `${routesFile}|demo-app|digest`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('frontend regression guards: apiFetch plain-object bodies, tel styling, Gate Board markup, strict CSP', () => {
  const root = path.resolve(__dirname, '..');
  const consoleJs = fs.readFileSync(path.join(root, 'public', 'console.js'), 'utf8');
  const styleCss = fs.readFileSync(path.join(root, 'public', 'style.css'), 'utf8');
  const indexHtml = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8');

  // No apiFetch call may pre-stringify its body (apiFetch sets Content-Type: application/json only for non-strings)
  assert.equal(/body:\s*JSON\.stringify\(/.test(consoleJs), false, 'Found body: JSON.stringify( in public/console.js');

  // No leftover unstyled table IDs
  assert.equal(consoleJs.includes('wa-rcpt-tbody'), false);
  assert.equal(consoleJs.includes('wa-sched-tbody'), false);
  assert.equal(consoleJs.includes('wa-apps-tbody'), false);
  assert.equal(indexHtml.includes('data-table'), false);

  // Authentic Gate Board board IDs exist
  assert.ok(indexHtml.includes('id="wa-rcpt-list"'));
  assert.ok(indexHtml.includes('id="wa-sched-list"'));
  assert.ok(indexHtml.includes('id="wa-apps-list"'));

  // Zero inline event handlers inside #view-hermes
  const hermesStart = indexHtml.indexOf('id="view-hermes"');
  const hermesEnd = indexHtml.indexOf('id="view-configs"');
  assert.ok(hermesStart > 0 && hermesEnd > hermesStart);
  const hermesMarkup = indexHtml.slice(hermesStart, hermesEnd);
  assert.equal(/\son[a-z]+\s*=/i.test(hermesMarkup), false, 'Found inline event handler inside #view-hermes');

  // style.css covers input[type="tel"] in both base and mobile rules, plus Gate Board WA classes
  const telMatches = styleCss.match(/input\[type="tel"\]/g) || [];
  assert.ok(telMatches.length >= 2, 'Expected input[type="tel"] in both desktop and mobile CSS rules');
  assert.ok(styleCss.includes('.panel-title-group'));
  assert.ok(styleCss.includes('.op-row-wa-rcpt'));
  assert.ok(styleCss.includes('.op-row-wa-sched'));
  assert.ok(styleCss.includes('.op-row-wa-apps'));
  assert.ok(styleCss.includes('.wa-subs-board'));
});

