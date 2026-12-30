'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { redactSecrets } = require('./security');
const { augmentedEnv, resolveHermesBin, defaultHermesHome } = require('./hermes');

const WA_PHONE_RE = /^628\d{7,12}$/;
const ID_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
const SCHEDULE_ID_RE = /^[a-z0-9_-]{3,40}$/;
const TOPIC_ID_RE = /^[a-z0-9_-]{1,32}$/;
const TIME_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;
const DAYS_RE = /^(\*|[0-7](?:-[0-7])?(?:,[0-7](?:-[0-7])?)*)$/;
const SLOT_PREFIX_RE = /^[a-zA-Z0-9_-]{0,24}$/;
const UNSAFE_ARG_RE = /^(?:-[ce]|--eval(?:=.*)?|--command(?:=.*)?)$/i;
const CONTROL_CHAR_RE = /[\0\r\n]/;
const SAFE_INTERPRETERS = new Set(['bash', 'python3', 'node', '.venv/bin/python']);
const LEGACY_CRON_RE = /\b(kirim_wa\.sh|kirim_wa_rkh\.sh)\b/;
const MANAGED_MARKER_PREFIX = '# server-monitor:wa-schedule:';
const RKH_AREA_PREFIX_RE = /^([A-Za-z0-9_-]{1,24}):(?!\/\/)(.+)$/;
const BUILTIN_IDS = new Set(['tmat', 'rkh', 'server-monitor']);
const DISPATCHER_PATH = path.resolve(__dirname, '..', 'scripts', 'run-wa-schedule.js');

const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

function normalizeWaPhone(raw) {
  let d = String(raw ?? '').replace(/\D+/g, '');
  if (!d) return '';
  if (d.startsWith('0')) d = `62${d.slice(1)}`;
  else if (d.startsWith('8')) d = `62${d}`;
  return d;
}

function isValidIndoWaPhone(phone) {
  return WA_PHONE_RE.test(String(phone || ''));
}

function getRoutesPath(hermesHome, explicitPath = '') {
  if (explicitPath && explicitPath.trim()) return path.resolve(explicitPath.trim());
  if (process.env.WA_ROUTES_FILE && process.env.WA_ROUTES_FILE.trim()) {
    return path.resolve(process.env.WA_ROUTES_FILE.trim());
  }
  return path.join(hermesHome || defaultHermesHome(), 'wa-routes.json');
}

function assertNotSymlink(filePath) {
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to follow symlink: ${filePath}`);
    }
    return st;
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function writeJsonAtomic0600(filePath, data) {
  assertNotSymlink(filePath);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = path.join(
    path.dirname(filePath),
    `.${path.basename(filePath)}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`,
  );
  const content = `${JSON.stringify(data, null, 2)}\n`;
  try {
    fs.writeFileSync(tmp, content, { mode: 0o600, encoding: 'utf8' });
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
    throw err;
  }
}

function detectTmatWorkdir(store) {
  const candidates = [];
  if (store && typeof store.readConfig === 'function') {
    try {
      const cfg = store.readConfig();
      for (const app of cfg.apps || []) {
        const repoPath = String(app?.repoPath || '').trim();
        if (repoPath) candidates.push(repoPath);
      }
    } catch { /* ignore */ }
  }
  candidates.push(path.join(os.homedir(), 'vps-tmat-netra'));
  candidates.push(path.join(os.homedir(), 'rssyid', 'vps-tmat-netra'));
  for (const dir of candidates) {
    try {
      if (fs.existsSync(path.join(dir, 'kirim_wa.sh'))) {
        return fs.realpathSync(dir);
      }
    } catch { /* ignore */ }
  }
  return '';
}

function defaultApps(detectedWorkdir = '') {
  return [
    {
      id: 'tmat',
      name: 'TMAT IoT',
      builtin: true,
      workdir: detectedWorkdir,
      command: 'bash',
      args: ['kirim_wa.sh'],
      testArgs: ['kirim_wa.sh'],
      topics: [
        { id: 'laporan_harian', label: 'Daily TMAT report per PT', filterType: 'pt' },
      ],
    },
    {
      id: 'rkh',
      name: 'RKH & Realisasi WM',
      builtin: true,
      workdir: detectedWorkdir,
      command: 'bash',
      args: ['kirim_wa_rkh.sh'],
      testArgs: ['kirim_wa_rkh.sh'],
      topics: [
        { id: 'rekap_status', label: 'Status recap (RKH & Realisasi)', filterType: 'area' },
        { id: 'pengingat_rekap', label: 'Reminder recap (>15:00)', filterType: 'area' },
      ],
    },
    {
      id: 'server-monitor',
      name: 'Server Monitor',
      builtin: true,
      workdir: '',
      command: '',
      args: [],
      testArgs: [],
      topics: [
        { id: 'watchdog', label: 'Watchdog alerts & recovery', filterType: '' },
        { id: 'deploy', label: 'Deploy, rollback & service actions', filterType: '' },
        { id: 'security', label: 'Security & new-IP login alerts', filterType: '' },
      ],
    },
  ];
}

function mergeRoutes(raw, detectedWorkdir = '') {
  const builtins = defaultApps(detectedWorkdir);
  const byId = new Map(builtins.map((a) => [a.id, a]));

  const apps = builtins.map((def) => {
    const existing = Array.isArray(raw?.apps)
      ? raw.apps.find((x) => x && x.id === def.id)
      : null;
    if (!existing) return def;
    return {
      ...def,
      workdir: typeof existing.workdir === 'string' && existing.workdir.trim()
        ? existing.workdir.trim()
        : def.workdir,
    };
  });

  if (Array.isArray(raw?.apps)) {
    for (const item of raw.apps) {
      if (!item || typeof item !== 'object' || byId.has(item.id)) continue;
      if (!ID_RE.test(String(item.id || ''))) continue;
      apps.push({
        id: String(item.id),
        name: String(item.name || item.id).trim().slice(0, 60),
        builtin: false,
        workdir: String(item.workdir || '').trim(),
        command: String(item.command || '').trim(),
        args: Array.isArray(item.args) ? item.args.map(String) : [],
        testArgs: Array.isArray(item.testArgs) ? item.testArgs.map(String) : [],
        topics: Array.isArray(item.topics)
          ? item.topics
            .filter((t) => t && TOPIC_ID_RE.test(String(t.id || '')))
            .map((t) => ({
              id: String(t.id),
              label: String(t.label || t.id).trim().slice(0, 80),
              filterType: t.filterType ? String(t.filterType).trim().slice(0, 24) : '',
            }))
          : [],
      });
    }
  }

  const rkhRaw = raw?.rkhPersonal && typeof raw.rkhPersonal === 'object' ? raw.rkhPersonal : {};
  const mode = ['off', 'override', 'live'].includes(String(rkhRaw.mode || '').toLowerCase())
    ? String(rkhRaw.mode).toLowerCase()
    : 'off';
  const ov = normalizeWaPhone(rkhRaw.overridePhone || '');
  const rkhPersonal = {
    mode,
    overridePhone: isValidIndoWaPhone(ov) ? ov : '',
    areas: Array.isArray(rkhRaw.areas)
      ? [...new Set(rkhRaw.areas.map((a) => String(a || '').trim().toUpperCase()).filter(Boolean))]
      : [],
    exclude: Array.isArray(rkhRaw.exclude)
      ? [...new Set(rkhRaw.exclude.map((x) => String(x || '').trim()).filter(Boolean))]
      : [],
  };

  const recipients = Array.isArray(raw?.recipients)
    ? raw.recipients
      .filter((r) => r && typeof r === 'object' && r.id && isValidIndoWaPhone(normalizeWaPhone(r.phone)))
      .map((r) => ({
        id: String(r.id),
        name: String(r.name || '').trim().slice(0, 80) || normalizeWaPhone(r.phone),
        phone: normalizeWaPhone(r.phone),
        enabled: r.enabled !== false,
        notes: String(r.notes || '').trim().slice(0, 200),
        subscriptions: Array.isArray(r.subscriptions)
          ? r.subscriptions
            .filter((s) => s && s.appId && s.topicId)
            .map((s) => ({
              appId: String(s.appId).trim().toLowerCase(),
              topicId: String(s.topicId).trim().toLowerCase(),
              filters: Array.isArray(s.filters)
                ? [...new Set(s.filters.map((f) => String(f || '').trim()).filter(Boolean))]
                : [],
            }))
          : [],
      }))
    : [];

  const schedules = Array.isArray(raw?.schedules)
    ? raw.schedules
      .filter((s) => s && typeof s === 'object' && SCHEDULE_ID_RE.test(String(s.id || '')))
      .map((s) => ({
        id: String(s.id),
        label: String(s.label || `${s.appId}:${s.topicId}`).trim().slice(0, 80),
        appId: String(s.appId || '').trim().toLowerCase(),
        topicId: String(s.topicId || '').trim().toLowerCase(),
        days: DAYS_RE.test(String(s.days || '*').trim()) ? String(s.days || '*').trim() : '*',
        times: Array.isArray(s.times)
          ? [...new Set(s.times.map((t) => String(t || '').trim()).filter((t) => TIME_RE.test(t)))].sort()
          : [],
        slotPrefix: SLOT_PREFIX_RE.test(String(s.slotPrefix || '').trim()) ? String(s.slotPrefix || '').trim() : '',
        enabled: s.enabled !== false,
      }))
    : [];

  return {
    version: 1,
    updatedAt: typeof raw?.updatedAt === 'string' ? raw.updatedAt : new Date().toISOString(),
    apps,
    rkhPersonal,
    recipients,
    schedules,
  };
}

function readAllowedWhatsAppUsers(hermesHome) {
  const envFile = path.join(hermesHome || defaultHermesHome(), '.env');
  const set = new Set();
  try {
    const st = assertNotSymlink(envFile);
    if (!st || !st.isFile()) return set;
    const text = fs.readFileSync(envFile, 'utf8');
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s*WHATSAPP_ALLOWED_USERS\s*=\s*(.*)$/);
      if (!m) continue;
      const cleaned = m[1].trim().replace(/^["']|["']$/g, '');
      for (const tok of cleaned.split(/[\s,;]+/)) {
        const phone = normalizeWaPhone(tok);
        if (isValidIndoWaPhone(phone)) set.add(phone);
      }
      break;
    }
  } catch { /* ignore unreadable .env */ }
  return set;
}

function validateSafeCommand({ workdir, command, args = [], testArgs = [] }) {
  const dir = String(workdir || '').trim();
  if (!dir || !path.isAbsolute(dir)) {
    return { ok: false, error: 'Workdir must be an absolute path.' };
  }
  let realDir;
  try {
    realDir = fs.realpathSync(dir);
    if (!fs.statSync(realDir).isDirectory()) {
      return { ok: false, error: 'Workdir is not a directory.' };
    }
  } catch {
    return { ok: false, error: `Workdir does not exist: ${dir}` };
  }

  const cmd = String(command || '').trim();
  if (!cmd || CONTROL_CHAR_RE.test(cmd)) {
    return { ok: false, error: 'Command is required and cannot contain control characters.' };
  }

  const validateArgArray = (list, label) => {
    if (!Array.isArray(list)) return { ok: false, error: `${label} must be an array.` };
    const clean = [];
    for (const raw of list) {
      const val = String(raw ?? '').trim();
      if (!val) continue;
      if (CONTROL_CHAR_RE.test(val)) return { ok: false, error: `${label} cannot contain newlines or null bytes.` };
      if (UNSAFE_ARG_RE.test(val)) return { ok: false, error: `Forbidden inline shell/eval flag in ${label}: ${val}` };
      clean.push(val);
    }
    return { ok: true, value: clean };
  };

  const argsCheck = validateArgArray(args, 'args');
  if (!argsCheck.ok) return argsCheck;
  const testArgsCheck = validateArgArray(testArgs, 'testArgs');
  if (!testArgsCheck.ok) return testArgsCheck;

  const isInside = (targetPath) => {
    try {
      const real = fs.realpathSync(targetPath);
      return real.startsWith(`${realDir}${path.sep}`);
    } catch {
      return false;
    }
  };

  if (SAFE_INTERPRETERS.has(cmd)) {
    const scriptArg = argsCheck.value[0];
    if (!scriptArg) {
      return { ok: false, error: `Interpreter "${cmd}" requires a script path as the first argument.` };
    }
    const resolvedScript = path.isAbsolute(scriptArg) ? scriptArg : path.resolve(realDir, scriptArg);
    if (!isInside(resolvedScript)) {
      return { ok: false, error: `Script path must stay inside workdir (${realDir}).` };
    }
    if (testArgsCheck.value.length > 0) {
      const tScript = path.isAbsolute(testArgsCheck.value[0])
        ? testArgsCheck.value[0]
        : path.resolve(realDir, testArgsCheck.value[0]);
      if (!isInside(tScript)) {
        return { ok: false, error: `Test script path must stay inside workdir (${realDir}).` };
      }
    }
    let resolvedCmd = cmd;
    if (cmd === '.venv/bin/python') {
      const venvPy = path.resolve(realDir, cmd);
      if (!isInside(venvPy)) {
        return { ok: false, error: 'Virtualenv python path escapes workdir.' };
      }
      resolvedCmd = fs.realpathSync(venvPy);
    }
    return {
      ok: true,
      workdir: realDir,
      command: cmd,
      execBin: resolvedCmd,
      args: argsCheck.value,
      testArgs: testArgsCheck.value.length ? testArgsCheck.value : argsCheck.value,
    };
  }

  const resolvedCmd = path.isAbsolute(cmd) ? cmd : path.resolve(realDir, cmd);
  if (!isInside(resolvedCmd)) {
    return { ok: false, error: 'Command must be a safe interpreter (bash, python3, node, .venv/bin/python) or an executable strictly inside workdir.' };
  }
  return {
    ok: true,
    workdir: realDir,
    command: path.relative(realDir, fs.realpathSync(resolvedCmd)),
    execBin: fs.realpathSync(resolvedCmd),
    args: argsCheck.value,
    testArgs: testArgsCheck.value.length ? testArgsCheck.value : argsCheck.value,
  };
}

function getScheduleTopicsForApp(app) {
  if (!app) return [];
  if (app.id === 'rkh') {
    return [
      { id: 'pengingat', label: 'Reminders (Personal + Admin recap)' },
      { id: 'rekap', label: 'Status recap (RKH & Realisasi)' },
    ];
  }
  if (app.id === 'server-monitor') return [];
  return (app.topics || []).map((t) => ({ id: t.id, label: t.label }));
}

function compileScheduleLines(schedules, { nodeBin = process.execPath, dispatcherPath = DISPATCHER_PATH } = {}) {
  const lines = [];
  for (const s of schedules || []) {
    if (!SCHEDULE_ID_RE.test(String(s.id || ''))) continue;
    const days = DAYS_RE.test(String(s.days || '*')) ? String(s.days) : '*';
    const byMin = new Map();
    for (const tm of s.times || []) {
      const m = String(tm).match(TIME_RE);
      if (!m) continue;
      const hh = String(Number(m[1]));
      const mm = String(Number(m[2]));
      if (!byMin.has(mm)) byMin.set(mm, []);
      byMin.get(mm).push(hh);
    }
    const marker = `${MANAGED_MARKER_PREFIX}${s.id}`;
    for (const [mm, hrs] of [...byMin.entries()].sort((a, b) => Number(a[0]) - Number(b[0]))) {
      const uniqueHrs = [...new Set(hrs)].sort((a, b) => Number(a) - Number(b)).join(',');
      const expr = `${mm} ${uniqueHrs} * * ${days}`;
      const cmd = `${nodeBin} ${dispatcherPath} ${s.id} ${marker}`;
      lines.push(s.enabled === false ? `# [paused] ${expr} ${cmd}` : `${expr} ${cmd}`);
    }
  }
  return lines;
}

function detectLegacyWaCrons(entries) {
  const found = [];
  for (const e of entries || []) {
    if (!e || e.type !== 'job') continue;
    const raw = String(e.raw || '');
    if (raw.includes(MANAGED_MARKER_PREFIX)) continue;
    if (LEGACY_CRON_RE.test(String(e.command || ''))) {
      found.push({
        index: e.index,
        schedule: e.schedule,
        command: e.command,
      });
    }
  }
  return found;
}

function getServerTimezoneInfo() {
  let tz = 'UTC';
  try {
    tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch { /* ignore */ }
  const offsetMinutes = new Date().getTimezoneOffset(); // UTC+7 => -420
  const isWib = offsetMinutes === -420;
  const sign = offsetMinutes <= 0 ? '+' : '-';
  const abs = Math.abs(offsetMinutes);
  const hh = String(Math.floor(abs / 60)).padStart(2, '0');
  const mm = String(abs % 60).padStart(2, '0');
  return { tz, offsetMinutes, utcOffset: `UTC${sign}${hh}:${mm}`, isWib };
}

function formatDaysLabel(days) {
  if (days === '*' || days === '0-6' || days === '1-7') return 'Every day';
  if (days === '1-6') return 'Mon-Sat';
  if (days === '1-5') return 'Mon-Fri';
  return String(days).replace(/\b([0-7])\b/g, (_, d) => DAY_NAMES[Number(d) % 7] || d);
}

function execFilePromise(bin, args, opts = {}) {
  return new Promise((resolve) => {
    const child = execFile(bin, args, { ...opts, shell: false }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        code: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        stdout: String(stdout || ''),
        stderr: String(stderr || (err ? err.message : '')),
      });
    });
    if (opts.input !== undefined && child.stdin) {
      child.stdin.on('error', () => {});
      child.stdin.end(String(opts.input));
    }
  });
}

function readRkhAreasFromEnv(workdir) {
  if (!workdir) return [];
  const envFile = path.join(workdir, '.env');
  const areas = new Set();
  try {
    const st = assertNotSymlink(envFile);
    if (!st || !st.isFile()) return [];
    const text = fs.readFileSync(envFile, 'utf8');
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s*RKH_SHEETS\s*=\s*(.*)$/);
      if (!m) continue;
      const val = m[1].trim().replace(/^["']|["']$/g, '');
      for (const tok of val.split(/[,;\s]+/)) {
        const pm = tok.trim().match(RKH_AREA_PREFIX_RE);
        if (pm) areas.add(pm[1].toUpperCase());
      }
      break;
    }
  } catch { /* ignore */ }
  return [...areas].sort();
}

function createWaRoutesManager({
  store,
  hermes,
  readCrontab,
  writeCrontab,
  explicitRoutesPath = '',
  hermesBinOverride = '',
  envRef = process.env,
  nodeBin = process.execPath,
  dispatcherPath = DISPATCHER_PATH,
  cooldownMs = 5000,
}) {
  const lastTestAtByPhone = new Map(); // phone -> ms
  const inFlightKeys = new Set();

  function getHome() {
    const cfg = store && typeof store.readConfig === 'function' ? store.readConfig() : {};
    return defaultHermesHome(cfg.hermes?.home || envRef.HERMES_HOME);
  }

  function getBin() {
    if (hermesBinOverride) return { found: true, bin: hermesBinOverride };
    const cfg = store && typeof store.readConfig === 'function' ? store.readConfig() : {};
    const resolver = hermes && typeof hermes.resolveHermesBin === 'function' ? hermes.resolveHermesBin : resolveHermesBin;
    return resolver(cfg.hermes?.bin || envRef.HERMES_BIN || '');
  }

  function filePath() {
    return getRoutesPath(getHome(), explicitRoutesPath);
  }

  function load() {
    const target = filePath();
    assertNotSymlink(target);
    const detected = detectTmatWorkdir(store);
    if (!fs.existsSync(target)) {
      return mergeRoutes(null, detected);
    }
    const raw = JSON.parse(fs.readFileSync(target, 'utf8'));
    return mergeRoutes(raw, detected);
  }

  function save(routes) {
    const target = filePath();
    const next = mergeRoutes({ ...routes, updatedAt: new Date().toISOString() }, detectTmatWorkdir(store));
    writeJsonAtomic0600(target, next);
    return next;
  }

  function resolvePythonBin(workdir) {
    if (workdir) {
      const venv = path.join(workdir, '.venv', 'bin', 'python');
      if (fs.existsSync(venv)) return venv;
    }
    return 'python3';
  }

  async function getFilterSuggestions(routes) {
    const out = { pt: [], area: [] };
    const tmatApp = routes.apps.find((a) => a.id === 'tmat');
    if (tmatApp?.workdir && fs.existsSync(path.join(tmatApp.workdir, 'wa_harian.py'))) {
      const py = resolvePythonBin(tmatApp.workdir);
      const res = await execFilePromise(py, ['wa_harian.py', 'daftar-pt'], {
        cwd: tmatApp.workdir,
        timeout: 3000,
        maxBuffer: 64 * 1024,
        env: augmentedEnv(),
      });
      if (res.ok && res.stdout.trim()) {
        out.pt = [...new Set(res.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean))];
      }
    }
    const rkhApp = routes.apps.find((a) => a.id === 'rkh');
    if (rkhApp?.workdir) {
      out.area = readRkhAreasFromEnv(rkhApp.workdir);
    }
    return out;
  }

  async function getState() {
    const routes = load();
    const allowedSet = readAllowedWhatsAppUsers(getHome());
    const cron = readCrontab ? await readCrontab() : { available: false, entries: [], raw: '' };
    const legacyCrons = detectLegacyWaCrons(cron.entries || []);
    const suggestions = await getFilterSuggestions(routes);
    return {
      routesPath: filePath(),
      routes: {
        ...routes,
        apps: routes.apps.map((a) => ({
          ...a,
          scheduleTopics: getScheduleTopicsForApp(a),
        })),
        schedules: routes.schedules.map((s) => ({
          ...s,
          daysLabel: formatDaysLabel(s.days),
        })),
      },
      allowedPhones: [...allowedSet],
      timezone: getServerTimezoneInfo(),
      legacyCrons,
      cronAvailable: Boolean(cron.available),
      suggestions,
    };
  }

  function validateRecipientInput(body, routes) {
    const name = String(body?.name || '').trim().slice(0, 80);
    if (!name) return { error: 'Recipient name is required.' };
    const phone = normalizeWaPhone(body?.phone);
    if (!isValidIndoWaPhone(phone)) {
      return { error: 'WhatsApp number must be a valid Indonesian mobile number (08... or 628..., 10-15 digits).' };
    }
    const enabled = body?.enabled !== false;
    const notes = String(body?.notes || '').trim().slice(0, 200);
    const appMap = new Map(routes.apps.map((a) => [a.id, new Set((a.topics || []).map((t) => t.id))]));
    const subs = [];
    const seen = new Set();
    for (const rawSub of Array.isArray(body?.subscriptions) ? body.subscriptions : []) {
      const appId = String(rawSub?.appId || '').trim().toLowerCase();
      const topicId = String(rawSub?.topicId || '').trim().toLowerCase();
      if (!appMap.has(appId) || !appMap.get(appId).has(topicId)) {
        return { error: `Unknown subscription target: ${appId}/${topicId}` };
      }
      const key = `${appId}:${topicId}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const rawFilters = Array.isArray(rawSub?.filters)
        ? rawSub.filters
        : String(rawSub?.filters || '').split(',');
      const filters = [...new Set(rawFilters.map((f) => String(f || '').trim()).filter(Boolean))].slice(0, 30);
      subs.push({ appId, topicId, filters });
    }
    return { recipient: { name, phone, enabled, notes, subscriptions: subs } };
  }

  function addRecipient(body) {
    const routes = load();
    const checked = validateRecipientInput(body, routes);
    if (checked.error) return checked;
    if (routes.recipients.some((r) => r.phone === checked.recipient.phone)) {
      return { error: `Phone number ${checked.recipient.phone} already exists.` };
    }
    const item = {
      id: `rcpt_${crypto.randomBytes(4).toString('hex')}`,
      ...checked.recipient,
    };
    routes.recipients.push(item);
    save(routes);
    return { recipient: item };
  }

  function updateRecipient(id, body) {
    const routes = load();
    const idx = routes.recipients.findIndex((r) => r.id === id);
    if (idx < 0) return { notFound: true, error: 'Recipient not found.' };
    const checked = validateRecipientInput(body, routes);
    if (checked.error) return checked;
    if (routes.recipients.some((r, i) => i !== idx && r.phone === checked.recipient.phone)) {
      return { error: `Phone number ${checked.recipient.phone} already exists.` };
    }
    routes.recipients[idx] = { id, ...checked.recipient };
    save(routes);
    return { recipient: routes.recipients[idx] };
  }

  function deleteRecipient(id) {
    const routes = load();
    const idx = routes.recipients.findIndex((r) => r.id === id);
    if (idx < 0) return { notFound: true, error: 'Recipient not found.' };
    const [removed] = routes.recipients.splice(idx, 1);
    save(routes);
    return { removed };
  }

  function updateRkhPersonal(body) {
    const routes = load();
    const prevMode = routes.rkhPersonal.mode;
    const mode = String(body?.mode || 'off').trim().toLowerCase();
    if (!['off', 'override', 'live'].includes(mode)) {
      return { error: 'Mode must be off, override, or live.' };
    }
    const ov = normalizeWaPhone(body?.overridePhone || '');
    if (mode === 'override' && !isValidIndoWaPhone(ov)) {
      return { error: 'Override mode requires a valid Indonesian WhatsApp number (08... or 628...).' };
    }
    if (ov && !isValidIndoWaPhone(ov)) {
      return { error: 'Override phone number is not a valid Indonesian WhatsApp number.' };
    }
    const areasRaw = Array.isArray(body?.areas) ? body.areas : String(body?.areas || '').split(',');
    const excludeRaw = Array.isArray(body?.exclude) ? body.exclude : String(body?.exclude || '').split(',');
    routes.rkhPersonal = {
      mode,
      overridePhone: ov,
      areas: [...new Set(areasRaw.map((a) => String(a || '').trim().toUpperCase()).filter(Boolean))].slice(0, 30),
      exclude: [...new Set(excludeRaw.map((x) => String(x || '').trim()).filter(Boolean))].slice(0, 100),
    };
    save(routes);
    return { rkhPersonal: routes.rkhPersonal, modeChanged: prevMode !== mode, prevMode };
  }

  function addApp(body) {
    const routes = load();
    const id = String(body?.id || '').trim().toLowerCase();
    if (!ID_RE.test(id)) return { error: 'App ID must match [a-z0-9][a-z0-9_-]{1,31}.' };
    if (BUILTIN_IDS.has(id) || routes.apps.some((a) => a.id === id)) {
      return { error: `App ID "${id}" already exists or is reserved.` };
    }
    const name = String(body?.name || '').trim().slice(0, 60);
    if (!name) return { error: 'App name is required.' };
    const rawTopics = Array.isArray(body?.topics) ? body.topics : [];
    const topics = rawTopics
      .map((t) => ({
        id: String(t?.id || '').trim().toLowerCase(),
        label: String(t?.label || t?.id || '').trim().slice(0, 80),
        filterType: t?.filterType ? String(t.filterType).trim().slice(0, 24) : '',
      }))
      .filter((t) => TOPIC_ID_RE.test(t.id));
    if (!topics.length) return { error: 'At least one valid topic is required.' };
    const checkedCmd = validateSafeCommand({
      workdir: body?.workdir,
      command: body?.command,
      args: Array.isArray(body?.args) ? body.args : String(body?.args || '').split(/\s+/),
      testArgs: Array.isArray(body?.testArgs) ? body.testArgs : String(body?.testArgs || '').split(/\s+/),
    });
    if (!checkedCmd.ok) return { error: checkedCmd.error };
    const item = {
      id,
      name,
      builtin: false,
      workdir: checkedCmd.workdir,
      command: checkedCmd.command,
      args: checkedCmd.args,
      testArgs: checkedCmd.testArgs,
      topics,
    };
    routes.apps.push(item);
    save(routes);
    return { app: item };
  }

  function updateApp(id, body) {
    const routes = load();
    const idx = routes.apps.findIndex((a) => a.id === id);
    if (idx < 0) return { notFound: true, error: 'App not found.' };
    const current = routes.apps[idx];
    if (current.builtin) {
      if (current.id === 'server-monitor') {
        return { error: 'Server Monitor source does not require external paths.' };
      }
      const dir = String(body?.workdir ?? current.workdir).trim();
      if (dir) {
        if (!path.isAbsolute(dir)) return { error: 'Workdir must be an absolute path.' };
        try {
          const real = fs.realpathSync(dir);
          if (!fs.statSync(real).isDirectory()) return { error: 'Workdir is not a directory.' };
          current.workdir = real;
        } catch {
          return { error: `Workdir does not exist: ${dir}` };
        }
      } else {
        current.workdir = '';
      }
      routes.apps[idx] = current;
      save(routes);
      return { app: current };
    }

    const name = String(body?.name ?? current.name).trim().slice(0, 60);
    if (!name) return { error: 'App name is required.' };
    const rawTopics = Array.isArray(body?.topics) ? body.topics : current.topics;
    const topics = rawTopics
      .map((t) => ({
        id: String(t?.id || '').trim().toLowerCase(),
        label: String(t?.label || t?.id || '').trim().slice(0, 80),
        filterType: t?.filterType ? String(t.filterType).trim().slice(0, 24) : '',
      }))
      .filter((t) => TOPIC_ID_RE.test(t.id));
    if (!topics.length) return { error: 'At least one valid topic is required.' };
    const checkedCmd = validateSafeCommand({
      workdir: body?.workdir ?? current.workdir,
      command: body?.command ?? current.command,
      args: body?.args !== undefined
        ? (Array.isArray(body.args) ? body.args : String(body.args).split(/\s+/))
        : current.args,
      testArgs: body?.testArgs !== undefined
        ? (Array.isArray(body.testArgs) ? body.testArgs : String(body.testArgs).split(/\s+/))
        : current.testArgs,
    });
    if (!checkedCmd.ok) return { error: checkedCmd.error };
    routes.apps[idx] = {
      ...current,
      name,
      workdir: checkedCmd.workdir,
      command: checkedCmd.command,
      args: checkedCmd.args,
      testArgs: checkedCmd.testArgs,
      topics,
    };
    save(routes);
    return { app: routes.apps[idx] };
  }

  async function deleteApp(id) {
    if (BUILTIN_IDS.has(id)) return { error: 'Built-in apps cannot be deleted.' };
    const routes = load();
    const idx = routes.apps.findIndex((a) => a.id === id);
    if (idx < 0) return { notFound: true, error: 'App not found.' };
    const [removed] = routes.apps.splice(idx, 1);
    const prevSchedCount = routes.schedules.length;
    routes.schedules = routes.schedules.filter((s) => s.appId !== id);
    for (const r of routes.recipients) {
      r.subscriptions = r.subscriptions.filter((sub) => sub.appId !== id);
    }
    const saved = save(routes);
    if (saved.schedules.length !== prevSchedCount) {
      const sync = await syncSchedulesToCrontab(saved);
      return { removed, sync };
    }
    return { removed };
  }

  async function syncSchedulesToCrontab(routes) {
    if (!readCrontab || !writeCrontab) return { ok: true, skipped: true };
    const cron = await readCrontab();
    if (!cron.available) return { ok: false, error: cron.error || 'crontab unavailable.' };
    const kept = String(cron.raw || '')
      .split(/\r?\n/)
      .filter((line) => !line.includes(MANAGED_MARKER_PREFIX));
    while (kept.length && kept[kept.length - 1] === '') kept.pop();
    const managed = compileScheduleLines(routes.schedules, { nodeBin, dispatcherPath });
    const nextLines = [...kept, ...managed];
    const nextRaw = nextLines.length ? `${nextLines.join('\n')}\n` : '';
    const wr = await writeCrontab(nextRaw, store, cron.raw || '');
    return wr;
  }

  function validateScheduleInput(body, routes) {
    const appId = String(body?.appId || '').trim().toLowerCase();
    const app = routes.apps.find((a) => a.id === appId);
    if (!app || app.id === 'server-monitor') {
      return { error: 'Select a schedulable app (tmat, rkh, or custom app).' };
    }
    const validTopics = new Set(getScheduleTopicsForApp(app).map((t) => t.id));
    const topicId = String(body?.topicId || '').trim().toLowerCase();
    if (!validTopics.has(topicId)) {
      return { error: `Topic "${topicId}" is not schedulable for app "${appId}".` };
    }
    const days = String(body?.days || '1-6').trim();
    if (!DAYS_RE.test(days)) {
      return { error: 'Days must be valid cron day-of-week syntax (e.g. *, 1-6, 1-5, 1,3,5).' };
    }
    const rawTimes = Array.isArray(body?.times)
      ? body.times
      : String(body?.times || '').split(/[\s,;]+/);
    const times = [...new Set(rawTimes.map((t) => String(t || '').trim()).filter(Boolean))].sort();
    if (!times.length || times.length > 12 || !times.every((t) => TIME_RE.test(t))) {
      return { error: 'Provide 1 to 12 valid times in HH:MM format (00:00-23:59).' };
    }
    const slotPrefix = String(body?.slotPrefix || '').trim();
    if (!SLOT_PREFIX_RE.test(slotPrefix)) {
      return { error: 'Slot prefix may only contain letters, digits, hyphens, and underscores (max 24).' };
    }
    const label = String(body?.label || `${app.name} (${topicId})`).trim().slice(0, 80);
    const enabled = body?.enabled !== false;
    return { schedule: { label, appId, topicId, days, times, slotPrefix, enabled } };
  }

  async function addSchedule(body) {
    const routes = load();
    const checked = validateScheduleInput(body, routes);
    if (checked.error) return checked;
    const item = {
      id: `sched_${crypto.randomBytes(4).toString('hex')}`,
      ...checked.schedule,
    };
    routes.schedules.push(item);
    const saved = save(routes);
    const sync = await syncSchedulesToCrontab(saved);
    return { schedule: item, sync };
  }

  async function updateSchedule(id, body) {
    const routes = load();
    const idx = routes.schedules.findIndex((s) => s.id === id);
    if (idx < 0) return { notFound: true, error: 'Schedule not found.' };
    const checked = validateScheduleInput(body, routes);
    if (checked.error) return checked;
    routes.schedules[idx] = { id, ...checked.schedule };
    const saved = save(routes);
    const sync = await syncSchedulesToCrontab(saved);
    return { schedule: routes.schedules[idx], sync };
  }

  async function toggleSchedule(id) {
    const routes = load();
    const idx = routes.schedules.findIndex((s) => s.id === id);
    if (idx < 0) return { notFound: true, error: 'Schedule not found.' };
    routes.schedules[idx].enabled = !routes.schedules[idx].enabled;
    const saved = save(routes);
    const sync = await syncSchedulesToCrontab(saved);
    return { schedule: routes.schedules[idx], sync };
  }

  async function deleteSchedule(id) {
    const routes = load();
    const idx = routes.schedules.findIndex((s) => s.id === id);
    if (idx < 0) return { notFound: true, error: 'Schedule not found.' };
    const [removed] = routes.schedules.splice(idx, 1);
    const saved = save(routes);
    const sync = await syncSchedulesToCrontab(saved);
    return { removed, sync };
  }

  async function pauseLegacyCrons() {
    if (!readCrontab || !writeCrontab) return { ok: false, error: 'crontab unavailable.' };
    const cron = await readCrontab();
    if (!cron.available) return { ok: false, error: cron.error || 'crontab unavailable.' };
    const legacy = detectLegacyWaCrons(cron.entries || []);
    if (!legacy.length) return { ok: true, paused: 0 };
    const lines = String(cron.raw || '').split(/\r?\n/);
    if (lines.length && lines[lines.length - 1] === '') lines.pop();
    const idxSet = new Set(legacy.map((x) => x.index));
    for (const entry of legacy) {
      if (idxSet.has(entry.index) && lines[entry.index] !== undefined) {
        lines[entry.index] = `# [paused] ${entry.schedule} ${entry.command}`;
      }
    }
    const wr = await writeCrontab(`${lines.join('\n')}\n`, store, cron.raw || '');
    return { ok: wr.ok, paused: legacy.length, backupName: wr.backupName, error: wr.error };
  }

  async function sendWhatsAppText(phone, text, { timeoutMs = 25000 } = {}) {
    const norm = normalizeWaPhone(phone);
    if (!isValidIndoWaPhone(norm)) {
      return { ok: false, error: `Invalid WhatsApp number: ${phone}` };
    }
    const binInfo = getBin();
    if (!binInfo.found) {
      return { ok: false, error: 'Could not locate the hermes binary.' };
    }
    const safeText = redactSecrets(String(text || ''));
    const res = await execFilePromise(
      binInfo.bin,
      ['send', '--to', `whatsapp:${norm}`, '--json'],
      {
        input: safeText,
        timeout: timeoutMs,
        maxBuffer: 256 * 1024,
        env: augmentedEnv(),
      },
    );
    const combined = redactSecrets(`${res.stdout}\n${res.stderr}`.trim());
    const success = /"success"\s*:\s*true/.test(res.stdout);
    if (!success) {
      return { ok: false, error: combined.slice(0, 300) || `hermes exited ${res.code}`, output: combined.slice(0, 500) };
    }
    return { ok: true, output: combined.slice(0, 300) };
  }

  async function testRecipient(id, { mode = 'ping', appId = '', topicId = '' } = {}) {
    const routes = load();
    const rcpt = routes.recipients.find((r) => r.id === id);
    if (!rcpt) return { notFound: true, error: 'Recipient not found.' };
    const now = Date.now();
    const last = lastTestAtByPhone.get(rcpt.phone) || 0;
    if (cooldownMs > 0 && now - last < cooldownMs) {
      const waitSec = Math.ceil((cooldownMs - (now - last)) / 1000);
      return { ok: false, status: 429, error: `Please wait ${waitSec}s before sending another test to ${rcpt.name}.` };
    }
    const flightKey = `${rcpt.phone}:${mode}:${appId}`;
    if (inFlightKeys.has(flightKey)) {
      return { ok: false, status: 429, error: 'A test send is already running for this recipient.' };
    }
    inFlightKeys.add(flightKey);
    lastTestAtByPhone.set(rcpt.phone, now);

    try {
      const ranAt = new Date().toISOString();
      if (mode === 'ping') {
        const subLines = rcpt.subscriptions.length
          ? rcpt.subscriptions.map((s) => `- ${s.appId}/${s.topicId}${s.filters.length ? ` [${s.filters.join(', ')}]` : ' [semua]'}`).join('\n')
          : '- (belum ada langganan)';
        const msg = `[TEST PING] Server Monitor\nHalo ${rcpt.name}, koneksi WhatsApp bot berhasil.\n\nLangganan aktif:\n${subLines}`;
        const sent = await sendWhatsAppText(rcpt.phone, msg);
        return { ...sent, mode: 'ping', phone: rcpt.phone, name: rcpt.name, ranAt };
      }

      // mode === 'live'
      const app = routes.apps.find((a) => a.id === appId);
      if (!app) return { ok: false, status: 400, error: `Unknown app: ${appId}` };
      const binInfo = getBin();
      const baseEnv = {
        ...augmentedEnv(),
        WA_ROUTES_FILE: filePath(),
        HERMES: binInfo.found ? binInfo.bin : '',
        HERMES_ENV: path.join(getHome(), '.env'),
      };

      if (app.id === 'server-monitor') {
        const msg = `[TEST] Server Monitor (${topicId || 'watchdog'})\nHalo ${rcpt.name}, jalur alert WhatsApp dari Server Monitor siap digunakan.`;
        const sent = await sendWhatsAppText(rcpt.phone, msg);
        return { ...sent, mode: 'live', appId, topicId, phone: rcpt.phone, name: rcpt.name, ranAt };
      }

      if (app.id === 'tmat') {
        if (!app.workdir || !fs.existsSync(path.join(app.workdir, 'kirim_wa.sh'))) {
          return { ok: false, status: 400, error: 'TMAT workdir is not configured or kirim_wa.sh was not found.' };
        }
        const sub = rcpt.subscriptions.find((s) => s.appId === 'tmat' && s.topicId === 'laporan_harian');
        const filterPt = sub?.filters?.length ? sub.filters.join(',') : '';
        const res = await execFilePromise('bash', ['kirim_wa.sh'], {
          cwd: app.workdir,
          timeout: 45000,
          maxBuffer: 256 * 1024,
          env: {
            ...baseEnv,
            WA_NOMOR: rcpt.phone,
            WA_NO_STATE: '1',
            WA_ABAIKAN_BASI: '1',
            WA_FILTER_PT: filterPt,
          },
        });
        const out = redactSecrets(`${res.stdout}\n${res.stderr}`.trim()).slice(0, 1200);
        return { ok: res.ok, mode: 'live', appId, topicId, phone: rcpt.phone, name: rcpt.name, output: out, error: res.ok ? '' : (out || `exit ${res.code}`), ranAt };
      }

      if (app.id === 'rkh') {
        if (!app.workdir || !fs.existsSync(path.join(app.workdir, 'kirim_wa_rkh.sh'))) {
          return { ok: false, status: 400, error: 'RKH workdir is not configured or kirim_wa_rkh.sh was not found.' };
        }
        const rkhTopic = topicId || 'rekap_status';
        const rkhMode = rkhTopic === 'rekap_status' ? 'rekap' : 'pengingat';
        const res = await execFilePromise('bash', ['kirim_wa_rkh.sh', rkhMode, '--slot', 'test', '--paksa', '--abaikan-libur'], {
          cwd: app.workdir,
          timeout: 60000,
          maxBuffer: 256 * 1024,
          env: {
            ...baseEnv,
            RKH_WA_TEST_NOMOR: rcpt.phone,
            RKH_WA_TEST_TOPIC: rkhTopic,
            RKH_WA_NO_STATE: '1',
          },
        });
        const out = redactSecrets(`${res.stdout}\n${res.stderr}`.trim()).slice(0, 1200);
        return { ok: res.ok, mode: 'live', appId, topicId: rkhTopic, phone: rcpt.phone, name: rcpt.name, output: out, error: res.ok ? '' : (out || `exit ${res.code}`), ranAt };
      }

      // Custom app live test
      const checked = validateSafeCommand({
        workdir: app.workdir,
        command: app.command,
        args: app.args,
        testArgs: app.testArgs,
      });
      if (!checked.ok) return { ok: false, status: 400, error: checked.error };
      const res = await execFilePromise(checked.execBin, checked.testArgs, {
        cwd: checked.workdir,
        timeout: 45000,
        maxBuffer: 256 * 1024,
        env: {
          ...baseEnv,
          WA_TEST_NOMOR: rcpt.phone,
          WA_NO_STATE: '1',
          WA_APP_ID: app.id,
          WA_TOPIC_ID: topicId || (app.topics[0]?.id || ''),
        },
      });
      const out = redactSecrets(`${res.stdout}\n${res.stderr}`.trim()).slice(0, 1200);
      return { ok: res.ok, mode: 'live', appId, topicId, phone: rcpt.phone, name: rcpt.name, output: out, error: res.ok ? '' : (out || `exit ${res.code}`), ranAt };
    } finally {
      inFlightKeys.delete(flightKey);
    }
  }

  async function previewRkhPersonalDryRun() {
    const routes = load();
    const rkhApp = routes.apps.find((a) => a.id === 'rkh');
    if (!rkhApp?.workdir || !fs.existsSync(path.join(rkhApp.workdir, 'rkh_wa.py'))) {
      return { ok: false, error: 'RKH workdir is not configured or rkh_wa.py was not found.' };
    }
    const py = resolvePythonBin(rkhApp.workdir);
    const res = await execFilePromise(py, ['rkh_wa.py', 'pratinjau', 'pengingat', '--abaikan-libur'], {
      cwd: rkhApp.workdir,
      timeout: 30000,
      maxBuffer: 512 * 1024,
      env: { ...augmentedEnv(), WA_ROUTES_FILE: filePath() },
    });
    const text = redactSecrets(`${res.stdout}\n${res.stderr}`.trim()).slice(0, 6000);
    return { ok: res.ok, output: text, error: res.ok ? '' : (text || `exit ${res.code}`) };
  }

  async function runScheduleNow(id) {
    const routes = load();
    const sched = routes.schedules.find((s) => s.id === id);
    if (!sched) return { notFound: true, error: 'Schedule not found.' };
    const app = routes.apps.find((a) => a.id === sched.appId);
    if (!app) return { ok: false, error: `App not found: ${sched.appId}` };
    const flightKey = `sched:${id}`;
    if (inFlightKeys.has(flightKey)) return { ok: false, status: 429, error: 'Schedule is already running.' };
    inFlightKeys.add(flightKey);
    try {
      const binInfo = getBin();
      const env = {
        ...augmentedEnv(),
        WA_ROUTES_FILE: filePath(),
        HERMES: binInfo.found ? binInfo.bin : '',
        HERMES_ENV: path.join(getHome(), '.env'),
        WA_APP_ID: sched.appId,
        WA_TOPIC_ID: sched.topicId,
      };
      const slot = sched.slotPrefix ? `${sched.slotPrefix}_manual` : 'manual';
      let res;
      if (app.id === 'tmat') {
        if (!app.workdir || !fs.existsSync(path.join(app.workdir, 'kirim_wa.sh'))) {
          return { ok: false, error: 'TMAT workdir is not configured.' };
        }
        res = await execFilePromise('bash', ['kirim_wa.sh'], { cwd: app.workdir, timeout: 60000, maxBuffer: 256 * 1024, env });
      } else if (app.id === 'rkh') {
        if (!app.workdir || !fs.existsSync(path.join(app.workdir, 'kirim_wa_rkh.sh'))) {
          return { ok: false, error: 'RKH workdir is not configured.' };
        }
        res = await execFilePromise('bash', ['kirim_wa_rkh.sh', sched.topicId, '--slot', slot, '--paksa'], { cwd: app.workdir, timeout: 90000, maxBuffer: 256 * 1024, env });
      } else {
        const checked = validateSafeCommand(app);
        if (!checked.ok) return { ok: false, error: checked.error };
        res = await execFilePromise(checked.execBin, checked.args, { cwd: checked.workdir, timeout: 90000, maxBuffer: 256 * 1024, env });
      }
      const output = redactSecrets(`${res.stdout}\n${res.stderr}`.trim()).slice(0, 1500);
      return { ok: res.ok, output, error: res.ok ? '' : (output || `exit ${res.code}`) };
    } finally {
      inFlightKeys.delete(flightKey);
    }
  }

  async function dispatchMonitorAlert(topicId, title, lines = [], { skipKey = '' } = {}) {
    if (skipKey === 'service:hermes') return { ok: false, skipped: true };
    let routes;
    try {
      routes = load();
    } catch {
      return { ok: false, skipped: true };
    }
    const targets = routes.recipients.filter(
      (r) => r.enabled && r.subscriptions.some((s) => s.appId === 'server-monitor' && s.topicId === topicId),
    );
    if (!targets.length) return { ok: true, sent: 0 };
    const head = `*${redactSecrets(String(title || 'Server Monitor Alert'))}*`;
    const body = (lines || []).filter(Boolean).map((l) => redactSecrets(String(l))).join('\n');
    const text = body ? `${head}\n${body}` : head;
    let sent = 0;
    for (const rcpt of targets) {
      let r = { ok: false, error: '' };
      try {
        r = await sendWhatsAppText(rcpt.phone, text, { timeoutMs: 15000 });
      } catch (err) {
        r = { ok: false, error: err?.message || 'gagal mengirim' };
      }
      if (r.ok) sent += 1;
      if (store && typeof store.writeAudit === 'function') {
        try {
          store.writeAudit({
            actor: 'watchdog',
            ip: 'internal',
            action: 'wa.send',
            target: rcpt.phone,
            status: r.ok ? 'ok' : 'failed',
            detail: redactSecrets(`${topicId} | ${title}${r.ok ? '' : ` | ${r.error || 'gagal'}`}`),
          });
        } catch { /* ignore audit errors */ }
      }
    }
    return { ok: true, sent };
  }

  return {
    getRoutesPath: filePath,
    load,
    save,
    getState,
    addRecipient,
    updateRecipient,
    deleteRecipient,
    updateRkhPersonal,
    addApp,
    updateApp,
    deleteApp,
    addSchedule,
    updateSchedule,
    toggleSchedule,
    deleteSchedule,
    pauseLegacyCrons,
    syncSchedulesToCrontab,
    sendWhatsAppText,
    testRecipient,
    previewRkhPersonalDryRun,
    runScheduleNow,
    dispatchMonitorAlert,
  };
}

module.exports = {
  MANAGED_MARKER_PREFIX,
  SCHEDULE_ID_RE,
  normalizeWaPhone,
  isValidIndoWaPhone,
  getRoutesPath,
  writeJsonAtomic0600,
  readAllowedWhatsAppUsers,
  validateSafeCommand,
  compileScheduleLines,
  detectLegacyWaCrons,
  getServerTimezoneInfo,
  formatDaysLabel,
  createWaRoutesManager,
};
