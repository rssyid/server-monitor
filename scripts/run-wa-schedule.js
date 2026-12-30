#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  SCHEDULE_ID_RE,
  getRoutesPath,
  validateSafeCommand,
} = require('../lib/wa-routes');
const { augmentedEnv, defaultHermesHome, resolveHermesBin } = require('../lib/hermes');

function main() {
  const scheduleId = String(process.argv[2] || '').trim();
  if (!SCHEDULE_ID_RE.test(scheduleId)) {
    console.error(`Invalid schedule ID: ${scheduleId}`);
    return 2;
  }

  const hermesHome = defaultHermesHome(process.env.HERMES_HOME);
  const routesPath = getRoutesPath(hermesHome);
  if (!fs.existsSync(routesPath)) {
    console.error(`wa-routes.json not found at ${routesPath}`);
    return 0;
  }
  const st = fs.lstatSync(routesPath);
  if (st.isSymbolicLink()) {
    console.error(`Refusing to follow symlink: ${routesPath}`);
    return 2;
  }

  const routes = JSON.parse(fs.readFileSync(routesPath, 'utf8'));
  const sched = (routes.schedules || []).find((s) => s && s.id === scheduleId);
  if (!sched || sched.enabled === false) {
    return 0;
  }
  const app = (routes.apps || []).find((a) => a && a.id === sched.appId);
  if (!app || app.id === 'server-monitor') {
    console.error(`Schedule app not runnable: ${sched.appId}`);
    return 2;
  }

  const hermesBin = resolveHermesBin(process.env.HERMES_BIN || '');
  const now = new Date();
  const hhmm = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Jakarta',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(now).replace(':', '');
  const slot = sched.slotPrefix ? `${sched.slotPrefix}_${hhmm}` : hhmm;

  const env = {
    ...augmentedEnv(),
    WA_ROUTES_FILE: routesPath,
    HERMES: hermesBin.found ? hermesBin.bin : '',
    HERMES_ENV: path.join(hermesHome, '.env'),
    WA_APP_ID: sched.appId,
    WA_TOPIC_ID: sched.topicId,
  };

  let execBin = '';
  let args = [];
  let cwd = '';

  if (app.id === 'tmat') {
    if (!app.workdir || !fs.existsSync(path.join(app.workdir, 'kirim_wa.sh'))) {
      console.error('TMAT workdir missing or kirim_wa.sh not found.');
      return 2;
    }
    cwd = fs.realpathSync(app.workdir);
    execBin = 'bash';
    args = ['kirim_wa.sh'];
  } else if (app.id === 'rkh') {
    if (!app.workdir || !fs.existsSync(path.join(app.workdir, 'kirim_wa_rkh.sh'))) {
      console.error('RKH workdir missing or kirim_wa_rkh.sh not found.');
      return 2;
    }
    cwd = fs.realpathSync(app.workdir);
    execBin = 'bash';
    args = ['kirim_wa_rkh.sh', sched.topicId, '--slot', slot];
  } else {
    const checked = validateSafeCommand(app);
    if (!checked.ok) {
      console.error(`Invalid custom app config: ${checked.error}`);
      return 2;
    }
    cwd = checked.workdir;
    execBin = checked.execBin;
    args = checked.args;
  }

  const res = spawnSync(execBin, args, {
    cwd,
    env,
    shell: false,
    stdio: 'inherit',
  });
  if (res.error) {
    console.error(res.error.message);
    return 1;
  }
  return typeof res.status === 'number' ? res.status : 1;
}

process.exit(main());
