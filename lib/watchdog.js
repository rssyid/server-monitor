'use strict';

const CHANNEL_BAD_RE = /fatal|error|disconnected|failed|offline/i;

function createWatchdog({
  store,
  pm2,
  hermes,
  caddy,
  prober,
  notify,
  waRoutes = null,
  envRef = process.env,
  warmupMs = 15000,
  startedAtMs = Date.now(),
}) {
  const persisted = store.readWatchdogState();
  const state = {
    alerts: persisted.alerts || {},
    history: persisted.history || [],
    lastCheckAt: persisted.lastCheckAt || null,
    lastSslCheckAt: persisted.lastSslCheckAt || null,
  };
  const streaks = new Map();
  const pm2RestartSamples = new Map(); // name -> [{ t, restarts }]
  const autoHealAttempts = []; // timestamps in ms within last hour

  function persist() {
    try {
      store.writeWatchdogState(state);
    } catch {
      /* ignore write errors during transient disk pressure */
    }
  }

  function pushHistory(event) {
    state.history.push(event);
    if (state.history.length > 50) {
      state.history = state.history.slice(-50);
    }
  }

  function isSnoozed(nowMs = Date.now()) {
    const until = Number(store.readConfig().watchdog?.snoozedUntil || 0);
    return until > nowMs;
  }

  function snooze(minutes, nowMs = Date.now()) {
    const mins = Math.max(0, Math.min(1440, Math.round(Number(minutes) || 0)));
    const cfg = store.readConfig();
    cfg.watchdog.snoozedUntil = mins > 0 ? nowMs + mins * 60 * 1000 : 0;
    store.writeConfig(cfg);
    return cfg.watchdog.snoozedUntil;
  }

  function clearSnooze() {
    return snooze(0);
  }

  function canAutoHeal(nowMs, maxPerHour) {
    const cutoff = nowMs - 60 * 60 * 1000;
    while (autoHealAttempts.length && autoHealAttempts[0] < cutoff) {
      autoHealAttempts.shift();
    }
    return autoHealAttempts.length < maxPerHour;
  }

  function recordAutoHeal(nowMs) {
    autoHealAttempts.push(nowMs);
  }

  function buildAlertReplyMarkup(key, pm2Name = '') {
    if (key === 'service:hermes') {
      return {
        inline_keyboard: [
          [
            { text: 'Restart Hermes', callback_data: 'bot:act:hermes:restart' },
            { text: 'Logs', callback_data: 'bot:view:logs:hermes' },
          ],
          [
            { text: 'Snooze 1h', callback_data: 'bot:snooze:60' },
            { text: 'Status', callback_data: 'bot:view:status' },
          ],
        ],
      };
    }
    if (pm2Name && /^[a-zA-Z0-9._-]{1,40}$/.test(pm2Name)) {
      return {
        inline_keyboard: [
          [
            { text: `Restart ${pm2Name}`, callback_data: `bot:act:pm2:restart:${pm2Name}` },
            { text: 'Logs', callback_data: `bot:view:logs:pm2:${pm2Name}` },
          ],
          [
            { text: 'Snooze 1h', callback_data: 'bot:snooze:60' },
            { text: 'Status', callback_data: 'bot:view:status' },
          ],
        ],
      };
    }
    return {
      inline_keyboard: [[
        { text: 'Status', callback_data: 'bot:view:status' },
        { text: 'Snooze 1h', callback_data: 'bot:snooze:60' },
      ]],
    };
  }

  function maybeAutoHeal({ key, target, type, pm2Name, nowMs, cfg }) {
    if (isSnoozed(nowMs)) return;
    const maxPerHour = Number(cfg.watchdog?.autoHealMaxPerHour) || 3;
    if (type === 'hermes' && cfg.watchdog?.autoHealHermes && hermes && typeof hermes.runGatewayAction === 'function') {
      if (!canAutoHeal(nowMs, maxPerHour)) return;
      recordAutoHeal(nowMs);
      const home = hermes.defaultHermesHome ? hermes.defaultHermesHome(cfg.hermes?.home) : undefined;
      hermes.runGatewayAction('restart', { bin: cfg.hermes?.bin || '', hermesHome: home })
        .then((res) => {
          try {
            store.writeAudit({
              actor: 'watchdog-autoheal',
              ip: 'internal',
              action: 'watchdog.auto_heal',
              target: 'hermes',
              status: res.ok ? 'ok' : 'failed',
              detail: res.ok ? `Auto-restarted Hermes (${res.gateway?.state || 'ok'})` : (res.stderr || 'failed'),
            });
          } catch { /* ignore */ }
          if (notify) {
            notify.sendMessage(notify.formatEvent(
              `AUTO-HEAL: Hermes restart ${res.ok ? 'OK' : 'FAILED'}`,
              [`Trigger: ${key}`, `State: ${res.gateway?.state || 'unknown'}`],
            )).catch(() => {});
          }
        })
        .catch(() => {});
    } else if (type === 'pm2' && pm2Name && cfg.watchdog?.autoHealPm2 && pm2 && typeof pm2.controlProcess === 'function') {
      if (!canAutoHeal(nowMs, maxPerHour)) return;
      recordAutoHeal(nowMs);
      pm2.controlProcess(pm2Name, 'restart', { bin: envRef.PM2_BIN || '' })
        .then((res) => {
          try {
            store.writeAudit({
              actor: 'watchdog-autoheal',
              ip: 'internal',
              action: 'watchdog.auto_heal',
              target: target || pm2Name,
              status: res.ok ? 'ok' : 'failed',
              detail: res.ok ? `Auto-restarted PM2 ${pm2Name}` : (res.error || 'failed'),
            });
          } catch { /* ignore */ }
          if (notify) {
            notify.sendMessage(notify.formatEvent(
              `AUTO-HEAL: PM2 ${pm2Name} restart ${res.ok ? 'OK' : 'FAILED'}`,
              [`Trigger: ${key}`, res.error || 'Restart completed'],
            )).catch(() => {});
          }
        })
        .catch(() => {});
    }
  }

  function applySignal({ key, title, failing, detail, sustainMs, cooldownMs, notifyRecovery, nowMs, pm2Name = '', onFirstAlert = null }) {
    const existing = state.alerts[key] || { active: false, lastNotifiedAt: 0, sinceAt: 0, title, detail: '' };
    const snoozed = isSnoozed(nowMs);
    let changed = false;

    if (failing) {
      const firstSeen = streaks.get(key) ?? nowMs;
      if (!streaks.has(key)) streaks.set(key, firstSeen);

      if (nowMs - firstSeen >= sustainMs) {
        const wasInactive = !existing.active;
        const shouldNotify = !snoozed && (wasInactive || (nowMs - (existing.lastNotifiedAt || 0) >= cooldownMs));
        existing.title = title;
        existing.detail = detail;
        if (wasInactive) {
          existing.active = true;
          existing.sinceAt = firstSeen;
          changed = true;
        }
        if (shouldNotify) {
          existing.lastNotifiedAt = nowMs;
          changed = true;
          pushHistory({ ts: nowMs, key, type: 'alert', title, detail });
          try {
            store.writeAudit({ actor: 'watchdog', ip: 'internal', action: 'watchdog.alert', target: key, status: 'high', detail });
          } catch { /* ignore */ }
          if (notify) {
            const msg = notify.formatEvent(`WATCHDOG ALERT: ${title}`, [detail, `Key: ${key}`]);
            const markup = buildAlertReplyMarkup(key, pm2Name);
            Promise.resolve(notify.sendMessage(msg, { replyMarkup: markup })).catch(() => {});
          }
          if (waRoutes && typeof waRoutes.dispatchMonitorAlert === 'function') {
            Promise.resolve(waRoutes.dispatchMonitorAlert('watchdog', `WATCHDOG ALERT: ${title}`, [detail, `Key: ${key}`], { skipKey: key })).catch(() => {});
          }
          if (wasInactive && typeof onFirstAlert === 'function') {
            onFirstAlert();
          }
        }
        state.alerts[key] = existing;
      }
    } else {
      streaks.delete(key);
      if (existing.active) {
        existing.active = false;
        existing.detail = detail || 'Returned to normal';
        existing.recoveredAt = nowMs;
        state.alerts[key] = existing;
        changed = true;
        pushHistory({ ts: nowMs, key, type: 'recovered', title, detail: existing.detail });
        try {
          store.writeAudit({ actor: 'watchdog', ip: 'internal', action: 'watchdog.recovered', target: key, status: 'ok', detail: existing.detail });
        } catch { /* ignore */ }
        if (notify && notifyRecovery && !snoozed) {
          Promise.resolve(notify.sendMessage(
            notify.formatEvent(`WATCHDOG RECOVERED: ${title}`, [existing.detail, `Key: ${key}`]),
          )).catch(() => {});
        }
        if (waRoutes && typeof waRoutes.dispatchMonitorAlert === 'function' && notifyRecovery && !snoozed) {
          Promise.resolve(waRoutes.dispatchMonitorAlert('watchdog', `WATCHDOG RECOVERED: ${title}`, [existing.detail, `Key: ${key}`], { skipKey: key })).catch(() => {});
        }
      }
    }

    return changed;
  }

  function evaluateMetricsAndGateway(snapshot, nowMs = Date.now()) {
    const cfg = store.readConfig();
    if (!cfg.watchdog.enabled) return { skipped: true };
    if (warmupMs > 0 && nowMs - startedAtMs < warmupMs) return { skipped: true, warmup: true };

    const metricSustainMs = cfg.watchdog.metricSustainSec * 1000;
    const serviceSustainMs = cfg.watchdog.serviceSustainSec * 1000;
    const cooldownMs = cfg.watchdog.cooldownMin * 60 * 1000;
    const notifyRecovery = Boolean(cfg.watchdog.notifyRecovery);
    const thresholds = snapshot?.thresholds || cfg.thresholds;
    let dirty = false;

    const checks = [
      { key: 'metric:cpu', label: 'CPU', value: snapshot?.cpu?.value, limit: thresholds.cpu?.high },
      { key: 'metric:ram', label: 'Memory', value: snapshot?.ram?.percent, limit: thresholds.ram?.high },
      { key: 'metric:swap', label: 'Swap', value: snapshot?.swap?.percent, limit: thresholds.swap?.high },
      { key: 'metric:disk', label: 'Disk', value: snapshot?.disk?.percent, limit: thresholds.disk?.high },
    ];

    for (const c of checks) {
      if (!Number.isFinite(c.value) || !Number.isFinite(c.limit)) continue;
      const failing = c.value >= c.limit;
      if (applySignal({
        key: c.key,
        title: `${c.label} high`,
        failing,
        detail: failing ? `${c.label} at ${c.value}% (high limit ${c.limit}%)` : `${c.label} back to ${c.value}%`,
        sustainMs: metricSustainMs,
        cooldownMs,
        notifyRecovery,
        nowMs,
      })) dirty = true;
    }

    const gw = snapshot?.gateway;
    if (gw) {
      const gwBad = gw.state !== 'running';
      if (applySignal({
        key: 'service:hermes',
        title: 'Hermes gateway down',
        failing: gwBad,
        detail: gwBad ? `State: ${gw.state} (${gw.detail || 'unavailable'})` : `Running (pid ${gw.pid ?? 'ok'})`,
        sustainMs: serviceSustainMs,
        cooldownMs,
        notifyRecovery,
        nowMs,
        onFirstAlert: () => maybeAutoHeal({ key: 'service:hermes', type: 'hermes', nowMs, cfg }),
      })) dirty = true;

      for (const ch of ['telegram', 'whatsapp']) {
        const val = gw[ch];
        if (!val) continue;
        const chBad = CHANNEL_BAD_RE.test(String(val));
        const label = ch === 'telegram' ? 'Telegram' : 'WhatsApp';
        if (applySignal({
          key: `channel:${ch}`,
          title: `Hermes ${label} channel error`,
          failing: chBad,
          detail: `${label} state: ${val}`,
          sustainMs: serviceSustainMs,
          cooldownMs,
          notifyRecovery,
          nowMs,
        })) dirty = true;
      }
    }

    state.lastCheckAt = nowMs;
    if (dirty) persist();
    return { skipped: false, dirty };
  }

  async function evaluatePm2(nowMs = Date.now()) {
    const cfg = store.readConfig();
    if (!cfg.watchdog.enabled || !pm2) return { skipped: true };
    if (warmupMs > 0 && nowMs - startedAtMs < warmupMs) return { skipped: true, warmup: true };

    const listing = await pm2.listProcesses({ bin: envRef.PM2_BIN || '' });
    if (!listing.available) return { skipped: true, reason: listing.error };

    const serviceSustainMs = cfg.watchdog.serviceSustainSec * 1000;
    const cooldownMs = cfg.watchdog.cooldownMin * 60 * 1000;
    const notifyRecovery = Boolean(cfg.watchdog.notifyRecovery);
    const loopCount = cfg.watchdog.pm2RestartLoopCount;
    const loopWindowMs = cfg.watchdog.pm2RestartWindowMin * 60 * 1000;
    let dirty = false;

    for (const proc of listing.processes) {
      const bad = proc.status === 'errored' || proc.status === 'stopped';
      if (applySignal({
        key: `pm2:${proc.name}`,
        title: `PM2 ${proc.name} ${proc.status}`,
        failing: bad,
        detail: bad ? `Process "${proc.name}" is ${proc.status} (restarts: ${proc.restarts})` : `Process "${proc.name}" is online`,
        sustainMs: serviceSustainMs,
        cooldownMs,
        notifyRecovery,
        nowMs,
        pm2Name: proc.name,
        onFirstAlert: !proc.isSelf
          ? () => maybeAutoHeal({ key: `pm2:${proc.name}`, target: proc.name, type: 'pm2', pm2Name: proc.name, nowMs, cfg })
          : null,
      })) dirty = true;

      // Restart loop detection via restart counter delta over sliding window
      const samples = pm2RestartSamples.get(proc.name) || [];
      samples.push({ t: nowMs, restarts: Number(proc.restarts) || 0 });
      const trimmed = samples.filter((s) => nowMs - s.t <= loopWindowMs);
      pm2RestartSamples.set(proc.name, trimmed);
      if (trimmed.length >= 2) {
        const delta = trimmed[trimmed.length - 1].restarts - trimmed[0].restarts;
        const looping = delta >= loopCount;
        if (applySignal({
          key: `pm2-loop:${proc.name}`,
          title: `PM2 ${proc.name} restart loop`,
          failing: looping,
          detail: looping
            ? `${delta} restarts in last ${cfg.watchdog.pm2RestartWindowMin}m`
            : `Stable (${delta} restarts in window)`,
          sustainMs: 0,
          cooldownMs,
          notifyRecovery,
          nowMs,
          pm2Name: proc.name,
        })) dirty = true;
      }
    }

    state.lastCheckAt = nowMs;
    if (dirty) persist();
    return { skipped: false, dirty };
  }

  async function evaluateSsl(nowMs = Date.now()) {
    const cfg = store.readConfig();
    if (!cfg.watchdog.enabled || !caddy || !prober) return { skipped: true };

    const caddyInfo = caddy.readCaddyRoutes(cfg.caddy.caddyfilePath || envRef.CADDYFILE_PATH || '/etc/caddy/Caddyfile');
    const domains = [];
    for (const r of caddyInfo.routes || []) {
      for (const d of r.domains || []) domains.push(d);
    }
    if (!domains.length) {
      state.lastSslCheckAt = nowMs;
      persist();
      return { skipped: false, checked: 0 };
    }

    const probes = await prober.probeAll(domains, { forceRefresh: true });
    const warnDays = cfg.watchdog.sslWarnDays;
    const cooldownMs = cfg.watchdog.cooldownMin * 60 * 1000;
    const notifyRecovery = Boolean(cfg.watchdog.notifyRecovery);
    let dirty = false;

    for (const d of domains) {
      const p = probes[d];
      const tls = p?.tls;
      if (!tls) continue;
      const days = tls.daysRemaining;
      const failing = days === null || days === undefined || days <= warnDays;
      const detail = failing
        ? (days === null || days === undefined ? `TLS error on ${d}: ${tls.error || 'unknown'}` : `${d} expires in ${days}d (warn <= ${warnDays}d)`)
        : `${d} valid for ${days}d`;
      if (applySignal({
        key: `ssl:${d}`,
        title: `SSL expiring: ${d}`,
        failing,
        detail,
        sustainMs: 0,
        cooldownMs,
        notifyRecovery,
        nowMs,
      })) dirty = true;
    }

    state.lastSslCheckAt = nowMs;
    persist();
    return { skipped: false, checked: domains.length, dirty };
  }

  function getStatus(nowMs = Date.now()) {
    const cfg = store.readConfig();
    const snoozedUntil = Number(cfg.watchdog.snoozedUntil || 0);
    const activeAlerts = Object.entries(state.alerts)
      .filter(([, v]) => v && v.active)
      .map(([key, v]) => ({ key, title: v.title, detail: v.detail, sinceAt: v.sinceAt, lastNotifiedAt: v.lastNotifiedAt }));
    return {
      enabled: Boolean(cfg.watchdog.enabled),
      snoozed: snoozedUntil > nowMs,
      snoozedUntil: snoozedUntil > nowMs ? snoozedUntil : 0,
      config: cfg.watchdog,
      activeAlerts,
      history: state.history.slice().reverse(),
      lastCheckAt: state.lastCheckAt,
      lastSslCheckAt: state.lastSslCheckAt,
    };
  }

  return {
    evaluateMetricsAndGateway,
    evaluatePm2,
    evaluateSsl,
    isSnoozed,
    snooze,
    clearSnooze,
    getStatus,
  };
}

module.exports = { createWatchdog };
