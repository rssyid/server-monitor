'use strict';

(function () {
  const byId = (id) => document.getElementById(id);
  const GB = () => window.GateBoard;
  const TABS = ['overview', 'apps', 'hermes', 'configs', 'network', 'audit'];
  const SENSITIVE_RE = /(TOKEN|SECRET|KEY|PASS|PWD|AUTH|PRIVATE|COOKIE|CREDENTIAL|DATABASE_URL|DSN|WEBHOOK)/i;

  const state = {
    authenticated: false,
    username: null,
    configured: false,
    httpWarning: false,
    advisoryDismissed: false,
    tab: 'overview',
    range: '5m',
    appsData: null,
    hermesData: null,
    hermesLogTimer: null,
    configsList: [],
    activeConfig: null,
    configMode: 'kv',
    revealSecrets: false,
    networkData: null,
    settingsData: null,
    extraConfigsDraft: [],
    activeSse: null,
    confirmResolver: null,
    confirmMode: 'default',
  };

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = String(v);
      else if (k.startsWith('data-')) node.setAttribute(k, String(v));
      else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
      else if (v === true) node.setAttribute(k, '');
      else node.setAttribute(k, String(v));
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined || child === false) continue;
      node.append(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function showBanner(text, kind = 'high') {
    const bar = byId('cc-banner');
    byId('cc-banner-text').textContent = text;
    bar.dataset.state = kind;
    bar.hidden = false;
  }

  function hideBanner() {
    byId('cc-banner').hidden = true;
  }

  function makeBadge(label, badgeState = 'idle') {
    return el('span', { class: 'badge', 'data-state': badgeState, text: label });
  }

  function formatTs(ts) {
    if (!ts) return 'n/a';
    try {
      return `${GB().dayClock.format(new Date(ts))} WIB`;
    } catch {
      return new Date(ts).toISOString();
    }
  }

  function renderSkeletonRows(container, count = 3) {
    container.replaceChildren();
    for (let i = 0; i < count; i += 1) {
      container.append(el('div', { class: 'skeleton-row' }, [
        el('div', { class: 'skeleton-line' }),
        el('div', { class: 'skeleton-line sm' }),
        el('div', { class: 'skeleton-line sm' }),
      ]));
    }
  }

  function setButtonBusy(btn, busy, busyLabel) {
    if (!btn) return;
    if (busy) {
      if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
      btn.setAttribute('aria-busy', 'true');
      btn.disabled = true;
      if (busyLabel) btn.textContent = busyLabel;
    } else {
      btn.removeAttribute('aria-busy');
      btn.disabled = false;
      if (btn.dataset.origLabel) {
        btn.textContent = btn.dataset.origLabel;
        delete btn.dataset.origLabel;
      }
    }
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const headers = new Headers(options.headers || {});
    if (method !== 'GET' && method !== 'HEAD') {
      headers.set('X-Requested-With', 'server-monitor');
      if (options.body && typeof options.body !== 'string' && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
    }
    const fetchOpts = {
      method,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
    };
    if (options.body !== undefined) {
      fetchOpts.body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
    }

    const res = await fetch(url, fetchOpts);
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }

    if (res.status === 401 && url !== '/api/auth/login') {
      applyAuthState({ authenticated: false, username: null, configured: state.configured, httpWarning: state.httpWarning });
      openSigninDialog('Session expired. Sign in again to continue.');
      const err = new Error(data?.error || 'Session expired.');
      err.status = 401;
      err.data = data;
      throw err;
    }

    if (!res.ok) {
      const err = new Error(data?.error || `Request failed (HTTP ${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // ── Confirm & Sign-in Dialogs ─────────────────────────────────────────

  function openConfirm({ title, desc, cmd = '', confirmLabel = 'Confirm', danger = false, showForce = false }) {
    const dlg = byId('confirm-dialog');
    byId('confirm-title').textContent = title;
    byId('confirm-desc').textContent = desc;
    const cmdEl = byId('confirm-cmd');
    if (cmd) {
      cmdEl.textContent = cmd;
      cmdEl.hidden = false;
    } else {
      cmdEl.hidden = true;
    }
    const forceWrap = byId('confirm-force-wrap');
    const forceCb = byId('confirm-force');
    forceCb.checked = false;
    forceWrap.hidden = !showForce;

    const submitBtn = byId('confirm-submit');
    submitBtn.textContent = confirmLabel;
    submitBtn.className = danger ? 'btn btn-danger-solid' : 'btn btn-primary';

    return new Promise((resolve) => {
      state.confirmResolver = resolve;
      dlg.showModal();
    });
  }

  function closeConfirm(accepted) {
    const dlg = byId('confirm-dialog');
    const forcePull = byId('confirm-force').checked;
    if (dlg.open) dlg.close();
    if (state.confirmResolver) {
      const fn = state.confirmResolver;
      state.confirmResolver = null;
      fn(accepted ? { confirmed: true, forcePull } : { confirmed: false, forcePull: false });
    }
  }

  function openSigninDialog(msg = '') {
    const dlg = byId('signin-dialog');
    const errEl = byId('login-error');
    if (msg) {
      errEl.textContent = msg;
      errEl.hidden = false;
    } else if (!state.configured) {
      errEl.textContent = 'Auth is not configured yet. Run npm run setup-auth on the VPS and restart server-monitor.';
      errEl.hidden = false;
    } else {
      errEl.hidden = true;
    }
    if (!dlg.open) dlg.showModal();
    setTimeout(() => byId('login-username').focus(), 20);
  }

  function closeSigninDialog() {
    const dlg = byId('signin-dialog');
    if (dlg.open) dlg.close();
  }

  // ── Auth State & Navigation ───────────────────────────────────────────

  function applyAuthState(me) {
    state.authenticated = Boolean(me.authenticated);
    state.username = me.username || null;
    state.configured = Boolean(me.configured);
    state.httpWarning = Boolean(me.httpWarning);

    byId('signin-btn').hidden = state.authenticated;
    byId('auth-user-bar').hidden = !state.authenticated;
    if (state.username) byId('auth-username').textContent = state.username;

    byId('top-nav').hidden = !state.authenticated;
    byId('gw-quick-restart').hidden = !state.authenticated;
    byId('range-switcher').hidden = !state.authenticated;
    byId('overview-strip-wrap').hidden = !state.authenticated;
    byId('http-advisory').hidden = !(state.authenticated && state.httpWarning && !state.advisoryDismissed);

    if (!state.authenticated) {
      stopHermesLogTimer();
      closeDeployStream();
      state.range = '5m';
      GB().setRangeData('5m', null);
      switchTab('overview', false);
    }
  }

  function switchTab(nextTab, updateHash = true) {
    const target = state.authenticated && TABS.includes(nextTab) ? nextTab : 'overview';
    state.tab = target;

    for (const tab of TABS) {
      const view = byId(`view-${tab}`);
      if (view) view.hidden = tab !== target;
      const btn = document.querySelector(`.nav-tab[data-tab="${tab}"]`);
      if (btn) {
        if (tab === target) btn.setAttribute('aria-current', 'page');
        else btn.removeAttribute('aria-current');
      }
    }

    if (updateHash) {
      const desired = target === 'overview' ? '#overview' : `#${target}`;
      if (window.location.hash !== desired) window.history.replaceState(null, '', desired);
    }

    if (target !== 'hermes') stopHermesLogTimer();

    if (!state.authenticated) return;
    hideBanner();

    if (target === 'overview') {
      loadOverviewSummary();
      if (state.range !== '5m') loadRangeMetrics(state.range);
    } else if (target === 'apps') {
      loadApps();
    } else if (target === 'hermes') {
      loadHermes();
    } else if (target === 'configs') {
      loadConfigList();
    } else if (target === 'network') {
      loadNetwork(false);
    } else if (target === 'audit') {
      loadAuditAndSettings();
    }
  }

  // ── Overview Extensions ───────────────────────────────────────────────

  async function loadRangeMetrics(range) {
    state.range = range;
    for (const btn of document.querySelectorAll('#range-switcher .range-btn')) {
      btn.setAttribute('aria-pressed', btn.dataset.range === range ? 'true' : 'false');
    }
    if (range === '5m') {
      GB().setRangeData('5m', null);
      return;
    }
    try {
      const data = await apiFetch(`/api/admin/metrics?range=${encodeURIComponent(range)}`);
      GB().setRangeData(range, data);
    } catch (err) {
      showBanner(`Could not load ${range} metrics: ${err.message}`);
    }
  }

  async function loadOverviewSummary() {
    if (!state.authenticated) return;
    try {
      const [appsRes, netRes] = await Promise.all([
        apiFetch('/api/admin/apps?skipProbes=1'),
        apiFetch('/api/admin/metrics?range=5m'),
      ]);
      const apps = appsRes.apps || [];
      const appsOnline = apps.filter((a) => a.pm2 ? a.pm2.status === 'online' : a.restartType !== 'pm2').length;
      const pm2All = [
        ...apps.filter((a) => a.pm2).map((a) => a.pm2),
        ...(appsRes.discovered?.pm2 || []),
      ];
      const pm2Online = pm2All.filter((p) => p.status === 'online').length;
      const caddyCount = (appsRes.discovered?.caddy?.length || 0) + apps.filter((a) => a.caddyDomain).length;

      byId('ov-apps').textContent = `${appsOnline} / ${apps.length}`;
      byId('ov-pm2').textContent = appsRes.pm2Available ? `${pm2Online} / ${pm2All.length}` : 'unavailable';
      byId('ov-net').textContent = `${GB().fmtRate(netRes.net.rxBps)} / ${GB().fmtRate(netRes.net.txBps)}`;
      byId('ov-caddy').textContent = appsRes.caddyAvailable ? `${caddyCount} routes` : 'unavailable';
    } catch {
      /* keep prior summary values */
    }
  }

  // ── Apps & Deploy ─────────────────────────────────────────────────────

  function closeDeployStream() {
    if (state.activeSse) {
      state.activeSse.close();
      state.activeSse = null;
    }
  }

  function openInlineConsole(title, badgeLabel = 'READY', badgeState = 'idle', initialText = '') {
    const panel = byId('apps-console');
    byId('apps-console-title').textContent = title;
    const badge = byId('apps-console-badge');
    badge.textContent = badgeLabel;
    badge.dataset.state = badgeState;
    const out = byId('apps-console-output');
    out.textContent = initialText;
    panel.hidden = false;
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function appendConsoleLine(line) {
    const out = byId('apps-console-output');
    out.textContent += (out.textContent ? '\n' : '') + line;
    out.scrollTop = out.scrollHeight;
  }

  function followDeployStream(deployId, appName) {
    closeDeployStream();
    openInlineConsole(`Deploy: ${appName} (${deployId})`, 'RUNNING', 'watch', '');
    const es = new EventSource(`/api/admin/deploys/${encodeURIComponent(deployId)}/stream`);
    state.activeSse = es;

    es.addEventListener('line', (evt) => {
      try {
        const data = JSON.parse(evt.data);
        appendConsoleLine(data.line);
      } catch {
        appendConsoleLine(evt.data);
      }
    });

    es.addEventListener('done', (evt) => {
      let rec = null;
      try { rec = JSON.parse(evt.data); } catch { /* ignore */ }
      const badge = byId('apps-console-badge');
      if (rec?.status === 'success') {
        badge.textContent = rec.selfRestart ? 'RESTARTING' : 'SUCCESS';
        badge.dataset.state = rec.selfRestart ? 'watch' : 'ok';
        if (rec.selfRestart) {
          appendConsoleLine('Server is restarting itself. Reconnecting stats in a few seconds...');
        }
      } else {
        badge.textContent = 'FAILED';
        badge.dataset.state = 'high';
      }
      closeDeployStream();
      setTimeout(() => {
        if (state.tab === 'apps') loadApps();
        GB().refreshStats();
      }, rec?.selfRestart ? 4000 : 800);
    });

    es.onerror = () => {
      const badge = byId('apps-console-badge');
      if (badge.textContent === 'RUNNING') {
        appendConsoleLine('[stream disconnected — check Audit > Recent deploys for final log]');
      }
      closeDeployStream();
    };
  }

  async function loadApps() {
    const managedEl = byId('managed-apps-list');
    const discEl = byId('discovered-list');
    if (!state.appsData) {
      renderSkeletonRows(managedEl, 2);
      renderSkeletonRows(discEl, 2);
    }
    try {
      const data = await apiFetch('/api/admin/apps');
      state.appsData = data;
      renderApps(data);
    } catch (err) {
      showBanner(`Could not load apps: ${err.message}`);
      managedEl.replaceChildren(el('p', { class: 'empty-msg', text: `Error loading apps: ${err.message}` }));
    }
  }

  function statusBadgeForPm2(status) {
    if (status === 'online') return makeBadge('ONLINE', 'ok');
    if (status === 'launching' || status === 'restarting' || status === 'waiting restart') return makeBadge(status.toUpperCase(), 'watch');
    if (status === 'stopped' || status === 'errored') return makeBadge(status.toUpperCase(), 'high');
    return makeBadge(status ? status.toUpperCase() : 'UNLINKED', 'idle');
  }

  function renderApps(data) {
    const managedEl = byId('managed-apps-list');
    const apps = data.apps || [];
    byId('managed-apps-meta').textContent = `${apps.length} registered`;

    managedEl.replaceChildren();
    if (!apps.length) {
      managedEl.append(el('p', {
        class: 'empty-msg',
        text: 'No managed apps registered yet. Link a discovered PM2 process below or click Add app to configure git deploy.',
      }));
    } else {
      for (const app of apps) {
        const pm2Status = app.pm2?.status || '';
        const rowState = app.activeDeployId ? 'watch'
          : (pm2Status === 'errored' || pm2Status === 'stopped' ? 'high'
            : (app.git?.dirty ? 'watch' : 'ok'));

        const titleLine = el('div', { class: 'op-primary' }, [
          el('span', { text: app.name }),
          el('span', { class: 'tag', text: app.runtime || 'node' }),
          app.pm2?.isSelf ? el('span', { class: 'tag', text: 'self' }) : null,
        ]);

        const subParts = [];
        if (app.pm2) {
          subParts.push(`pm2:${app.pm2.name}`, `${app.pm2.cpu}% CPU`, GB().fmtBytes(app.pm2.memory), `↻${app.pm2.restarts}`);
        } else if (app.pm2Name) {
          subParts.push(`pm2:${app.pm2Name} (not found)`);
        } else {
          subParts.push(`restart:${app.restartType}`);
        }

        const gitParts = [];
        if (app.git?.isGitRepo) {
          gitParts.push(`${app.git.branch} @ ${app.git.commit}${app.git.dirty ? ` (${app.git.dirtyCount} dirty)` : ''}`);
        } else if (app.repoPath) {
          gitParts.push(app.git?.error || 'repo unavailable');
        } else {
          gitParts.push('no git repo linked');
        }
        if (app.caddyDomain) {
          const probeTxt = app.probe?.reachable ? `HTTP ${app.probe.statusCode}` : (app.probe?.error || 'unprobed');
          gitParts.push(`${app.caddyDomain} (${probeTxt})`);
        }
        if (app.lastDeploy) {
          gitParts.push(`last deploy: ${app.lastDeploy.status}`);
        }

        const statusCell = el('div', {}, [
          app.activeDeployId ? makeBadge('DEPLOYING', 'watch') : (app.pm2 ? statusBadgeForPm2(pm2Status) : makeBadge(app.restartType.toUpperCase(), 'idle')),
        ]);

        const actions = [];
        if (app.repoPath) {
          const deployBtn = el('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            disabled: Boolean(app.activeDeployId),
            text: app.activeDeployId ? 'Deploying…' : 'Deploy',
            onclick: () => triggerDeploy(app),
          });
          actions.push(deployBtn);
        }
        if (app.activeDeployId) {
          actions.push(el('button', {
            type: 'button',
            class: 'btn btn-sm',
            text: 'Watch',
            onclick: () => followDeployStream(app.activeDeployId, app.name),
          }));
        }
        if (app.pm2Name && data.pm2Available) {
          actions.push(el('button', {
            type: 'button',
            class: 'btn btn-sm',
            text: 'Restart',
            onclick: () => triggerPm2Action(app.pm2Name, 'restart', app.pm2?.isSelf),
          }));
          if (pm2Status === 'online' && !app.pm2?.isSelf) {
            actions.push(el('button', {
              type: 'button',
              class: 'btn btn-sm btn-danger',
              text: 'Stop',
              onclick: () => triggerPm2Action(app.pm2Name, 'stop', false),
            }));
          } else if (pm2Status === 'stopped' || pm2Status === 'errored') {
            actions.push(el('button', {
              type: 'button',
              class: 'btn btn-sm',
              text: 'Start',
              onclick: () => triggerPm2Action(app.pm2Name, 'start', false),
            }));
          }
          actions.push(el('button', {
            type: 'button',
            class: 'btn btn-sm',
            text: 'Logs',
            onclick: () => viewPm2Logs(app.pm2Name),
          }));
        }
        actions.push(el('button', {
          type: 'button',
          class: 'btn btn-sm',
          text: 'Edit',
          onclick: () => openAppForm(app),
        }));

        managedEl.append(el('div', { class: 'op-row op-row-apps', 'data-state': rowState === 'ok' ? 'idle' : rowState }, [
          el('div', {}, [titleLine, el('div', { class: 'op-secondary', text: subParts.join(' · ') })]),
          el('div', { class: 'op-secondary', text: gitParts.join(' · ') }),
          statusCell,
          el('div', { class: 'op-actions' }, actions),
        ]));
      }
    }

    const discEl = byId('discovered-list');
    const notice = byId('discovered-notice');
    const notes = [];
    if (!data.pm2Available) notes.push(`PM2: ${data.pm2Error || 'unavailable'}`);
    if (!data.caddyAvailable) notes.push(`Caddy: ${data.caddyError || 'unavailable'}`);
    if (notes.length) {
      notice.textContent = notes.join(' · ');
      notice.hidden = false;
    } else {
      notice.hidden = true;
    }

    discEl.replaceChildren();
    const unlinkedPm2 = data.discovered?.pm2 || [];
    const unlinkedCaddy = data.discovered?.caddy || [];
    byId('discovered-meta').textContent = `${unlinkedPm2.length} PM2 · ${unlinkedCaddy.length} Caddy`;

    if (!unlinkedPm2.length && !unlinkedCaddy.length) {
      discEl.append(el('p', {
        class: 'empty-msg',
        text: 'No unlinked PM2 processes or Caddy routes detected.',
      }));
      return;
    }

    for (const proc of unlinkedPm2) {
      discEl.append(el('div', { class: 'op-row op-row-3' }, [
        el('div', {}, [
          el('div', { class: 'op-primary' }, [
            el('span', { text: proc.name }),
            el('span', { class: 'tag', text: `PM2 · ${proc.runtime}` }),
          ]),
          el('div', { class: 'op-secondary', text: `${proc.cwd || proc.script || 'no cwd'} · ${proc.cpu}% CPU · ${GB().fmtBytes(proc.memory)}` }),
        ]),
        el('div', {}, [statusBadgeForPm2(proc.status)]),
        el('div', { class: 'op-actions' }, [
          el('button', { type: 'button', class: 'btn btn-sm', text: 'Logs', onclick: () => viewPm2Logs(proc.name) }),
          el('button', { type: 'button', class: 'btn btn-sm', text: 'Restart', onclick: () => triggerPm2Action(proc.name, 'restart', proc.isSelf) }),
          el('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            text: 'Link as app',
            onclick: () => openAppForm({
              name: proc.name,
              runtime: proc.runtime,
              restartType: 'pm2',
              pm2Name: proc.name,
              repoPath: proc.cwd || '',
              branch: 'main',
            }, true),
          }),
        ]),
      ]));
    }

    for (const route of unlinkedCaddy) {
      const domain = route.domains?.[0] || route.rawLabels?.[0] || 'unknown';
      const target = route.upstreams?.join(', ') || route.staticRoot || 'static';
      discEl.append(el('div', { class: 'op-row op-row-3' }, [
        el('div', {}, [
          el('div', { class: 'op-primary' }, [
            el('span', { text: domain }),
            el('span', { class: 'tag', text: 'Caddy' }),
          ]),
          el('div', { class: 'op-secondary', text: `-> ${target}` }),
        ]),
        el('div', {}, [
          makeBadge(route.probe?.reachable ? `HTTP ${route.probe.statusCode}` : 'ROUTE', route.probe?.reachable && route.probe.statusCode < 500 ? 'ok' : 'idle'),
        ]),
        el('div', { class: 'op-actions' }, [
          el('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            text: 'Link as app',
            onclick: () => openAppForm({
              name: domain,
              runtime: 'other',
              restartType: 'caddy',
              caddyDomain: domain,
              repoPath: route.staticRoot || '',
              branch: 'main',
            }, true),
          }),
        ]),
      ]));
    }
  }

  function syncAppFormConditionalFields() {
    const rt = byId('af-restart-type').value;
    byId('af-pm2-field').hidden = rt !== 'pm2';
    byId('af-custom-cmd-field').hidden = rt !== 'custom';
  }

  function openAppForm(app = null, isNewPrefill = false) {
    const editing = Boolean(app && app.id && !isNewPrefill);
    byId('app-form-title').textContent = editing ? `Edit app: ${app.name}` : 'Add managed app';
    byId('af-id').value = editing ? app.id : '';
    byId('af-name').value = app?.name || '';
    byId('af-runtime').value = app?.runtime || 'node';
    byId('af-restart-type').value = app?.restartType || 'pm2';
    byId('af-pm2').value = app?.pm2Name || '';
    byId('af-repo').value = app?.repoPath || '';
    byId('af-branch').value = app?.branch || 'main';
    byId('af-domain').value = app?.caddyDomain || '';
    byId('af-build').value = app?.buildCommand || '';
    byId('af-restart-cmd').value = app?.restartCommand || '';
    byId('af-health').value = app?.healthUrl || '';
    byId('af-env').value = app?.envPath || '';
    byId('af-delete-btn').hidden = !editing;
    byId('af-error').hidden = true;
    syncAppFormConditionalFields();

    const panel = byId('app-form-panel');
    panel.hidden = false;
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    byId('af-name').focus();
  }

  function closeAppForm() {
    byId('app-form-panel').hidden = true;
  }

  async function triggerDeploy(app) {
    const steps = [
      `git -C ${app.repoPath} fetch origin ${app.branch || 'main'}`,
      `git pull --ff-only origin ${app.branch || 'main'}`,
      app.buildCommand ? app.buildCommand : null,
      app.restartType === 'pm2' ? `pm2 restart ${app.pm2Name}` : (app.restartType === 'hermes' ? 'hermes gateway restart' : app.restartType),
    ].filter(Boolean).join('\n');

    const { confirmed, forcePull } = await openConfirm({
      title: `Deploy ${app.name}`,
      desc: app.git?.dirty
        ? `Warning: working tree has ${app.git.dirtyCount} uncommitted change(s). Clean via SSH or enable Force Sync below.`
        : 'Runs safe fast-forward git pull, optional build step, restart, and health check.',
      cmd: steps,
      confirmLabel: 'Start deploy',
      showForce: true,
    });
    if (!confirmed) return;

    try {
      const res = await apiFetch(`/api/admin/apps/${encodeURIComponent(app.id)}/deploy`, {
        method: 'POST',
        body: { forcePull },
      });
      followDeployStream(res.deployId, app.name);
      loadApps();
    } catch (err) {
      showBanner(`Deploy could not start: ${err.message}`);
    }
  }

  async function triggerPm2Action(name, action, isSelf = false) {
    const { confirmed } = await openConfirm({
      title: `PM2 ${action}: ${name}`,
      desc: isSelf
        ? 'This restarts server-monitor itself. The page will reconnect after ~2 seconds.'
        : `Execute pm2 ${action} on "${name}".`,
      cmd: `pm2 ${action} ${name}`,
      confirmLabel: action === 'stop' ? 'Stop process' : `Run ${action}`,
      danger: action === 'stop',
    });
    if (!confirmed) return;
    try {
      const res = await apiFetch(`/api/admin/pm2/${encodeURIComponent(name)}/${encodeURIComponent(action)}`, { method: 'POST' });
      showBanner(res.selfRestart ? `Scheduled detached restart for "${name}".` : `PM2 ${action} completed for "${name}".`, 'ok');
      setTimeout(() => {
        if (state.tab === 'apps') loadApps();
        if (state.tab === 'network') loadNetwork(false);
        GB().refreshStats();
      }, res.selfRestart ? 3000 : 600);
    } catch (err) {
      showBanner(`PM2 ${action} failed: ${err.message}`);
    }
  }

  async function viewPm2Logs(name) {
    openInlineConsole(`PM2 logs: ${name}`, 'LOADING', 'watch', 'Reading log files…');
    try {
      const res = await apiFetch(`/api/admin/pm2/${encodeURIComponent(name)}/logs?lines=200&stream=both`);
      const chunks = [];
      for (const s of res.streams || []) {
        chunks.push(`=== ${s.stream.toUpperCase()}: ${s.path} ===`);
        chunks.push(s.error ? `(error: ${s.error})` : (s.content || '(empty)'));
      }
      byId('apps-console-output').textContent = chunks.join('\n') || '(no logs available)';
      const badge = byId('apps-console-badge');
      badge.textContent = 'LIVE TAIL';
      badge.dataset.state = 'ok';
    } catch (err) {
      byId('apps-console-output').textContent = `Could not load PM2 logs: ${err.message}`;
      const badge = byId('apps-console-badge');
      badge.textContent = 'ERROR';
      badge.dataset.state = 'high';
    }
  }

  // ── Hermes View ───────────────────────────────────────────────────────

  function stopHermesLogTimer() {
    clearInterval(state.hermesLogTimer);
    state.hermesLogTimer = null;
  }

  function channelState(value) {
    if (!value) return { text: 'none', state: 'idle' };
    if (/^connected$/i.test(value)) return { text: value, state: 'ok' };
    if (/fatal|error|disconnected|failed|offline/i.test(value)) return { text: value, state: 'high' };
    return { text: value, state: 'watch' };
  }

  async function loadHermes() {
    try {
      const data = await apiFetch('/api/admin/hermes');
      state.hermesData = data;
      const gw = data.gateway;
      const badge = byId('hm-badge');
      const up = byId('hm-uptime');
      const alertBox = byId('hm-alert');

      if (gw.state === 'running') {
        badge.textContent = 'RUNNING';
        badge.dataset.state = 'ok';
        up.textContent = gw.processUptimeSec !== null ? GB().fmtDuration(gw.processUptimeSec) : 'Running';
        up.dataset.state = 'ok';
        alertBox.hidden = true;
      } else if (gw.state === 'stopped') {
        badge.textContent = 'STOPPED';
        badge.dataset.state = 'high';
        up.textContent = 'Stopped';
        up.dataset.state = 'high';
        alertBox.hidden = false;
        alertBox.dataset.state = 'high';
        byId('hm-alert-detail').textContent = gw.detail;
      } else {
        badge.textContent = 'CHECK';
        badge.dataset.state = 'watch';
        up.textContent = 'Unclear';
        up.dataset.state = 'watch';
        alertBox.hidden = false;
        alertBox.dataset.state = 'watch';
        byId('hm-alert-detail').textContent = gw.detail;
      }

      const tg = channelState(gw.telegram);
      const wa = channelState(gw.whatsapp);
      byId('hm-telegram').textContent = tg.text;
      byId('hm-telegram').dataset.state = tg.state;
      byId('hm-whatsapp').textContent = wa.text;
      byId('hm-whatsapp').dataset.state = wa.state;
      byId('hm-pid').textContent = gw.pid !== null ? String(gw.pid) : 'none';
      byId('hm-version').textContent = gw.version || 'unknown';
      byId('hm-bin').textContent = data.bin?.found ? data.bin.bin : 'Not found (set HERMES_BIN)';
      byId('hm-home').textContent = data.home || '~/.hermes';

      byId('hm-start-btn').disabled = !data.bin?.found;
      byId('hm-restart-btn').disabled = !data.bin?.found;
      byId('hm-stop-btn').disabled = !data.bin?.found;

      const select = byId('hm-log-select');
      const prev = select.value;
      select.replaceChildren();
      for (const f of data.logs || []) {
        select.append(el('option', { value: f.id, text: `${f.label} (${GB().fmtBytes(f.size)})` }));
      }
      if (prev && (data.logs || []).some((f) => f.id === prev)) select.value = prev;
      await loadHermesLogs();
    } catch (err) {
      showBanner(`Could not load Hermes status: ${err.message}`);
    }
  }

  async function loadHermesLogs() {
    const file = byId('hm-log-select').value;
    const out = byId('hm-log-output');
    const meta = byId('hm-log-meta');
    try {
      const url = file ? `/api/admin/hermes/logs?file=${encodeURIComponent(file)}&lines=200` : '/api/admin/hermes/logs?lines=200';
      const data = await apiFetch(url);
      if (!data.available) {
        meta.textContent = data.error || 'No log files available.';
        out.textContent = 'No log output found.';
        return;
      }
      meta.textContent = `${data.path} · ${data.lines} lines${data.truncated ? ' (tail capped at 128 KB)' : ''}`;
      out.textContent = data.content || '(file is empty)';
      out.scrollTop = out.scrollHeight;
    } catch (err) {
      meta.textContent = err.message;
      out.textContent = `Error reading Hermes logs: ${err.message}`;
    }
  }

  async function triggerHermesAction(action) {
    const { confirmed } = await openConfirm({
      title: `Hermes gateway ${action}`,
      desc: action === 'stop'
        ? 'Telegram and WhatsApp bots will go offline until started again.'
        : `Run hermes gateway ${action} and re-verify gateway.pid.`,
      cmd: `hermes gateway ${action}`,
      confirmLabel: action === 'stop' ? 'Stop gateway' : `Run ${action}`,
      danger: action === 'stop',
    });
    if (!confirmed) return;

    const outEl = byId('hm-action-output');
    outEl.hidden = false;
    outEl.textContent = `Running hermes gateway ${action}…`;
    try {
      const res = await apiFetch(`/api/admin/hermes/${encodeURIComponent(action)}`, { method: 'POST' });
      outEl.textContent = [res.stdout, res.stderr, `Verified state: ${res.gateway.state}`].filter(Boolean).join('\n');
      showBanner(`Hermes gateway ${action} completed (state: ${res.gateway.state}).`, 'ok');
      await loadHermes();
      GB().refreshStats();
    } catch (err) {
      outEl.textContent = `Failed: ${err.data?.stderr || err.message}`;
      showBanner(`Hermes ${action} failed: ${err.data?.stderr || err.message}`);
    }
  }

  // ── Configs View ──────────────────────────────────────────────────────

  function showCfgStatus(text, kind = 'idle') {
    const note = byId('cfg-status');
    note.textContent = text;
    note.dataset.state = kind;
    note.hidden = false;
  }

  async function loadConfigList(selectIdAfter = null) {
    const listEl = byId('cfg-list');
    try {
      const data = await apiFetch('/api/admin/configs');
      state.configsList = data.configs || [];
      renderConfigList();
      const targetId = selectIdAfter || state.activeConfig?.meta?.id;
      if (targetId && state.configsList.some((c) => c.id === targetId)) {
        await openConfigFile(targetId);
      }
    } catch (err) {
      listEl.replaceChildren(el('p', { class: 'empty-msg', text: err.message }));
    }
  }

  function renderConfigList() {
    const listEl = byId('cfg-list');
    listEl.replaceChildren();
    const groups = new Map();
    for (const item of state.configsList) {
      if (!groups.has(item.group)) groups.set(item.group, []);
      groups.get(item.group).push(item);
    }
    for (const [group, items] of groups.entries()) {
      listEl.append(el('div', { class: 'cfg-group-label', text: group }));
      for (const item of items) {
        const selected = state.activeConfig?.meta?.id === item.id;
        listEl.append(el('button', {
          type: 'button',
          class: 'cfg-item',
          'aria-selected': selected ? 'true' : 'false',
          onclick: () => openConfigFile(item.id),
        }, [
          el('span', { class: 'cfg-item-title', text: `${item.label}${item.exists ? '' : ' (new)'}` }),
          el('span', { class: 'cfg-item-path', text: item.path }),
        ]));
      }
    }
  }

  async function openConfigFile(configId) {
    try {
      const data = await apiFetch(`/api/admin/configs/${encodeURIComponent(configId)}`);
      state.activeConfig = data;
      state.revealSecrets = false;
      byId('cfg-reveal-secrets').checked = false;
      state.configMode = data.meta.kind === 'env' ? 'kv' : 'raw';
      renderConfigList();
      renderActiveConfig();
    } catch (err) {
      showCfgStatus(`Could not read config: ${err.message}`, 'high');
    }
  }

  function renderActiveConfig() {
    const data = state.activeConfig;
    if (!data) return;

    byId('cfg-editor-title').textContent = data.meta.label;
    byId('cfg-editor-path').textContent = data.meta.path;
    const wb = byId('cfg-writable-badge');
    wb.hidden = false;
    wb.textContent = data.writable ? 'WRITABLE' : 'READ-ONLY';
    wb.dataset.state = data.writable ? 'ok' : 'watch';

    byId('cfg-toolbar').hidden = false;
    byId('cfg-empty').hidden = true;
    byId('cfg-mode-group').hidden = data.meta.kind !== 'env';
    byId('cfg-reveal-wrap').hidden = data.meta.kind !== 'env';
    byId('cfg-validate-caddy').hidden = data.meta.kind !== 'caddy';
    byId('cfg-save-reload').hidden = data.meta.kind !== 'caddy';
    byId('cfg-save').disabled = !data.writable;
    byId('cfg-save-reload').disabled = !data.writable;

    if (data.readError) showCfgStatus(data.readError, 'high');
    else if (!data.exists) showCfgStatus('File does not exist yet. Saving will create it.', 'watch');
    else byId('cfg-status').hidden = true;

    for (const btn of document.querySelectorAll('#cfg-mode-group .range-btn')) {
      btn.setAttribute('aria-pressed', btn.dataset.cfgMode === state.configMode ? 'true' : 'false');
    }

    const isKv = data.meta.kind === 'env' && state.configMode === 'kv';
    byId('cfg-kv-panel').hidden = !isKv;
    byId('cfg-raw-panel').hidden = isKv;

    if (isKv) {
      renderEnvRows(data.envEntries || []);
    } else {
      const ta = byId('cfg-raw-textarea');
      const hasSecrets = data.meta.kind === 'env' && (data.envEntries || []).some((e) => e.sensitive);
      if (hasSecrets && !state.revealSecrets) {
        ta.value = '(Secrets hidden in Raw mode. Check "Reveal secrets" above to view and edit raw .env text.)';
        ta.readOnly = true;
      } else {
        ta.value = data.content || '';
        ta.readOnly = !data.writable;
      }
    }

    const bWrap = byId('cfg-backups-wrap');
    const bList = byId('cfg-backups-list');
    const backups = data.backups || [];
    bWrap.hidden = false;
    byId('cfg-backups-count').textContent = `${backups.length} saved`;
    bList.replaceChildren();
    if (!backups.length) {
      bList.append(el('p', { class: 'meta-text', text: 'No backups yet. A .bak snapshot is created automatically on every save.' }));
    } else {
      for (const b of backups) {
        bList.append(el('div', { class: 'backup-row' }, [
          el('span', { text: `${b.name} · ${GB().fmtBytes(b.size)}` }),
          el('button', {
            type: 'button',
            class: 'btn btn-sm',
            disabled: !data.writable,
            text: 'Restore',
            onclick: () => restoreConfigBackup(data.meta.id, b.name),
          }),
        ]));
      }
    }
  }

  function renderEnvRows(entries) {
    const container = byId('cfg-kv-rows');
    container.replaceChildren();
    const writable = Boolean(state.activeConfig?.writable);
    const onlyVars = entries.filter((e) => e.type === 'entry');
    if (!onlyVars.length) {
      container.append(el('p', { class: 'meta-text', text: 'No KEY=VALUE entries yet. Click Add variable.' }));
    }

    for (const entry of onlyVars) {
      const keyInput = el('input', {
        type: 'text',
        value: entry.key,
        readonly: !writable,
        'aria-label': 'Environment variable name',
      });
      const valInput = el('input', {
        type: entry.sensitive && !state.revealSecrets ? 'password' : 'text',
        value: entry.value,
        readonly: !writable,
        class: entry.sensitive && !state.revealSecrets ? 'secret-masked' : '',
        'aria-label': `Value for ${entry.key}`,
      });
      keyInput.addEventListener('input', () => {
        entry.key = keyInput.value;
        entry.sensitive = SENSITIVE_RE.test(entry.key);
      });
      valInput.addEventListener('input', () => {
        entry.value = valInput.value;
      });
      const rmBtn = el('button', {
        type: 'button',
        class: 'btn btn-sm btn-danger',
        disabled: !writable,
        text: 'Remove',
        onclick: () => {
          const idx = state.activeConfig.envEntries.indexOf(entry);
          if (idx !== -1) state.activeConfig.envEntries.splice(idx, 1);
          renderEnvRows(state.activeConfig.envEntries);
        },
      });
      container.append(el('div', { class: 'env-row' }, [keyInput, valInput, rmBtn]));
    }
  }

  function collectActiveConfigContent() {
    const data = state.activeConfig;
    if (!data) return null;
    if (data.meta.kind === 'env' && state.configMode === 'kv') {
      const lines = (data.envEntries || []).map((entry) => {
        if (entry.type === 'entry') return `${entry.prefix || ''}${entry.key.trim()}=${entry.value}`;
        return entry.raw;
      }).filter((l) => l !== undefined && l !== null);
      return `${lines.join('\n')}\n`;
    }
    const ta = byId('cfg-raw-textarea');
    if (ta.readOnly && data.meta.kind === 'env' && !state.revealSecrets) {
      throw new Error('Toggle "Reveal secrets" before saving in Raw mode, or switch to Key / Value mode.');
    }
    return ta.value;
  }

  async function saveActiveConfig(reloadCaddy = false) {
    if (!state.activeConfig) return;
    let content;
    try {
      content = collectActiveConfigContent();
    } catch (err) {
      showCfgStatus(err.message, 'high');
      return;
    }

    if (reloadCaddy) {
      const { confirmed } = await openConfirm({
        title: 'Save & Reload Caddy',
        desc: 'Caddyfile will be validated first, backed up, written, and reloaded live.',
        cmd: 'caddy validate && backup -> write -> reload caddy',
        confirmLabel: 'Validate & Reload',
      });
      if (!confirmed) return;
    }

    const btn = reloadCaddy ? byId('cfg-save-reload') : byId('cfg-save');
    setButtonBusy(btn, true, 'Saving…');
    try {
      const res = await apiFetch(`/api/admin/configs/${encodeURIComponent(state.activeConfig.meta.id)}`, {
        method: 'PUT',
        body: { content, expectedMtimeMs: state.activeConfig.mtimeMs, reloadCaddy },
      });
      const notes = [`Saved ${res.meta.label}.`];
      if (res.backupName) notes.push(`Backup: ${res.backupName}`);
      if (res.reloadResult) notes.push(`Reload: ${res.reloadResult.ok ? 'OK' : `FAILED (${res.reloadResult.output})`}`);
      await openConfigFile(state.activeConfig.meta.id);
      showCfgStatus(notes.join(' · '), res.reloadResult && !res.reloadResult.ok ? 'high' : 'ok');
    } catch (err) {
      const detail = err.data?.validation?.output ? `\n${err.data.validation.output}` : '';
      showCfgStatus(`${err.message}${detail}`, 'high');
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function validateCaddyDraft() {
    if (!state.activeConfig) return;
    setButtonBusy(byId('cfg-validate-caddy'), true, 'Validating…');
    try {
      const res = await apiFetch('/api/admin/caddy/validate', {
        method: 'POST',
        body: { content: byId('cfg-raw-textarea').value },
      });
      showCfgStatus(res.output || (res.valid ? 'Valid Caddyfile.' : 'Invalid Caddyfile.'), res.valid ? 'ok' : 'high');
    } catch (err) {
      showCfgStatus(err.message, 'high');
    } finally {
      setButtonBusy(byId('cfg-validate-caddy'), false);
    }
  }

  async function restoreConfigBackup(configId, backupName) {
    const { confirmed } = await openConfirm({
      title: 'Restore backup snapshot',
      desc: `Restore ${backupName}? Current file contents will be backed up first.`,
      cmd: `restore ${backupName}`,
      confirmLabel: 'Restore',
      danger: true,
    });
    if (!confirmed) return;
    try {
      await apiFetch(`/api/admin/configs/${encodeURIComponent(configId)}/restore`, {
        method: 'POST',
        body: { backupName },
      });
      await openConfigFile(configId);
      showCfgStatus(`Restored snapshot ${backupName}.`, 'ok');
    } catch (err) {
      showCfgStatus(`Restore failed: ${err.message}`, 'high');
    }
  }

  // ── Network & SSL View ────────────────────────────────────────────────

  async function loadNetwork(forceRefresh = false) {
    const btn = byId('net-refresh-btn');
    if (forceRefresh) setButtonBusy(btn, true, 'Probing…');
    try {
      const data = await apiFetch(forceRefresh ? '/api/admin/network/refresh' : '/api/admin/network', {
        method: forceRefresh ? 'POST' : 'GET',
      });
      state.networkData = data;
      renderNetwork(data);
    } catch (err) {
      showBanner(`Could not load network telemetry: ${err.message}`);
    } finally {
      if (forceRefresh) setButtonBusy(btn, false);
    }
  }

  function sslBadge(tlsInfo) {
    if (!tlsInfo) return makeBadge('NO TLS', 'idle');
    if (tlsInfo.daysRemaining === null || tlsInfo.daysRemaining === undefined) return makeBadge('TLS ERR', 'high');
    if (tlsInfo.daysRemaining <= 7) return makeBadge(`${tlsInfo.daysRemaining}D`, 'high');
    if (tlsInfo.daysRemaining <= 21) return makeBadge(`${tlsInfo.daysRemaining}D`, 'watch');
    return makeBadge(`${tlsInfo.daysRemaining}D OK`, 'ok');
  }

  function renderNetwork(data) {
    byId('net-caddy-meta').textContent = data.caddyAvailable ? `${data.sites.length} route(s) · ${data.caddyPath}` : (data.caddyError || 'Caddyfile unavailable');
    const sitesEl = byId('net-sites-list');
    sitesEl.replaceChildren();
    if (!data.sites?.length) {
      sitesEl.append(el('p', { class: 'empty-msg', text: data.caddyError || 'No Caddy routes parsed.' }));
    } else {
      for (const site of data.sites) {
        const probe = site.probes?.[0];
        const httpOk = probe?.reachable && probe.statusCode < 500;
        const tlsBad = probe?.tls && (probe.tls.daysRemaining === null || probe.tls.daysRemaining <= 7);
        const rowState = !httpOk && probe?.url ? 'high' : (tlsBad ? 'high' : (probe?.tls?.daysRemaining <= 21 ? 'watch' : 'idle'));
        sitesEl.append(el('div', { class: 'op-row op-row-sites', 'data-state': rowState }, [
          el('div', {}, [
            el('div', { class: 'op-primary', text: (site.domains || []).join(', ') || '(unnamed)' }),
            el('div', { class: 'op-secondary', text: `line ${site.line}${probe?.latencyMs != null ? ` · ${probe.latencyMs}ms` : ''}` }),
          ]),
          el('div', { class: 'op-secondary', text: site.upstreams?.length ? site.upstreams.join(', ') : (site.staticRoot || 'static') }),
          el('div', { class: 'col-right' }, [
            probe?.reachable
              ? makeBadge(`HTTP ${probe.statusCode}`, probe.statusCode < 400 ? 'ok' : (probe.statusCode < 500 ? 'watch' : 'high'))
              : makeBadge('DOWN', probe?.url ? 'high' : 'idle'),
          ]),
          el('div', { class: 'col-right' }, [sslBadge(probe?.tls)]),
        ]));
      }
    }

    byId('net-rx-rate').textContent = GB().fmtRate(data.net.rxBps);
    byId('net-tx-rate').textContent = GB().fmtRate(data.net.txBps);
    byId('net-rx-total').textContent = `total ${GB().fmtBytes(data.net.rxBytes)}`;
    byId('net-tx-total').textContent = `total ${GB().fmtBytes(data.net.txBytes)}`;
    byId('net-io-meta').textContent = (data.net.interfaces || []).map((i) => i.name).join(', ') || 'no non-loopback iface';
    GB().drawDualSpark(byId('net-io-spark'), data.net.history, data.ts, 5 * 60 * 1000);

    const portsEl = byId('net-ports-list');
    portsEl.replaceChildren();
    const ports = data.ports?.ports || [];
    byId('net-ports-meta').textContent = data.ports?.available ? `${ports.length} listening` : 'ss unavailable';
    if (!ports.length) {
      portsEl.append(el('p', { class: 'empty-msg', text: data.ports?.error || 'No listening sockets reported.' }));
    } else {
      for (const p of ports.slice(0, 30)) {
        portsEl.append(el('div', { class: 'op-row op-row-simple' }, [
          el('div', {}, [
            el('div', { class: 'op-primary', text: `${p.proto.toUpperCase()} :${p.port}` }),
            el('div', { class: 'op-secondary', text: `${p.localAddress}${p.process ? ` · ${p.process}` : ''}${p.pid ? ` (pid ${p.pid})` : ''}` }),
          ]),
          el('span', { class: 'tag', text: 'LISTEN' }),
        ]));
      }
    }

    const pm2El = byId('net-pm2-list');
    pm2El.replaceChildren();
    const procs = data.pm2?.processes || [];
    byId('net-pm2-meta').textContent = data.pm2?.available ? `${procs.length} process(es)` : 'PM2 unavailable';
    if (!procs.length) {
      pm2El.append(el('p', { class: 'empty-msg', text: data.pm2?.error || 'No PM2 processes found.' }));
    } else {
      for (const proc of procs) {
        pm2El.append(el('div', { class: 'op-row op-row-simple' }, [
          el('div', {}, [
            el('div', { class: 'op-primary' }, [
              el('span', { text: proc.name }),
              el('span', { class: 'tag', text: proc.runtime }),
            ]),
            el('div', { class: 'op-secondary', text: `${proc.cpu}% CPU · ${GB().fmtBytes(proc.memory)} · up ${GB().fmtDuration(proc.uptimeSec)} · ↻${proc.restarts}` }),
          ]),
          statusBadgeForPm2(proc.status),
        ]));
      }
    }
  }

  // ── Audit & Settings View ─────────────────────────────────────────────

  async function loadAuditAndSettings() {
    try {
      const [deploysRes, auditRes, settingsRes] = await Promise.all([
        apiFetch('/api/admin/deploys?limit=30'),
        apiFetch('/api/admin/audit?limit=60'),
        apiFetch('/api/admin/settings'),
      ]);
      renderDeploys(deploysRes.deploys || []);
      renderAudit(auditRes.entries || []);
      state.settingsData = settingsRes;
      state.extraConfigsDraft = (settingsRes.extraConfigs || []).slice();
      renderSettings(settingsRes);
    } catch (err) {
      showBanner(`Could not load audit/settings: ${err.message}`);
    }
  }

  function renderDeploys(deploys) {
    const elList = byId('deploys-list');
    elList.replaceChildren();
    byId('deploys-meta').textContent = `${deploys.length} recorded`;
    if (!deploys.length) {
      elList.append(el('p', { class: 'empty-msg', text: 'No deploys have run yet.' }));
      return;
    }
    for (const d of deploys) {
      elList.append(el('div', {
        class: 'op-row op-row-simple op-row-clickable',
        onclick: () => openSavedDeployLog(d.deployId),
      }, [
        el('div', {}, [
          el('div', { class: 'op-primary', text: `${d.appName} (${d.branch})` }),
          el('div', { class: 'op-secondary', text: `${formatTs(d.startedAt)} · ${d.oldCommit || '?'} -> ${d.newCommit || '?'} · ${(d.durationMs / 1000).toFixed(1)}s` }),
        ]),
        makeBadge(d.status.toUpperCase(), d.status === 'success' ? 'ok' : (d.status === 'failed' ? 'high' : 'watch')),
      ]));
    }
  }

  async function openSavedDeployLog(deployId) {
    const out = byId('deploy-saved-log');
    out.hidden = false;
    out.textContent = `Loading ${deployId}…`;
    try {
      const res = await apiFetch(`/api/admin/deploys/${encodeURIComponent(deployId)}/log`);
      out.textContent = res.content || '(empty log)';
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
    }
  }

  function renderAudit(entries) {
    const elList = byId('audit-list');
    elList.replaceChildren();
    byId('audit-meta').textContent = `${entries.length} events`;
    if (!entries.length) {
      elList.append(el('p', { class: 'empty-msg', text: 'No operator events recorded yet.' }));
      return;
    }
    for (const a of entries) {
      const badgeState = a.status === 'ok' || a.status === 'success' ? 'ok' : (a.status === 'failed' || a.status === 'locked' ? 'high' : 'idle');
      elList.append(el('div', { class: 'op-row op-row-simple' }, [
        el('div', {}, [
          el('div', { class: 'op-primary', text: `${a.action} · ${a.target}` }),
          el('div', { class: 'op-secondary', text: `${formatTs(a.ts)} · ${a.actor}${a.detail ? ` · ${a.detail}` : ''}` }),
        ]),
        makeBadge(a.status.toUpperCase(), badgeState),
      ]));
    }
  }

  function renderExtraConfigsDraft() {
    const list = byId('st-extra-list');
    list.replaceChildren();
    if (!state.extraConfigsDraft.length) {
      list.append(el('p', { class: 'meta-text', text: 'No extra allowlisted config files added.' }));
      return;
    }
    state.extraConfigsDraft.forEach((item, idx) => {
      list.append(el('div', { class: 'backup-row' }, [
        el('span', { text: `${item.label} [${item.kind}] — ${item.path}` }),
        el('button', {
          type: 'button',
          class: 'btn btn-sm btn-danger',
          text: 'Remove',
          onclick: () => {
            state.extraConfigsDraft.splice(idx, 1);
            renderExtraConfigsDraft();
          },
        }),
      ]));
    });
  }

  function renderSettings(s) {
    byId('th-cpu-w').value = s.thresholds.cpu.watch;
    byId('th-cpu-h').value = s.thresholds.cpu.high;
    byId('th-ram-w').value = s.thresholds.ram.watch;
    byId('th-ram-h').value = s.thresholds.ram.high;
    byId('th-swap-w').value = s.thresholds.swap.watch;
    byId('th-swap-h').value = s.thresholds.swap.high;
    byId('th-disk-w').value = s.thresholds.disk.watch;
    byId('th-disk-h').value = s.thresholds.disk.high;

    byId('st-hm-bin').value = s.hermes.bin || '';
    byId('st-hm-home').value = s.hermes.home || '';
    byId('st-hm-log').value = s.hermes.logPath || '';
    byId('st-caddy-bin').value = s.caddy.bin || '';
    byId('st-caddy-file').value = s.caddy.caddyfilePath || '/etc/caddy/Caddyfile';
    byId('st-caddy-sudo').checked = Boolean(s.caddy.useSudo);

    byId('st-allowed-roots').textContent = `Allowed roots (CONFIG_ALLOWED_ROOTS): ${(s.allowedRoots || []).join(', ')}`;
    renderExtraConfigsDraft();

    const tg = s.telegram || {};
    byId('st-tg-status').textContent = tg.configured
      ? `Telegram configured (chat ${tg.chatIdMasked}). Token is kept server-side in .env.`
      : 'Telegram not configured. Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env and restart.';
    byId('st-test-tg').disabled = !tg.configured;

    byId('nt-enabled').checked = Boolean(s.notifications.enabled);
    byId('nt-deploy-ok').checked = Boolean(s.notifications.onDeploySuccess);
    byId('nt-deploy-fail').checked = Boolean(s.notifications.onDeployFail);
    byId('nt-service').checked = Boolean(s.notifications.onServiceAction);
    byId('nt-config').checked = Boolean(s.notifications.onConfigSave);
    byId('nt-caddy').checked = Boolean(s.notifications.onCaddyReload);
  }

  // ── Event Wiring ──────────────────────────────────────────────────────

  function bindEvents() {
    byId('signin-btn').addEventListener('click', () => openSigninDialog());
    byId('signin-close').addEventListener('click', closeSigninDialog);
    byId('signin-cancel').addEventListener('click', closeSigninDialog);

    byId('signin-form').addEventListener('submit', async (evt) => {
      evt.preventDefault();
      const btn = byId('login-submit');
      const errEl = byId('login-error');
      errEl.hidden = true;
      setButtonBusy(btn, true, 'Signing in…');
      try {
        const username = byId('login-username').value.trim();
        const password = byId('login-password').value;
        await apiFetch('/api/auth/login', { method: 'POST', body: { username, password } });
        byId('login-password').value = '';
        closeSigninDialog();
        const me = await apiFetch('/api/auth/me');
        applyAuthState(me);
        switchTab(window.location.hash.replace(/^#/, '') || 'overview');
      } catch (err) {
        errEl.textContent = err.message;
        errEl.hidden = false;
      } finally {
        setButtonBusy(btn, false);
      }
    });

    byId('signout-btn').addEventListener('click', async () => {
      try {
        await apiFetch('/api/auth/logout', { method: 'POST' });
      } finally {
        applyAuthState({ authenticated: false, username: null, configured: state.configured, httpWarning: state.httpWarning });
      }
    });

    byId('http-advisory-dismiss').addEventListener('click', () => {
      state.advisoryDismissed = true;
      byId('http-advisory').hidden = true;
    });
    byId('cc-banner-close').addEventListener('click', hideBanner);

    byId('confirm-close').addEventListener('click', () => closeConfirm(false));
    byId('confirm-cancel').addEventListener('click', () => closeConfirm(false));
    byId('confirm-form').addEventListener('submit', (evt) => {
      evt.preventDefault();
      closeConfirm(true);
    });
    byId('confirm-dialog').addEventListener('cancel', (evt) => {
      evt.preventDefault();
      closeConfirm(false);
    });

    for (const btn of document.querySelectorAll('.nav-tab')) {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    }

    byId('gw-quick-restart').addEventListener('click', () => triggerHermesAction('restart'));

    for (const btn of document.querySelectorAll('#range-switcher .range-btn')) {
      btn.addEventListener('click', () => loadRangeMetrics(btn.dataset.range));
    }

    // Apps
    byId('apps-refresh-btn').addEventListener('click', loadApps);
    byId('apps-add-btn').addEventListener('click', () => openAppForm(null));
    byId('app-form-cancel').addEventListener('click', closeAppForm);
    byId('af-cancel-btn').addEventListener('click', closeAppForm);
    byId('af-restart-type').addEventListener('change', syncAppFormConditionalFields);
    byId('apps-console-close').addEventListener('click', () => {
      closeDeployStream();
      byId('apps-console').hidden = true;
    });
    byId('apps-console-copy').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(byId('apps-console-output').textContent);
        showBanner('Console output copied.', 'ok');
      } catch {
        showBanner('Clipboard copy not available in this browser context.');
      }
    });

    byId('app-form').addEventListener('submit', async (evt) => {
      evt.preventDefault();
      const errEl = byId('af-error');
      errEl.hidden = true;
      const editId = byId('af-id').value.trim();
      const body = {
        name: byId('af-name').value.trim(),
        runtime: byId('af-runtime').value,
        restartType: byId('af-restart-type').value,
        pm2Name: byId('af-pm2').value.trim(),
        repoPath: byId('af-repo').value.trim(),
        branch: byId('af-branch').value.trim() || 'main',
        caddyDomain: byId('af-domain').value.trim(),
        buildCommand: byId('af-build').value.trim(),
        restartCommand: byId('af-restart-cmd').value.trim(),
        healthUrl: byId('af-health').value.trim(),
        envPath: byId('af-env').value.trim(),
      };
      const btn = byId('af-save-btn');
      setButtonBusy(btn, true, 'Saving…');
      try {
        await apiFetch(editId ? `/api/admin/apps/${encodeURIComponent(editId)}` : '/api/admin/apps', {
          method: editId ? 'PUT' : 'POST',
          body,
        });
        closeAppForm();
        showBanner(`Saved app "${body.name}".`, 'ok');
        loadApps();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.hidden = false;
      } finally {
        setButtonBusy(btn, false);
      }
    });

    byId('af-delete-btn').addEventListener('click', async () => {
      const editId = byId('af-id').value.trim();
      const name = byId('af-name').value.trim();
      if (!editId) return;
      const { confirmed } = await openConfirm({
        title: `Delete managed app "${name}"`,
        desc: 'Removes the app entry from Command Center registry. Your git repository and PM2 process are untouched.',
        confirmLabel: 'Delete app',
        danger: true,
      });
      if (!confirmed) return;
      try {
        await apiFetch(`/api/admin/apps/${encodeURIComponent(editId)}`, { method: 'DELETE' });
        closeAppForm();
        showBanner(`Deleted app "${name}" from registry.`, 'ok');
        loadApps();
      } catch (err) {
        byId('af-error').textContent = err.message;
        byId('af-error').hidden = false;
      }
    });

    // Hermes
    byId('hm-start-btn').addEventListener('click', () => triggerHermesAction('start'));
    byId('hm-restart-btn').addEventListener('click', () => triggerHermesAction('restart'));
    byId('hm-stop-btn').addEventListener('click', () => triggerHermesAction('stop'));
    byId('hm-log-select').addEventListener('change', loadHermesLogs);
    byId('hm-log-refresh').addEventListener('click', loadHermesLogs);
    byId('hm-log-auto').addEventListener('change', (evt) => {
      stopHermesLogTimer();
      if (evt.target.checked) state.hermesLogTimer = setInterval(loadHermesLogs, 5000);
    });
    byId('hermes-edit-env').addEventListener('click', async () => {
      switchTab('configs');
      await loadConfigList('hermes:env');
    });
    byId('hermes-edit-cfg').addEventListener('click', async () => {
      switchTab('configs');
      await loadConfigList('hermes:config');
    });

    // Configs
    byId('cfg-list-refresh').addEventListener('click', () => loadConfigList());
    byId('cfg-reload-disk').addEventListener('click', () => state.activeConfig && openConfigFile(state.activeConfig.meta.id));
    byId('cfg-save').addEventListener('click', () => saveActiveConfig(false));
    byId('cfg-save-reload').addEventListener('click', () => saveActiveConfig(true));
    byId('cfg-validate-caddy').addEventListener('click', validateCaddyDraft);
    byId('cfg-reveal-secrets').addEventListener('change', (evt) => {
      state.revealSecrets = evt.target.checked;
      renderActiveConfig();
    });
    for (const btn of document.querySelectorAll('#cfg-mode-group .range-btn')) {
      btn.addEventListener('click', () => {
        if (!state.activeConfig || state.activeConfig.meta.kind !== 'env') return;
        const nextMode = btn.dataset.cfgMode;
        if (nextMode === state.configMode) return;
        if (state.configMode === 'kv') {
          try {
            state.activeConfig.content = collectActiveConfigContent();
          } catch { /* ignore */ }
        } else if (state.configMode === 'raw') {
          const ta = byId('cfg-raw-textarea');
          if (!ta.readOnly) {
            state.activeConfig.content = ta.value;
            const rawLines = ta.value.split(/\r?\n/);
            if (rawLines.length && rawLines[rawLines.length - 1] === '') rawLines.pop();
            state.activeConfig.envEntries = rawLines.map((raw, index) => {
              const trimmed = raw.trim();
              if (!trimmed) return { index, type: 'blank', raw };
              if (trimmed.startsWith('#')) return { index, type: 'comment', raw };
              const m = raw.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
              if (!m) return { index, type: 'raw', raw };
              return { index, type: 'entry', prefix: m[1], key: m[2], value: m[3], sensitive: SENSITIVE_RE.test(m[2]), raw };
            });
          }
        }
        state.configMode = nextMode;
        renderActiveConfig();
      });
    }
    byId('cfg-kv-add').addEventListener('click', () => {
      if (!state.activeConfig) return;
      if (!state.activeConfig.envEntries) state.activeConfig.envEntries = [];
      state.activeConfig.envEntries.push({
        index: state.activeConfig.envEntries.length,
        type: 'entry',
        prefix: '',
        key: '',
        value: '',
        sensitive: false,
        raw: '',
      });
      renderEnvRows(state.activeConfig.envEntries);
    });

    // Network
    byId('net-refresh-btn').addEventListener('click', () => loadNetwork(true));

    // Audit & Settings
    byId('audit-refresh-btn').addEventListener('click', loadAuditAndSettings);
    byId('st-extra-add').addEventListener('click', () => {
      const label = byId('st-extra-label').value.trim();
      const filePath = byId('st-extra-path').value.trim();
      const kind = byId('st-extra-kind').value;
      if (!filePath) return;
      state.extraConfigsDraft.push({
        id: label || filePath.split('/').pop(),
        label: label || filePath.split('/').pop(),
        path: filePath,
        kind,
        readOnly: false,
      });
      byId('st-extra-label').value = '';
      byId('st-extra-path').value = '';
      renderExtraConfigsDraft();
    });

    byId('settings-form').addEventListener('submit', async (evt) => {
      evt.preventDefault();
      const btn = byId('st-save-btn');
      setButtonBusy(btn, true, 'Saving…');
      try {
        const res = await apiFetch('/api/admin/settings', {
          method: 'PUT',
          body: {
            thresholds: {
              cpu: { watch: Number(byId('th-cpu-w').value), high: Number(byId('th-cpu-h').value) },
              ram: { watch: Number(byId('th-ram-w').value), high: Number(byId('th-ram-h').value) },
              swap: { watch: Number(byId('th-swap-w').value), high: Number(byId('th-swap-h').value) },
              disk: { watch: Number(byId('th-disk-w').value), high: Number(byId('th-disk-h').value) },
            },
            hermes: {
              bin: byId('st-hm-bin').value.trim(),
              home: byId('st-hm-home').value.trim(),
              logPath: byId('st-hm-log').value.trim(),
            },
            caddy: {
              bin: byId('st-caddy-bin').value.trim(),
              caddyfilePath: byId('st-caddy-file').value.trim(),
              useSudo: byId('st-caddy-sudo').checked,
            },
            extraConfigs: state.extraConfigsDraft,
            notifications: {
              enabled: byId('nt-enabled').checked,
              onDeploySuccess: byId('nt-deploy-ok').checked,
              onDeployFail: byId('nt-deploy-fail').checked,
              onServiceAction: byId('nt-service').checked,
              onConfigSave: byId('nt-config').checked,
              onCaddyReload: byId('nt-caddy').checked,
            },
          },
        });
        byId('settings-status').textContent = 'Saved.';
        showBanner('Settings and alert thresholds saved.', 'ok');
        state.extraConfigsDraft = (res.extraConfigs || []).slice();
        renderExtraConfigsDraft();
        GB().refreshStats();
      } catch (err) {
        showBanner(`Could not save settings: ${err.message}`);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    byId('st-test-tg').addEventListener('click', async () => {
      const btn = byId('st-test-tg');
      setButtonBusy(btn, true, 'Sending…');
      try {
        await apiFetch('/api/admin/settings/test-telegram', { method: 'POST' });
        showBanner('Telegram test message delivered.', 'ok');
      } catch (err) {
        showBanner(`Telegram test failed: ${err.message}`);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    byId('st-logout-all').addEventListener('click', async () => {
      const { confirmed } = await openConfirm({
        title: 'Revoke all sessions',
        desc: 'Signs out every browser session including this one.',
        confirmLabel: 'Revoke all',
        danger: true,
      });
      if (!confirmed) return;
      try {
        await apiFetch('/api/admin/logout-all', { method: 'POST' });
        applyAuthState({ authenticated: false, username: null, configured: state.configured, httpWarning: state.httpWarning });
      } catch (err) {
        showBanner(err.message);
      }
    });

    window.addEventListener('hashchange', () => {
      if (!state.authenticated) return;
      const hashTab = window.location.hash.replace(/^#/, '');
      if (TABS.includes(hashTab) && hashTab !== state.tab) switchTab(hashTab, false);
    });
  }

  async function init() {
    bindEvents();
    try {
      const me = await fetch('/api/auth/me', { credentials: 'same-origin', cache: 'no-store' }).then((r) => r.json());
      applyAuthState(me);
      if (me.authenticated) {
        const hashTab = window.location.hash.replace(/^#/, '');
        switchTab(TABS.includes(hashTab) ? hashTab : 'overview', false);
      }
    } catch {
      /* keep public dashboard running even if /api/auth/me fails */
    }
  }

  window.CommandCenter = {
    onStats() {
      if (state.authenticated && state.tab === 'overview') {
        loadOverviewSummary();
      }
    },
    onResize() {
      if (state.networkData && state.tab === 'network') {
        GB().drawDualSpark(byId('net-io-spark'), state.networkData.net.history, state.networkData.ts, 5 * 60 * 1000);
      }
    },
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
}());
