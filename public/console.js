'use strict';

(function () {
  const byId = (id) => document.getElementById(id);
  const GB = () => window.GateBoard;
  const TABS = ['overview', 'apps', 'hermes', 'configs', 'network', 'ops', 'audit'];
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
    baseDeployDir: '/home/ubuntu',
    hermesData: null,
    hermesLiveSse: null,
    pm2LiveSse: null,
    pm2LogTarget: null,
    configsList: [],
    activeConfig: null,
    configMode: 'kv',
    revealSecrets: false,
    networkData: null,
    settingsData: null,
    extraConfigsDraft: [],
    activeSse: null,
    opsSse: null,
    confirmResolver: null,
    whSecretRevealed: false,
    // Raw unfiltered log buffers for client-side live filtering
    buffers: {
      apps: '',
      hermes: '',
      ops: '',
      deploySaved: '',
    },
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

  function makeDomainLink(domain) {
    const clean = String(domain || '').trim();
    if (!clean) return document.createTextNode('');
    const href = /^https?:\/\//i.test(clean) ? clean : `https://${clean}`;
    return el('a', {
      class: 'domain-link',
      href,
      target: '_blank',
      rel: 'noopener noreferrer',
      text: clean,
    });
  }

  function applyLogFilter(key, outId, filterId, countId) {
    const raw = state.buffers[key] || '';
    const filter = (byId(filterId)?.value || '').trim().toLowerCase();
    const out = byId(outId);
    const countEl = byId(countId);
    if (!out) return;
    const lines = raw ? raw.split(/\r?\n/) : [];
    const matched = filter ? lines.filter((l) => l.toLowerCase().includes(filter)) : lines;
    out.textContent = matched.join('\n') || (raw ? '(no lines match filter)' : '');
    if (countEl) {
      countEl.textContent = filter ? `${matched.length} / ${lines.length} lines` : (lines.length ? `${lines.length} lines` : '');
    }
    out.scrollTop = out.scrollHeight;
  }

  function setBuffer(key, text, outId, filterId, countId) {
    state.buffers[key] = text;
    applyLogFilter(key, outId, filterId, countId);
  }

  function appendBuffer(key, line, outId, filterId, countId) {
    state.buffers[key] = state.buffers[key] ? `${state.buffers[key]}\n${line}` : line;
    // Cap in-memory browser buffer to prevent runaway growth on long-running live tails
    if (state.buffers[key].length > 260000) {
      state.buffers[key] = state.buffers[key].slice(-220000);
    }
    applyLogFilter(key, outId, filterId, countId);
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

  // ── Dialogs ───────────────────────────────────────────────────────────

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

  function closeAllStreams() {
    closeDeployStream();
    closePm2LiveStream();
    closeHermesLiveStream();
    closeOpsStream();
  }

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
      byId('watchdog-banner').hidden = true;
      closeAllStreams();
      state.range = '5m';
      GB().setRangeData('5m', null);
      switchTab('overview', false);
    } else {
      GB().refreshStats();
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

    if (target !== 'hermes') closeHermesLiveStream();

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
    } else if (target === 'ops') {
      loadOps();
    } else if (target === 'audit') {
      loadAuditAndSettings();
    }
  }

  // ── Overview Extensions & Watchdog Strip ──────────────────────────────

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
      const [appsRes, netRes, wdRes] = await Promise.all([
        apiFetch('/api/admin/apps?skipProbes=1'),
        apiFetch('/api/admin/metrics?range=5m'),
        apiFetch('/api/admin/watchdog'),
      ]);
      const apps = appsRes.apps || [];
      const appsOnline = apps.filter((a) => (a.pm2 ? a.pm2.status === 'online' : a.restartType !== 'pm2')).length;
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

      const banner = byId('watchdog-banner');
      const body = byId('watchdog-banner-body');
      const activeAlerts = wdRes.activeAlerts || [];
      if (activeAlerts.length > 0) {
        body.replaceChildren();
        for (const a of activeAlerts) {
          body.append(el('div', { class: 'watchdog-strip-item' }, [
            el('span', {}, [el('strong', { text: `Watchdog: ${a.title}` }), ` — ${a.detail}`]),
            makeBadge('ALERT', 'high'),
          ]));
        }
        banner.hidden = false;
      } else {
        banner.hidden = true;
      }
    } catch {
      /* keep prior summary values */
    }
  }

  // ── Apps Console, SSE Deploy, Rollback & Wizard ───────────────────────

  function closeDeployStream() {
    if (state.activeSse) {
      state.activeSse.close();
      state.activeSse = null;
    }
  }

  function closePm2LiveStream() {
    if (state.pm2LiveSse) {
      state.pm2LiveSse.close();
      state.pm2LiveSse = null;
    }
  }

  function openInlineConsole(title, badgeLabel = 'READY', badgeState = 'idle', initialText = '', { allowFollow = false } = {}) {
    const panel = byId('apps-console');
    byId('apps-console-title').textContent = title;
    const badge = byId('apps-console-badge');
    badge.textContent = badgeLabel;
    badge.dataset.state = badgeState;
    byId('apps-console-follow-wrap').hidden = !allowFollow;
    if (!allowFollow) byId('apps-console-follow').checked = false;
    setBuffer('apps', initialText, 'apps-console-output', 'apps-console-filter', 'apps-console-count');
    panel.hidden = false;
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function followDeployStream(deployId, appName, label = 'Deploy') {
    closeDeployStream();
    closePm2LiveStream();
    openInlineConsole(`${label}: ${appName} (${deployId})`, 'RUNNING', 'watch', '');
    const es = new EventSource(`/api/admin/deploys/${encodeURIComponent(deployId)}/stream`);
    state.activeSse = es;

    es.addEventListener('line', (evt) => {
      try {
        const data = JSON.parse(evt.data);
        appendBuffer('apps', data.line, 'apps-console-output', 'apps-console-filter', 'apps-console-count');
      } catch {
        appendBuffer('apps', evt.data, 'apps-console-output', 'apps-console-filter', 'apps-console-count');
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
          appendBuffer('apps', 'Server is restarting itself. Reconnecting stats in a few seconds...', 'apps-console-output', 'apps-console-filter', 'apps-console-count');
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
        appendBuffer('apps', '[stream disconnected — check Audit > Recent deploys for final log]', 'apps-console-output', 'apps-console-filter', 'apps-console-count');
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
      if (data.baseDeployDir) state.baseDeployDir = data.baseDeployDir;
      byId('wz-base-dir').textContent = `Target base directory on VPS: ${state.baseDeployDir}/<folder>`;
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
        text: 'No managed apps registered yet. Link a discovered PM2 process below, click Add app, or clone one with New from GitHub.',
      }));
    } else {
      for (const app of apps) {
        const pm2Status = app.pm2?.status || '';
        const hasUpdates = Boolean(app.gitUpdate?.ok && app.gitUpdate.behindCount > 0);
        const rowState = app.activeDeployId ? 'watch'
          : (pm2Status === 'errored' || pm2Status === 'stopped' ? 'high'
            : ((app.git?.dirty || hasUpdates) ? 'watch' : 'ok'));

        const titleLine = el('div', { class: 'op-primary' }, [
          el('span', { text: app.name }),
          el('span', { class: 'tag', text: app.runtime || 'node' }),
          app.pm2?.isSelf ? el('span', { class: 'tag', text: 'self' }) : null,
          app.webhookEnabled ? el('span', { class: 'tag', text: 'hook' }) : null,
          hasUpdates ? makeBadge(`${app.gitUpdate.behindCount} UPD`, 'watch') : null,
        ]);

        const subParts = [];
        if (app.pm2) {
          subParts.push(`pm2:${app.pm2.name}`, `${app.pm2.cpu}% CPU`, GB().fmtBytes(app.pm2.memory), `↻${app.pm2.restarts}`);
        } else if (app.pm2Name) {
          subParts.push(`pm2:${app.pm2Name} (not found)`);
        } else {
          subParts.push(`restart:${app.restartType}`);
        }

        const routeNode = el('div', { class: 'op-secondary' });
        if (app.git?.isGitRepo) {
          routeNode.append(`${app.git.branch} @ ${app.git.commit}${app.git.dirty ? ` (${app.git.dirtyCount} dirty)` : ''}`);
        } else if (app.repoPath) {
          routeNode.append(app.git?.error || 'repo unavailable');
        } else {
          routeNode.append('no git repo linked');
        }
        if (app.caddyDomain) {
          const probeTxt = app.probe?.reachable ? `(HTTP ${app.probe.statusCode})` : `(${app.probe?.error || 'unprobed'})`;
          routeNode.append(' · ', makeDomainLink(app.caddyDomain), ' ', el('span', { class: 'nowrap', text: probeTxt }));
        }
        if (hasUpdates && app.gitUpdate.incoming?.length) {
          const top = app.gitUpdate.incoming[0];
          routeNode.append(el('div', {
            class: 'update-preview',
            text: `New: ${top.hash} ${top.subject}${app.gitUpdate.behindCount > 1 ? ` (+${app.gitUpdate.behindCount - 1} more)` : ''}`,
          }));
        }

        const statusCell = el('div', {}, [
          app.activeDeployId
            ? makeBadge('DEPLOYING', 'watch')
            : (app.pm2 ? statusBadgeForPm2(pm2Status) : makeBadge(app.restartType.toUpperCase(), 'idle')),
        ]);

        const actions = [];
        if (app.repoPath) {
          actions.push(el('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            disabled: Boolean(app.activeDeployId),
            text: app.activeDeployId ? 'Deploying…' : 'Deploy',
            onclick: () => triggerDeploy(app),
          }));
          actions.push(el('button', {
            type: 'button',
            class: 'btn btn-sm',
            disabled: Boolean(app.activeDeployId),
            text: 'Rollback',
            onclick: () => openRollbackPanel(app),
          }));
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
          routeNode,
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
      discEl.append(el('p', { class: 'empty-msg', text: 'No unlinked PM2 processes or Caddy routes detected.' }));
      return;
    }

    for (const proc of unlinkedPm2) {
      discEl.append(el('div', { class: 'op-row op-row-3' }, [
        el('div', {}, [
          el('div', { class: 'op-primary' }, [el('span', { text: proc.name }), el('span', { class: 'tag', text: `PM2 · ${proc.runtime}` })]),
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
            onclick: () => openAppForm({ name: proc.name, runtime: proc.runtime, restartType: 'pm2', pm2Name: proc.name, repoPath: proc.cwd || '', branch: 'main' }, true),
          }),
        ]),
      ]));
    }

    for (const route of unlinkedCaddy) {
      const domain = route.domains?.[0] || route.rawLabels?.[0] || 'unknown';
      const target = route.upstreams?.join(', ') || route.staticRoot || 'static';
      discEl.append(el('div', { class: 'op-row op-row-3' }, [
        el('div', {}, [
          el('div', { class: 'op-primary' }, [makeDomainLink(domain), el('span', { class: 'tag', text: 'Caddy' })]),
          el('div', { class: 'op-secondary', text: `-> ${target}` }),
        ]),
        el('div', {}, [makeBadge(route.probe?.reachable ? `HTTP ${route.probe.statusCode}` : 'ROUTE', route.probe?.reachable && route.probe.statusCode < 500 ? 'ok' : 'idle')]),
        el('div', { class: 'op-actions' }, [
          el('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            text: 'Link as app',
            onclick: () => openAppForm({ name: domain, runtime: 'other', restartType: 'caddy', caddyDomain: domain, repoPath: route.staticRoot || '', branch: 'main' }, true),
          }),
        ]),
      ]));
    }
  }

  async function openRollbackPanel(app) {
    const panel = byId('app-rollback-panel');
    const list = byId('app-rollback-list');
    byId('app-rollback-title').textContent = `Rollback: ${app.name}`;
    panel.hidden = false;
    renderSkeletonRows(list, 3);
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    try {
      const res = await apiFetch(`/api/admin/apps/${encodeURIComponent(app.id)}/commits?limit=10`);
      list.replaceChildren();
      for (const c of res.commits || []) {
        list.append(el('div', { class: 'op-row op-row-simple' }, [
          el('div', {}, [
            el('div', { class: 'op-primary' }, [
              el('code', { text: c.shortHash }),
              el('span', { text: c.subject }),
              c.isCurrent ? makeBadge('CURRENT', 'ok') : null,
            ]),
            el('div', { class: 'op-secondary', text: `${c.author} · ${c.date}` }),
          ]),
          el('div', { class: 'op-actions' }, [
            c.isCurrent
              ? null
              : el('button', {
                type: 'button',
                class: 'btn btn-sm btn-danger',
                text: 'Rollback here',
                onclick: () => triggerRollback(app, c),
              }),
          ]),
        ]));
      }
      if (!res.commits?.length) list.append(el('p', { class: 'empty-msg', text: 'No commits found.' }));
    } catch (err) {
      list.replaceChildren(el('p', { class: 'empty-msg', text: `Error loading commits: ${err.message}` }));
    }
  }

  async function triggerRollback(app, commit) {
    const { confirmed } = await openConfirm({
      title: `Rollback ${app.name} to ${commit.shortHash}`,
      desc: `Runs git reset --hard ${commit.shortHash}, rebuilds (if configured), restarts ${app.pm2Name || app.restartType}, and verifies health.`,
      cmd: `git reset --hard ${commit.shortHash}\n${app.buildCommand ? `${app.buildCommand}\n` : ''}restart ${app.pm2Name || app.restartType}`,
      confirmLabel: 'Rollback now',
      danger: true,
    });
    if (!confirmed) return;
    try {
      const res = await apiFetch(`/api/admin/apps/${encodeURIComponent(app.id)}/rollback`, {
        method: 'POST',
        body: { targetCommit: commit.hash },
      });
      byId('app-rollback-panel').hidden = true;
      followDeployStream(res.deployId, app.name, 'Rollback');
      loadApps();
    } catch (err) {
      showBanner(`Rollback failed to start: ${err.message}`);
    }
  }

  function syncAppFormConditionalFields() {
    const rt = byId('af-restart-type').value;
    byId('af-pm2-field').hidden = rt !== 'pm2';
    byId('af-custom-cmd-field').hidden = rt !== 'custom';
  }

  function openAppForm(app = null, isNewPrefill = false) {
    const editing = Boolean(app && app.id && !isNewPrefill);
    byId('app-wizard-panel').hidden = true;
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

    const whBox = byId('af-webhook-box');
    state.whSecretRevealed = false;
    if (editing && app.repoPath) {
      whBox.hidden = false;
      byId('af-wh-enabled').checked = Boolean(app.webhookEnabled);
      byId('af-wh-url').value = `${window.location.origin}${app.webhookPath || `/api/webhooks/github/${app.id}`}`;
      const secEl = byId('af-wh-secret');
      secEl.type = 'password';
      secEl.value = app.hasWebhookSecret ? app.webhookSecretMasked : '';
      byId('af-wh-reveal').textContent = 'Reveal';
    } else {
      whBox.hidden = true;
    }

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
      app.buildCommand || null,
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
      followDeployStream(res.deployId, app.name, 'Deploy');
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
    closeDeployStream();
    closePm2LiveStream();
    state.pm2LogTarget = name;
    openInlineConsole(`PM2 logs: ${name}`, 'LOADING', 'watch', 'Reading log files…', { allowFollow: true });
    try {
      const res = await apiFetch(`/api/admin/pm2/${encodeURIComponent(name)}/logs?lines=200&stream=both`);
      const chunks = [];
      for (const s of res.streams || []) {
        chunks.push(`=== ${s.stream.toUpperCase()}: ${s.path} ===`);
        chunks.push(s.error ? `(error: ${s.error})` : (s.content || '(empty)'));
      }
      setBuffer('apps', chunks.join('\n') || '(no logs available)', 'apps-console-output', 'apps-console-filter', 'apps-console-count');
      const badge = byId('apps-console-badge');
      badge.textContent = 'TAIL';
      badge.dataset.state = 'ok';
    } catch (err) {
      setBuffer('apps', `Could not load PM2 logs: ${err.message}`, 'apps-console-output', 'apps-console-filter', 'apps-console-count');
      const badge = byId('apps-console-badge');
      badge.textContent = 'ERROR';
      badge.dataset.state = 'high';
    }
  }

  function startPm2LiveStream(name) {
    closePm2LiveStream();
    if (!name) return;
    setBuffer('apps', '', 'apps-console-output', 'apps-console-filter', 'apps-console-count');
    const es = new EventSource(`/api/admin/pm2/${encodeURIComponent(name)}/logs/stream`);
    state.pm2LiveSse = es;
    byId('apps-console-badge').textContent = 'LIVE SSE';
    byId('apps-console-badge').dataset.state = 'ok';
    es.addEventListener('line', (evt) => {
      try {
        const d = JSON.parse(evt.data);
        appendBuffer('apps', d.line, 'apps-console-output', 'apps-console-filter', 'apps-console-count');
      } catch {
        appendBuffer('apps', evt.data, 'apps-console-output', 'apps-console-filter', 'apps-console-count');
      }
    });
    es.onerror = () => {
      byId('apps-console-badge').textContent = 'PAUSED';
      byId('apps-console-badge').dataset.state = 'watch';
      closePm2LiveStream();
    };
  }

  // ── Hermes View ───────────────────────────────────────────────────────

  function closeHermesLiveStream() {
    if (state.hermesLiveSse) {
      state.hermesLiveSse.close();
      state.hermesLiveSse = null;
    }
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
      if (byId('hm-log-live').checked) startHermesLiveStream();
      else await loadHermesLogs();
    } catch (err) {
      showBanner(`Could not load Hermes status: ${err.message}`);
    }
  }

  async function loadHermesLogs() {
    const file = byId('hm-log-select').value;
    const meta = byId('hm-log-meta');
    try {
      const url = file ? `/api/admin/hermes/logs?file=${encodeURIComponent(file)}&lines=200` : '/api/admin/hermes/logs?lines=200';
      const data = await apiFetch(url);
      if (!data.available) {
        meta.textContent = data.error || 'No log files available.';
        setBuffer('hermes', 'No log output found.', 'hm-log-output', 'hm-log-filter', 'hm-log-count');
        return;
      }
      meta.textContent = `${data.path} · ${data.lines} lines${data.truncated ? ' (tail capped at 128 KB)' : ''}`;
      setBuffer('hermes', data.content || '(file is empty)', 'hm-log-output', 'hm-log-filter', 'hm-log-count');
    } catch (err) {
      meta.textContent = err.message;
      setBuffer('hermes', `Error reading Hermes logs: ${err.message}`, 'hm-log-output', 'hm-log-filter', 'hm-log-count');
    }
  }

  function startHermesLiveStream() {
    closeHermesLiveStream();
    const file = byId('hm-log-select').value;
    const url = file ? `/api/admin/hermes/logs/stream?file=${encodeURIComponent(file)}` : '/api/admin/hermes/logs/stream';
    setBuffer('hermes', '', 'hm-log-output', 'hm-log-filter', 'hm-log-count');
    byId('hm-log-meta').textContent = `Live SSE stream: ${file || 'latest log'}`;
    const es = new EventSource(url);
    state.hermesLiveSse = es;
    es.addEventListener('line', (evt) => {
      try {
        const d = JSON.parse(evt.data);
        appendBuffer('hermes', d.line, 'hm-log-output', 'hm-log-filter', 'hm-log-count');
      } catch {
        appendBuffer('hermes', evt.data, 'hm-log-output', 'hm-log-filter', 'hm-log-count');
      }
    });
    es.onerror = () => {
      byId('hm-log-meta').textContent = 'Live stream disconnected.';
      closeHermesLiveStream();
    };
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
          el('button', { type: 'button', class: 'btn btn-sm', disabled: !data.writable, text: 'Restore', onclick: () => restoreConfigBackup(data.meta.id, b.name) }),
        ]));
      }
    }
  }

  function renderEnvRows(entries) {
    const container = byId('cfg-kv-rows');
    container.replaceChildren();
    const writable = Boolean(state.activeConfig?.writable);
    const onlyVars = entries.filter((e) => e.type === 'entry');
    if (!onlyVars.length) container.append(el('p', { class: 'meta-text', text: 'No KEY=VALUE entries yet. Click Add variable.' }));

    for (const entry of onlyVars) {
      const keyInput = el('input', { type: 'text', value: entry.key, readonly: !writable, 'aria-label': 'Environment variable name' });
      const valInput = el('input', {
        type: entry.sensitive && !state.revealSecrets ? 'password' : 'text',
        value: entry.value,
        readonly: !writable,
        class: entry.sensitive && !state.revealSecrets ? 'secret-masked' : '',
        'aria-label': `Value for ${entry.key}`,
      });
      keyInput.addEventListener('input', () => { entry.key = keyInput.value; entry.sensitive = SENSITIVE_RE.test(entry.key); });
      valInput.addEventListener('input', () => { entry.value = valInput.value; });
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
      const lines = (data.envEntries || []).map((entry) => (entry.type === 'entry' ? `${entry.prefix || ''}${entry.key.trim()}=${entry.value}` : entry.raw))
        .filter((l) => l !== undefined && l !== null);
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
    try { content = collectActiveConfigContent(); } catch (err) { showCfgStatus(err.message, 'high'); return; }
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
      const res = await apiFetch('/api/admin/caddy/validate', { method: 'POST', body: { content: byId('cfg-raw-textarea').value } });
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
      await apiFetch(`/api/admin/configs/${encodeURIComponent(configId)}/restore`, { method: 'POST', body: { backupName } });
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
      const data = await apiFetch(forceRefresh ? '/api/admin/network/refresh' : '/api/admin/network', { method: forceRefresh ? 'POST' : 'GET' });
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
        const domainNode = el('div', { class: 'op-primary' });
        (site.domains || []).forEach((d, idx) => {
          if (idx > 0) domainNode.append(', ');
          domainNode.append(makeDomainLink(d));
        });
        sitesEl.append(el('div', { class: 'op-row op-row-sites', 'data-state': rowState }, [
          el('div', {}, [domainNode, el('div', { class: 'op-secondary', text: `line ${site.line}${probe?.latencyMs != null ? ` · ${probe.latencyMs}ms` : ''}` })]),
          el('div', { class: 'op-secondary', text: site.upstreams?.length ? site.upstreams.join(', ') : (site.staticRoot || 'static') }),
          el('div', { class: 'col-right' }, [
            probe?.reachable ? makeBadge(`HTTP ${probe.statusCode}`, probe.statusCode < 400 ? 'ok' : (probe.statusCode < 500 ? 'watch' : 'high')) : makeBadge('DOWN', probe?.url ? 'high' : 'idle'),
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
            el('div', { class: 'op-primary' }, [el('span', { text: proc.name }), el('span', { class: 'tag', text: proc.runtime })]),
            el('div', { class: 'op-secondary', text: `${proc.cpu}% CPU · ${GB().fmtBytes(proc.memory)} · up ${GB().fmtDuration(proc.uptimeSec)} · ↻${proc.restarts}` }),
          ]),
          statusBadgeForPm2(proc.status),
        ]));
      }
    }
  }

  // ── Ops Tab (Presets, Cron, Storage Cleanup) ──────────────────────────

  function closeOpsStream() {
    if (state.opsSse) {
      state.opsSse.close();
      state.opsSse = null;
    }
  }

  function followOpsStream(deployId, title) {
    closeOpsStream();
    const panel = byId('ops-console');
    byId('ops-console-title').textContent = title;
    const badge = byId('ops-console-badge');
    badge.textContent = 'RUNNING';
    badge.dataset.state = 'watch';
    setBuffer('ops', '', 'ops-console-output', 'ops-console-filter', 'ops-console-count');
    panel.hidden = false;
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    const es = new EventSource(`/api/admin/deploys/${encodeURIComponent(deployId)}/stream`);
    state.opsSse = es;
    es.addEventListener('line', (evt) => {
      try { appendBuffer('ops', JSON.parse(evt.data).line, 'ops-console-output', 'ops-console-filter', 'ops-console-count'); } catch { /* ignore */ }
    });
    es.addEventListener('done', (evt) => {
      let rec = null;
      try { rec = JSON.parse(evt.data); } catch { /* ignore */ }
      badge.textContent = rec?.status === 'success' ? 'SUCCESS' : 'FAILED';
      badge.dataset.state = rec?.status === 'success' ? 'ok' : 'high';
      closeOpsStream();
    });
    es.onerror = () => {
      if (badge.textContent === 'RUNNING') {
        badge.textContent = 'DONE';
        badge.dataset.state = 'idle';
      }
      closeOpsStream();
    };
  }

  async function loadOps() {
    try {
      const [presetsRes, cronRes, storageRes] = await Promise.all([
        apiFetch('/api/admin/ops/presets'),
        apiFetch('/api/admin/ops/cron'),
        apiFetch('/api/admin/ops/storage'),
      ]);
      renderPresets(presetsRes.presets || []);
      renderCron(cronRes);
      renderStorage(storageRes);
    } catch (err) {
      showBanner(`Could not load Ops tab: ${err.message}`);
    }
  }

  function renderPresets(presets) {
    const list = byId('ops-presets-list');
    list.replaceChildren();
    if (!presets.length) {
      list.append(el('p', { class: 'empty-msg', text: 'No command presets saved yet.' }));
      return;
    }
    for (const p of presets) {
      list.append(el('div', { class: 'op-row op-row-simple' }, [
        el('div', {}, [
          el('div', { class: 'op-primary', text: p.label }),
          el('div', { class: 'op-secondary', text: `${p.description ? `${p.description} · ` : ''}${p.command === '__builtin:git-status-all__' ? 'built-in git check' : p.command}` }),
        ]),
        el('div', { class: 'op-actions' }, [
          el('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            text: 'Run',
            onclick: async () => {
              try {
                const res = await apiFetch(`/api/admin/ops/presets/${encodeURIComponent(p.id)}/run`, { method: 'POST' });
                followOpsStream(res.deployId, `Preset: ${p.label}`);
              } catch (err) { showBanner(`Preset failed: ${err.message}`); }
            },
          }),
          el('button', {
            type: 'button',
            class: 'btn btn-sm btn-danger',
            text: 'Delete',
            onclick: async () => {
              const { confirmed } = await openConfirm({ title: `Delete preset "${p.label}"`, desc: 'Removes this preset from Command Center.', confirmLabel: 'Delete', danger: true });
              if (!confirmed) return;
              const r = await apiFetch(`/api/admin/ops/presets/${encodeURIComponent(p.id)}`, { method: 'DELETE' });
              renderPresets(r.presets || []);
            },
          }),
        ]),
      ]));
    }
  }

  function renderCron(cron) {
    const list = byId('ops-cron-list');
    list.replaceChildren();
    if (!cron.available) {
      list.append(el('p', { class: 'empty-msg', text: cron.error || 'crontab is unavailable on this host.' }));
      return;
    }
    const jobs = (cron.entries || []).filter((e) => e.type === 'job' || e.type === 'paused');
    if (!jobs.length) {
      list.append(el('p', { class: 'empty-msg', text: 'No user crontab jobs found. Click Add job to schedule one.' }));
      return;
    }
    for (const j of jobs) {
      const paused = j.type === 'paused';
      list.append(el('div', { class: 'op-row op-row-3', 'data-state': paused ? 'watch' : 'idle' }, [
        el('div', {}, [
          el('div', { class: 'op-primary' }, [el('code', { text: j.schedule })]),
          el('div', { class: 'op-secondary', text: j.command }),
        ]),
        el('div', {}, [makeBadge(paused ? 'PAUSED' : 'ACTIVE', paused ? 'watch' : 'ok')]),
        el('div', { class: 'op-actions' }, [
          el('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            text: 'Run now',
            onclick: async () => {
              const { confirmed } = await openConfirm({ title: 'Run cron job now', desc: 'Executes this scheduled command immediately.', cmd: j.command, confirmLabel: 'Run now' });
              if (!confirmed) return;
              try {
                const res = await apiFetch(`/api/admin/ops/cron/${j.index}/run`, { method: 'POST' });
                followOpsStream(res.deployId, `Cron: ${j.schedule}`);
              } catch (err) { showBanner(`Cron run failed: ${err.message}`); }
            },
          }),
          el('button', {
            type: 'button',
            class: 'btn btn-sm',
            text: paused ? 'Resume' : 'Pause',
            onclick: async () => {
              try {
                const updated = await apiFetch(`/api/admin/ops/cron/${j.index}/toggle`, { method: 'POST' });
                renderCron(updated);
                showBanner(paused ? 'Cron job resumed.' : 'Cron job paused.', 'ok');
              } catch (err) { showBanner(err.message); }
            },
          }),
          el('button', {
            type: 'button',
            class: 'btn btn-sm btn-danger',
            text: 'Delete',
            onclick: async () => {
              const { confirmed } = await openConfirm({ title: 'Delete cron job', desc: 'Removes this line from crontab (backup saved automatically).', cmd: `${j.schedule} ${j.command}`, confirmLabel: 'Delete', danger: true });
              if (!confirmed) return;
              try {
                const updated = await apiFetch(`/api/admin/ops/cron/${j.index}`, { method: 'DELETE' });
                renderCron(updated);
                showBanner('Cron job deleted.', 'ok');
              } catch (err) { showBanner(err.message); }
            },
          }),
        ]),
      ]));
    }
  }

  function renderStorage(storage) {
    const root = storage.root || {};
    byId('ops-storage-root').textContent = root.total
      ? `Root /: ${GB().fmtBytes(root.used)} / ${GB().fmtBytes(root.total)} (${root.percent}%)`
      : 'Root / unavailable';

    const list = byId('ops-storage-list');
    list.replaceChildren();
    const dirs = storage.directories || [];
    const maxBytes = Math.max(1, ...dirs.map((d) => d.bytes || 0));
    for (const d of dirs) {
      const pct = Math.min(100, Math.round(((d.bytes || 0) / maxBytes) * 100));
      list.append(el('div', { class: 'storage-row' }, [
        el('div', {}, [
          el('div', { class: 'op-primary', text: d.label }),
          el('div', { class: 'op-secondary', text: d.exists ? d.path : `${d.path} (missing)` }),
        ]),
        el('div', { class: 'storage-bar-track' }, [
          el('div', { class: 'storage-bar-fill', style: `width:${pct}%` }),
        ]),
        el('div', { class: 'storage-size', text: GB().fmtBytes(d.bytes || 0) }),
      ]));
    }
  }

  async function triggerCleanup(action, title, desc, cmd) {
    const { confirmed } = await openConfirm({ title, desc, cmd, confirmLabel: 'Run cleanup', danger: true });
    if (!confirmed) return;
    try {
      const res = await apiFetch(`/api/admin/ops/cleanup/${encodeURIComponent(action)}`, { method: 'POST' });
      const reclaimed = res.reclaimedBytes ? ` (reclaimed ${GB().fmtBytes(res.reclaimedBytes)})` : '';
      showBanner(`Cleanup ${action} completed${reclaimed}.`, 'ok');
      const st = await apiFetch('/api/admin/ops/storage');
      renderStorage(st);
    } catch (err) {
      showBanner(`Cleanup failed: ${err.message}`);
    }
  }

  // ── Audit, Watchdog & Settings View ───────────────────────────────────

  async function loadAuditAndSettings() {
    try {
      const [deploysRes, auditRes, settingsRes, wdRes] = await Promise.all([
        apiFetch('/api/admin/deploys?limit=30'),
        apiFetch('/api/admin/audit?limit=60'),
        apiFetch('/api/admin/settings'),
        apiFetch('/api/admin/watchdog'),
      ]);
      renderDeploys(deploysRes.deploys || []);
      renderAudit(auditRes.entries || []);
      renderWatchdog(wdRes);
      state.settingsData = settingsRes;
      state.extraConfigsDraft = (settingsRes.extraConfigs || []).slice();
      renderSettings(settingsRes);
    } catch (err) {
      showBanner(`Could not load audit/settings: ${err.message}`);
    }
  }

  function renderWatchdog(wd) {
    const active = wd.activeAlerts || [];
    byId('wd-status-meta').textContent = wd.enabled
      ? `${active.length} active · last check ${wd.lastCheckAt ? formatTs(wd.lastCheckAt) : 'pending'}`
      : 'Disabled';
    const list = byId('wd-history-list');
    list.replaceChildren();
    const items = [...active.map((a) => ({ ...a, type: 'active', ts: a.sinceAt })), ...(wd.history || [])].slice(0, 20);
    if (!items.length) {
      list.append(el('p', { class: 'empty-msg', text: 'No watchdog alerts recorded. All monitored thresholds are clear.' }));
      return;
    }
    for (const item of items) {
      const badgeState = item.type === 'recovered' ? 'ok' : 'high';
      const label = item.type === 'active' ? 'ACTIVE' : (item.type === 'recovered' ? 'RECOVERED' : 'ALERT');
      list.append(el('div', { class: 'op-row op-row-simple', 'data-state': item.type === 'active' ? 'high' : 'idle' }, [
        el('div', {}, [
          el('div', { class: 'op-primary', text: item.title }),
          el('div', { class: 'op-secondary', text: `${formatTs(item.ts)} · ${item.detail}` }),
        ]),
        makeBadge(label, badgeState),
      ]));
    }
  }

  function renderDeploys(deploys) {
    const elList = byId('deploys-list');
    elList.replaceChildren();
    byId('deploys-meta').textContent = `${deploys.length} recorded`;
    if (!deploys.length) {
      elList.append(el('p', { class: 'empty-msg', text: 'No deploys or rollbacks have run yet.' }));
      return;
    }
    for (const d of deploys) {
      elList.append(el('div', {
        class: 'op-row op-row-simple op-row-clickable',
        onclick: () => openSavedDeployLog(d.deployId),
      }, [
        el('div', {}, [
          el('div', { class: 'op-primary' }, [
            el('span', { text: `${d.appName} (${d.branch})` }),
            d.type === 'rollback' ? el('span', { class: 'tag', text: 'rollback' }) : null,
          ]),
          el('div', { class: 'op-secondary', text: `${formatTs(d.startedAt)} · ${d.oldCommit || '?'} -> ${d.newCommit || '?'} · ${(d.durationMs / 1000).toFixed(1)}s · ${d.actor || ''}` }),
        ]),
        makeBadge(d.status.toUpperCase(), d.status === 'success' ? 'ok' : (d.status === 'failed' ? 'high' : 'watch')),
      ]));
    }
  }

  async function openSavedDeployLog(deployId) {
    const wrap = byId('deploy-saved-log-wrap');
    wrap.hidden = false;
    setBuffer('deploySaved', `Loading ${deployId}…`, 'deploy-saved-log', 'deploy-saved-filter', 'deploy-saved-count');
    try {
      const res = await apiFetch(`/api/admin/deploys/${encodeURIComponent(deployId)}/log`);
      setBuffer('deploySaved', res.content || '(empty log)', 'deploy-saved-log', 'deploy-saved-filter', 'deploy-saved-count');
    } catch (err) {
      setBuffer('deploySaved', `Error: ${err.message}`, 'deploy-saved-log', 'deploy-saved-filter', 'deploy-saved-count');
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
      const badgeState = a.status === 'ok' || a.status === 'success' ? 'ok' : (a.status === 'failed' || a.status === 'locked' || a.status === 'high' ? 'high' : 'idle');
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
        el('button', { type: 'button', class: 'btn btn-sm btn-danger', text: 'Remove', onclick: () => { state.extraConfigsDraft.splice(idx, 1); renderExtraConfigsDraft(); } }),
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

    const wd = s.watchdog || {};
    byId('wd-enabled').checked = wd.enabled !== false;
    byId('wd-recovery').checked = wd.notifyRecovery !== false;
    byId('wd-metric-sustain').value = wd.metricSustainSec ?? 60;
    byId('wd-service-sustain').value = wd.serviceSustainSec ?? 15;
    byId('wd-cooldown').value = wd.cooldownMin ?? 30;
    byId('wd-ssl-days').value = wd.sslWarnDays ?? 14;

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

  function bindFilter(key, outId, filterId, clearId, countId) {
    const inp = byId(filterId);
    const clr = byId(clearId);
    if (inp) inp.addEventListener('input', () => applyLogFilter(key, outId, filterId, countId));
    if (clr) clr.addEventListener('click', () => { if (inp) inp.value = ''; applyLogFilter(key, outId, filterId, countId); });
  }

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
        await apiFetch('/api/auth/login', { method: 'POST', body: { username: byId('login-username').value.trim(), password: byId('login-password').value } });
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
      try { await apiFetch('/api/auth/logout', { method: 'POST' }); } finally {
        applyAuthState({ authenticated: false, username: null, configured: state.configured, httpWarning: state.httpWarning });
        GB().refreshStats();
      }
    });

    byId('http-advisory-dismiss').addEventListener('click', () => { state.advisoryDismissed = true; byId('http-advisory').hidden = true; });
    byId('cc-banner-close').addEventListener('click', hideBanner);

    byId('confirm-close').addEventListener('click', () => closeConfirm(false));
    byId('confirm-cancel').addEventListener('click', () => closeConfirm(false));
    byId('confirm-form').addEventListener('submit', (evt) => { evt.preventDefault(); closeConfirm(true); });
    byId('confirm-dialog').addEventListener('cancel', (evt) => { evt.preventDefault(); closeConfirm(false); });

    for (const btn of document.querySelectorAll('.nav-tab')) {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    }

    byId('gw-quick-restart').addEventListener('click', () => triggerHermesAction('restart'));
    for (const btn of document.querySelectorAll('#range-switcher .range-btn')) {
      btn.addEventListener('click', () => loadRangeMetrics(btn.dataset.range));
    }

    // Filter toolbars
    bindFilter('apps', 'apps-console-output', 'apps-console-filter', 'apps-console-filter-clear', 'apps-console-count');
    bindFilter('hermes', 'hm-log-output', 'hm-log-filter', 'hm-log-filter-clear', 'hm-log-count');
    bindFilter('ops', 'ops-console-output', 'ops-console-filter', 'ops-console-filter-clear', 'ops-console-count');
    bindFilter('deploySaved', 'deploy-saved-log', 'deploy-saved-filter', 'deploy-saved-clear', 'deploy-saved-count');

    // Apps
    byId('apps-refresh-btn').addEventListener('click', loadApps);
    byId('apps-check-updates-btn').addEventListener('click', async () => {
      const btn = byId('apps-check-updates-btn');
      setButtonBusy(btn, true, 'Checking…');
      try {
        await apiFetch('/api/admin/apps/check-updates', { method: 'POST', body: { force: true } });
        await loadApps();
        showBanner('GitHub update check completed.', 'ok');
      } catch (err) { showBanner(`Update check failed: ${err.message}`); } finally { setButtonBusy(btn, false); }
    });
    byId('apps-add-btn').addEventListener('click', () => openAppForm(null));
    byId('apps-wizard-btn').addEventListener('click', () => {
      closeAppForm();
      byId('wz-error').hidden = true;
      byId('app-wizard-panel').hidden = false;
      byId('wz-base-dir').textContent = `Target base directory on VPS: ${state.baseDeployDir}/<folder>`;
      byId('wz-repo').focus();
    });
    byId('app-wizard-close').addEventListener('click', () => { byId('app-wizard-panel').hidden = true; });
    byId('wz-cancel-btn').addEventListener('click', () => { byId('app-wizard-panel').hidden = true; });
    byId('app-wizard-form').addEventListener('submit', async (evt) => {
      evt.preventDefault();
      const errEl = byId('wz-error');
      errEl.hidden = true;
      const btn = byId('wz-submit-btn');
      setButtonBusy(btn, true, 'Starting…');
      try {
        const res = await apiFetch('/api/admin/apps/provision', {
          method: 'POST',
          body: {
            repoUrl: byId('wz-repo').value.trim(),
            name: byId('wz-name').value.trim(),
            folderName: byId('wz-folder').value.trim(),
            pm2Name: byId('wz-pm2').value.trim(),
            branch: byId('wz-branch').value.trim() || 'main',
            runtime: byId('wz-runtime').value,
            port: byId('wz-port').value.trim(),
            caddyDomain: byId('wz-domain').value.trim(),
            buildCommand: byId('wz-build').value.trim(),
            startCommand: byId('wz-start').value.trim(),
            envContent: byId('wz-env').value,
          },
        });
        byId('app-wizard-panel').hidden = true;
        followDeployStream(res.deployId, byId('wz-name').value.trim(), 'Provision');
      } catch (err) {
        errEl.textContent = err.message;
        errEl.hidden = false;
      } finally {
        setButtonBusy(btn, false);
      }
    });

    byId('app-rollback-close').addEventListener('click', () => { byId('app-rollback-panel').hidden = true; });
    byId('app-form-cancel').addEventListener('click', closeAppForm);
    byId('af-cancel-btn').addEventListener('click', closeAppForm);
    byId('af-restart-type').addEventListener('change', syncAppFormConditionalFields);
    byId('apps-console-close').addEventListener('click', () => { closeDeployStream(); closePm2LiveStream(); byId('apps-console').hidden = true; });
    byId('apps-console-follow').addEventListener('change', (evt) => {
      if (evt.target.checked && state.pm2LogTarget) startPm2LiveStream(state.pm2LogTarget);
      else closePm2LiveStream();
    });
    byId('apps-console-copy').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(byId('apps-console-output').textContent); showBanner('Console output copied.', 'ok'); } catch { showBanner('Clipboard copy unavailable.'); }
    });

    // Webhook controls inside Edit App
    byId('af-wh-copy-url').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(byId('af-wh-url').value); showBanner('Webhook URL copied.', 'ok'); } catch { showBanner('Clipboard copy unavailable.'); }
    });
    byId('af-wh-reveal').addEventListener('click', async () => {
      const id = byId('af-id').value.trim();
      const input = byId('af-wh-secret');
      if (!id) return;
      if (state.whSecretRevealed) {
        input.type = 'password';
        state.whSecretRevealed = false;
        byId('af-wh-reveal').textContent = 'Reveal';
        return;
      }
      try {
        const res = await apiFetch(`/api/admin/apps/${encodeURIComponent(id)}/webhook-secret`);
        input.value = res.webhookSecret || '';
        input.type = 'text';
        state.whSecretRevealed = true;
        byId('af-wh-reveal').textContent = 'Hide';
      } catch (err) { showBanner(err.message); }
    });
    byId('af-wh-copy-secret').addEventListener('click', async () => {
      const id = byId('af-id').value.trim();
      if (!id) return;
      try {
        const res = await apiFetch(`/api/admin/apps/${encodeURIComponent(id)}/webhook-secret`);
        if (!res.webhookSecret) { showBanner('No webhook secret yet — click Rotate first.'); return; }
        await navigator.clipboard.writeText(res.webhookSecret);
        showBanner('Webhook secret copied.', 'ok');
      } catch (err) { showBanner(err.message); }
    });
    byId('af-wh-rotate').addEventListener('click', async () => {
      const id = byId('af-id').value.trim();
      if (!id) return;
      const { confirmed } = await openConfirm({ title: 'Rotate webhook secret', desc: 'Generates a new HMAC-SHA256 secret and enables the webhook. Update the secret in GitHub repo settings.', confirmLabel: 'Rotate secret' });
      if (!confirmed) return;
      try {
        const res = await apiFetch(`/api/admin/apps/${encodeURIComponent(id)}/webhook/rotate`, { method: 'POST', body: { enabled: true } });
        byId('af-wh-enabled').checked = true;
        byId('af-wh-secret').value = res.webhookSecret;
        byId('af-wh-secret').type = 'text';
        state.whSecretRevealed = true;
        byId('af-wh-reveal').textContent = 'Hide';
        showBanner('Webhook secret rotated. Copy it into your GitHub Webhook settings.', 'ok');
      } catch (err) { showBanner(err.message); }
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
        webhookEnabled: editId ? byId('af-wh-enabled').checked : false,
      };
      const btn = byId('af-save-btn');
      setButtonBusy(btn, true, 'Saving…');
      try {
        await apiFetch(editId ? `/api/admin/apps/${encodeURIComponent(editId)}` : '/api/admin/apps', { method: editId ? 'PUT' : 'POST', body });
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
      const { confirmed } = await openConfirm({ title: `Delete managed app "${name}"`, desc: 'Removes the app entry from Command Center registry. Your git repository and PM2 process are untouched.', confirmLabel: 'Delete app', danger: true });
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
    byId('hm-log-select').addEventListener('change', () => (byId('hm-log-live').checked ? startHermesLiveStream() : loadHermesLogs()));
    byId('hm-log-refresh').addEventListener('click', loadHermesLogs);
    byId('hm-log-live').addEventListener('change', (evt) => (evt.target.checked ? startHermesLiveStream() : closeHermesLiveStream()));
    byId('hermes-edit-env').addEventListener('click', async () => { switchTab('configs'); await loadConfigList('hermes:env'); });
    byId('hermes-edit-cfg').addEventListener('click', async () => { switchTab('configs'); await loadConfigList('hermes:config'); });

    // Configs
    byId('cfg-list-refresh').addEventListener('click', () => loadConfigList());
    byId('cfg-reload-disk').addEventListener('click', () => state.activeConfig && openConfigFile(state.activeConfig.meta.id));
    byId('cfg-save').addEventListener('click', () => saveActiveConfig(false));
    byId('cfg-save-reload').addEventListener('click', () => saveActiveConfig(true));
    byId('cfg-validate-caddy').addEventListener('click', validateCaddyDraft);
    byId('cfg-reveal-secrets').addEventListener('change', (evt) => { state.revealSecrets = evt.target.checked; renderActiveConfig(); });
    for (const btn of document.querySelectorAll('#cfg-mode-group .range-btn')) {
      btn.addEventListener('click', () => {
        if (!state.activeConfig || state.activeConfig.meta.kind !== 'env') return;
        const nextMode = btn.dataset.cfgMode;
        if (nextMode === state.configMode) return;
        if (state.configMode === 'kv') {
          try { state.activeConfig.content = collectActiveConfigContent(); } catch { /* ignore */ }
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
      state.activeConfig.envEntries.push({ index: state.activeConfig.envEntries.length, type: 'entry', prefix: '', key: '', value: '', sensitive: false, raw: '' });
      renderEnvRows(state.activeConfig.envEntries);
    });

    // Network
    byId('net-refresh-btn').addEventListener('click', () => loadNetwork(true));

    // Ops
    byId('ops-refresh-btn').addEventListener('click', loadOps);
    byId('ops-console-close').addEventListener('click', () => { closeOpsStream(); byId('ops-console').hidden = true; });
    byId('ops-console-copy').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(byId('ops-console-output').textContent); showBanner('Ops output copied.', 'ok'); } catch { showBanner('Clipboard copy unavailable.'); }
    });
    byId('ops-preset-toggle-form').addEventListener('click', () => { byId('ops-preset-form').hidden = !byId('ops-preset-form').hidden; });
    byId('ops-preset-cancel').addEventListener('click', () => { byId('ops-preset-form').hidden = true; });
    byId('ops-preset-form').addEventListener('submit', async (evt) => {
      evt.preventDefault();
      try {
        const res = await apiFetch('/api/admin/ops/presets', {
          method: 'POST',
          body: { label: byId('pr-label').value.trim(), description: byId('pr-desc').value.trim(), command: byId('pr-cmd').value.trim() },
        });
        byId('pr-label').value = '';
        byId('pr-desc').value = '';
        byId('pr-cmd').value = '';
        byId('ops-preset-form').hidden = true;
        renderPresets(res.presets || []);
        showBanner('Preset saved.', 'ok');
      } catch (err) { showBanner(err.message); }
    });
    byId('ops-cron-toggle-form').addEventListener('click', () => { byId('ops-cron-form').hidden = !byId('ops-cron-form').hidden; });
    byId('ops-cron-cancel').addEventListener('click', () => { byId('ops-cron-form').hidden = true; });
    byId('ops-cron-form').addEventListener('submit', async (evt) => {
      evt.preventDefault();
      try {
        const res = await apiFetch('/api/admin/ops/cron', {
          method: 'POST',
          body: { schedule: byId('cr-schedule').value.trim(), command: byId('cr-cmd').value.trim() },
        });
        byId('cr-schedule').value = '';
        byId('cr-cmd').value = '';
        byId('ops-cron-form').hidden = true;
        renderCron(res);
        showBanner('Cron job added (backup saved).', 'ok');
      } catch (err) { showBanner(err.message); }
    });
    byId('cleanup-pm2-flush').addEventListener('click', () => triggerCleanup('pm2-flush', 'PM2 Flush logs', 'Clears ~/.pm2/logs output and error files.', 'pm2 flush'));
    byId('cleanup-hermes-trim').addEventListener('click', () => triggerCleanup('hermes-trim', 'Trim Hermes logs (>5 MB)', 'Truncates Hermes log files over 5 MB in place without deleting inodes.', 'truncate -s 0 ~/.hermes/logs/*.log (>5MB)'));
    byId('cleanup-prune-data').addEventListener('click', () => triggerCleanup('prune-data', 'Prune old Command Center data', 'Keeps the latest 30 deploy logs and 10 .bak snapshots per config file.', 'prune data/deploy-logs & data/backups'));

    // Audit & Settings
    byId('audit-refresh-btn').addEventListener('click', loadAuditAndSettings);
    byId('audit-ssl-check-btn').addEventListener('click', async () => {
      const btn = byId('audit-ssl-check-btn');
      setButtonBusy(btn, true, 'Checking…');
      try {
        const res = await apiFetch('/api/admin/watchdog/check-ssl', { method: 'POST' });
        renderWatchdog(res.status);
        showBanner(`SSL check completed (${res.checked || 0} domain(s)).`, 'ok');
      } catch (err) { showBanner(err.message); } finally { setButtonBusy(btn, false); }
    });
    byId('st-extra-add').addEventListener('click', () => {
      const label = byId('st-extra-label').value.trim();
      const filePath = byId('st-extra-path').value.trim();
      const kind = byId('st-extra-kind').value;
      if (!filePath) return;
      state.extraConfigsDraft.push({ id: label || filePath.split('/').pop(), label: label || filePath.split('/').pop(), path: filePath, kind, readOnly: false });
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
            watchdog: {
              enabled: byId('wd-enabled').checked,
              notifyRecovery: byId('wd-recovery').checked,
              metricSustainSec: Number(byId('wd-metric-sustain').value),
              serviceSustainSec: Number(byId('wd-service-sustain').value),
              cooldownMin: Number(byId('wd-cooldown').value),
              sslWarnDays: Number(byId('wd-ssl-days').value),
            },
            hermes: { bin: byId('st-hm-bin').value.trim(), home: byId('st-hm-home').value.trim(), logPath: byId('st-hm-log').value.trim() },
            caddy: { bin: byId('st-caddy-bin').value.trim(), caddyfilePath: byId('st-caddy-file').value.trim(), useSudo: byId('st-caddy-sudo').checked },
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
        showBanner('Settings, thresholds, and watchdog rules saved.', 'ok');
        state.extraConfigsDraft = (res.extraConfigs || []).slice();
        renderExtraConfigsDraft();
        GB().refreshStats();
      } catch (err) { showBanner(`Could not save settings: ${err.message}`); } finally { setButtonBusy(btn, false); }
    });

    byId('st-test-tg').addEventListener('click', async () => {
      const btn = byId('st-test-tg');
      setButtonBusy(btn, true, 'Sending…');
      try {
        await apiFetch('/api/admin/settings/test-telegram', { method: 'POST' });
        showBanner('Telegram test message delivered.', 'ok');
      } catch (err) { showBanner(`Telegram test failed: ${err.message}`); } finally { setButtonBusy(btn, false); }
    });

    byId('st-logout-all').addEventListener('click', async () => {
      const { confirmed } = await openConfirm({ title: 'Revoke all sessions', desc: 'Signs out every browser session including this one.', confirmLabel: 'Revoke all', danger: true });
      if (!confirmed) return;
      try {
        await apiFetch('/api/admin/logout-all', { method: 'POST' });
        applyAuthState({ authenticated: false, username: null, configured: state.configured, httpWarning: state.httpWarning });
        GB().refreshStats();
      } catch (err) { showBanner(err.message); }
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
    } catch { /* keep public dashboard running */ }
  }

  window.CommandCenter = {
    onStats() {
      if (state.authenticated && state.tab === 'overview') loadOverviewSummary();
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
