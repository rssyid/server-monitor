'use strict';

(function () {
  const byId = (id) => document.getElementById(id);
  const rowOf = (key) => document.querySelector(`.metric-row[data-key="${key}"]`);

  const clock = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Jakarta', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  });
  const shortClock = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Jakarta', hour: '2-digit', minute: '2-digit', hour12: false,
  });
  const dayClock = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Jakarta', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false,
  });

  const LABELS = {
    cpu: 'CPU',
    ram: 'Memory',
    swap: 'Swap',
    disk: 'Disk',
  };

  const RANGE_META = {
    '5m': { spanMs: 5 * 60 * 1000, gapMs: 15000, label: '5m trend', fmt: (d) => shortClock.format(d) },
    '1h': { spanMs: 60 * 60 * 1000, gapMs: 5 * 60 * 1000, label: '1h trend', fmt: (d) => shortClock.format(d) },
    '24h': { spanMs: 24 * 60 * 60 * 1000, gapMs: 45 * 60 * 1000, label: '24h trend', fmt: (d) => shortClock.format(d) },
    '7d': { spanMs: 7 * 24 * 60 * 60 * 1000, gapMs: 6 * 60 * 60 * 1000, label: '7d trend', fmt: (d) => dayClock.format(d) },
  };

  const SVG_NS = 'http://www.w3.org/2000/svg';

  // ── Day / Night Lamp Theme Toggle ───────────────────────────────────────
  function getEffectiveTheme() {
    const attr = document.documentElement.dataset.theme;
    if (attr === 'light' || attr === 'dark') return attr;
    try {
      return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    } catch {
      return 'light';
    }
  }

  function syncThemeButton() {
    const btn = byId('theme-toggle');
    if (!btn) return;
    const theme = getEffectiveTheme();
    const isDark = theme === 'dark';
    const rays = byId('lamp-rays');
    const label = byId('theme-label');
    if (rays) rays.style.display = isDark ? 'none' : '';
    if (label) label.textContent = isDark ? 'Night' : 'Day';
    btn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
    btn.setAttribute('aria-label', isDark ? 'Switch to Day mode' : 'Switch to Night mode');
    btn.setAttribute('title', isDark ? 'Night mode active (click for Day)' : 'Day mode active (click for Night)');
  }

  function toggleTheme() {
    const next = getEffectiveTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('sm_theme', next);
    } catch { /* ignore storage errors */ }
    syncThemeButton();
  }

  function bindTheme() {
    const btn = byId('theme-toggle');
    if (btn) btn.addEventListener('click', toggleTheme);
    syncThemeButton();
    if (window.matchMedia) {
      const mq = window.matchMedia('(prefers-color-scheme: dark)');
      const onChange = () => {
        if (!document.documentElement.dataset.theme) syncThemeButton();
      };
      if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onChange);
    }
  }

  function fmtBytes(n) {
    if (!Number.isFinite(n) || n <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    const v = n / 1024 ** i;
    return `${v >= 10 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
  }

  function fmtRate(bps) {
    return `${fmtBytes(bps)}/s`;
  }

  function fmtDuration(seconds) {
    const s = Math.max(0, Math.round(seconds || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m ${s % 60}s`;
  }

  function stateOf(value, limits) {
    if (value >= limits.high) return { state: 'high', word: 'HIGH' };
    if (value >= limits.watch) return { state: 'watch', word: 'WATCH' };
    if (value === 0) return { state: 'idle', word: 'IDLE' };
    return { state: 'ok', word: 'OK' };
  }

  function svgEl(name, attrs) {
    const node = document.createElementNS(SVG_NS, name);
    for (const key in attrs) node.setAttribute(key, attrs[key]);
    return node;
  }

  function ensureTooltip(container) {
    let tip = container.querySelector('.spark-tooltip');
    if (!tip) {
      tip = document.createElement('div');
      tip.className = 'spark-tooltip';
      tip.hidden = true;
      container.style.position = 'relative';
      container.appendChild(tip);
    }
    return tip;
  }

  function bindSparkScrub(svg, points, width, height, padTop, axisY, xOf, yOf, formatLabel) {
    if (!points.length || !svg.parentElement) return;
    const container = svg.parentElement;
    const tip = ensureTooltip(container);
    const crosshair = svgEl('line', { x1: 0, x2: 0, y1: padTop - 2, y2: axisY, class: 'spark-crosshair', visibility: 'hidden' });
    const marker = svgEl('circle', { cx: 0, cy: 0, r: 3, class: 'spark-active-dot', visibility: 'hidden' });
    svg.appendChild(crosshair);
    svg.appendChild(marker);

    const hide = () => {
      crosshair.setAttribute('visibility', 'hidden');
      marker.setAttribute('visibility', 'hidden');
      tip.hidden = true;
    };

    const showAt = (clientX) => {
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return;
      const relX = Math.max(0, Math.min(width, ((clientX - rect.left) / rect.width) * width));
      let best = points[0];
      let bestDist = Infinity;
      for (const p of points) {
        const d = Math.abs(xOf(p.t) - relX);
        if (d < bestDist) {
          bestDist = d;
          best = p;
        }
      }
      const px = xOf(best.t);
      const py = yOf(best);
      crosshair.setAttribute('x1', px.toFixed(1));
      crosshair.setAttribute('x2', px.toFixed(1));
      crosshair.setAttribute('visibility', 'visible');
      marker.setAttribute('cx', px.toFixed(1));
      marker.setAttribute('cy', py.toFixed(1));
      marker.setAttribute('visibility', 'visible');
      tip.textContent = formatLabel(best);
      tip.hidden = false;
      const pctX = (px / width) * 100;
      tip.style.left = `${Math.max(12, Math.min(88, pctX))}%`;
    };

    svg.onpointermove = (evt) => showAt(evt.clientX);
    svg.onpointerdown = (evt) => showAt(evt.clientX);
    svg.onpointerleave = hide;
    svg.onpointercancel = hide;
    svg.onblur = hide;
  }

  function drawSpark(svg, history, limits, nowTs, opts) {
    if (!svg) return;
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const rect = svg.getBoundingClientRect();
    const width = Math.round(rect.width);
    const height = Math.round(rect.height);
    if (width < 40 || height < 24) return;

    const spanMs = (opts && opts.spanMs) || RANGE_META['5m'].spanMs;
    const gapMs = (opts && opts.gapMs) || RANGE_META['5m'].gapMs;
    const fmt = (opts && opts.fmt) || ((d) => shortClock.format(d));

    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

    const padTop = 18;
    const gutter = 5;
    const axisY = height - gutter + 0.5;
    const innerH = Math.max(10, axisY - padTop);
    const t0 = nowTs - spanMs;
    const xOf = (t) => Math.min(width, Math.max(0, ((t - t0) / spanMs) * width));
    const yOf = (v) => axisY - 2 - (Math.max(0, Math.min(100, v)) / 100) * (innerH - 2);

    for (let i = 0; i <= 5; i += 1) {
      const x = Math.min(width - 0.5, Math.max(0.5, (i / 5) * width));
      svg.appendChild(svgEl('line', {
        x1: x.toFixed(1), x2: x.toFixed(1), y1: axisY.toFixed(1), y2: height, class: 'tick',
      }));
    }

    svg.appendChild(svgEl('line', {
      x1: 0, x2: width, y1: axisY.toFixed(1), y2: axisY.toFixed(1), class: 'axis',
    }));

    const halfY = yOf(50);
    svg.appendChild(svgEl('line', {
      x1: 0, x2: width, y1: halfY.toFixed(1), y2: halfY.toFixed(1), class: 'grid-rule',
    }));

    const highY = yOf(limits.high);
    svg.appendChild(svgEl('line', {
      x1: 0, x2: width, y1: highY.toFixed(1), y2: highY.toFixed(1), class: 'threshold',
    }));
    const limitLabel = svgEl('text', { x: 0, y: Math.max(11, highY - 5).toFixed(1) });
    limitLabel.textContent = `HIGH ${limits.high}%`;
    svg.appendChild(limitLabel);

    const points = (history || [])
      .filter((p) => Number.isFinite(p.t) && Number.isFinite(p.v) && p.t >= t0)
      .sort((a, b) => a.t - b.t);
    if (!points.length) return;

    const runs = [];
    let run = [];
    for (const p of points) {
      if (run.length && p.t - run[run.length - 1].t > gapMs) {
        runs.push(run);
        run = [];
      }
      run.push(p);
    }
    if (run.length) runs.push(run);

    for (const seg of runs) {
      if (seg.length === 1) {
        svg.appendChild(svgEl('circle', {
          cx: xOf(seg[0].t).toFixed(1), cy: yOf(seg[0].v).toFixed(1), r: 1.8, class: 'head',
        }));
        continue;
      }
      const d = seg
        .map((p, i) => `${i === 0 ? 'M' : 'L'}${xOf(p.t).toFixed(1)},${yOf(p.v).toFixed(1)}`)
        .join(' ');
      svg.appendChild(svgEl('path', { d, class: 'reading-line' }));
    }

    const last = points[points.length - 1];
    svg.appendChild(svgEl('rect', {
      x: Math.min(width - 4, Math.max(0, xOf(last.t) - 2)).toFixed(1),
      y: Math.min(axisY - 4, Math.max(padTop - 2, yOf(last.v) - 2)).toFixed(1),
      width: 4, height: 4, class: 'head',
    }));

    const crossing = points.find((p) => p.v >= limits.high);
    if (crossing) {
      const cx = Math.min(width - 0.5, Math.max(0.5, xOf(crossing.t)));
      svg.appendChild(svgEl('line', {
        x1: cx.toFixed(1), x2: cx.toFixed(1), y1: padTop - 2, y2: height, class: 'onset',
      }));
      const txt = fmt(new Date(crossing.t));
      const estW = Math.max(38, txt.length * 6.8);
      const rightRoom = width - cx - 6;
      const markX = rightRoom >= estW
        ? Math.max(cx + 6, 72)
        : Math.max(72, cx - estW - 6);
      const mark = svgEl('text', {
        x: Math.min(Math.max(0, width - estW), markX).toFixed(1),
        y: Math.max(11, highY - 5).toFixed(1),
        class: 'onset-label',
      });
      mark.textContent = txt;
      svg.appendChild(mark);
    }

    bindSparkScrub(
      svg,
      points,
      width,
      height,
      padTop,
      axisY,
      xOf,
      (p) => yOf(p.v),
      (p) => `${fmt(new Date(p.t))} WIB · ${p.v}%`,
    );
  }

  function drawDualSpark(svg, points, nowTs, spanMs) {
    if (!svg) return;
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const rect = svg.getBoundingClientRect();
    const width = Math.round(rect.width);
    const height = Math.round(rect.height);
    if (width < 40 || height < 24) return;

    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    const padTop = 18;
    const gutter = 5;
    const axisY = height - gutter + 0.5;
    const innerH = Math.max(14, axisY - padTop);
    const t0 = nowTs - spanMs;
    const filtered = (points || []).filter((p) => Number.isFinite(p.t) && p.t >= t0).sort((a, b) => a.t - b.t);
    const peak = Math.max(1024, ...filtered.map((p) => Math.max(p.rxBps || 0, p.txBps || 0)));

    const xOf = (t) => Math.min(width, Math.max(0, ((t - t0) / spanMs) * width));
    const yOf = (v) => axisY - 2 - (Math.max(0, Math.min(peak, v)) / peak) * (innerH - 2);

    svg.appendChild(svgEl('line', { x1: 0, x2: width, y1: axisY.toFixed(1), y2: axisY.toFixed(1), class: 'axis' }));
    svg.appendChild(svgEl('line', { x1: 0, x2: width, y1: yOf(peak / 2).toFixed(1), y2: yOf(peak / 2).toFixed(1), class: 'grid-rule' }));

    const scaleLabel = svgEl('text', { x: 0, y: 12 });
    scaleLabel.textContent = `PEAK ${fmtRate(peak)} (solid RX / dashed TX)`;
    svg.appendChild(scaleLabel);

    if (filtered.length < 2) return;
    const rxD = filtered.map((p, i) => `${i === 0 ? 'M' : 'L'}${xOf(p.t).toFixed(1)},${yOf(p.rxBps || 0).toFixed(1)}`).join(' ');
    const txD = filtered.map((p, i) => `${i === 0 ? 'M' : 'L'}${xOf(p.t).toFixed(1)},${yOf(p.txBps || 0).toFixed(1)}`).join(' ');
    svg.appendChild(svgEl('path', { d: rxD, class: 'reading-line' }));
    svg.appendChild(svgEl('path', { d: txD, class: 'reading-line-2' }));

    bindSparkScrub(
      svg,
      filtered,
      width,
      height,
      padTop,
      axisY,
      xOf,
      (p) => yOf(p.rxBps || 0),
      (p) => `${shortClock.format(new Date(p.t))} WIB · RX ${fmtRate(p.rxBps || 0)} · TX ${fmtRate(p.txBps || 0)}`,
    );
  }

  function setVerdict(text, state) {
    const verdict = byId('verdict');
    if (verdict.textContent !== text) verdict.textContent = text;
    verdict.dataset.state = state;
  }

  const STATE_RANK = { idle: 0, ok: 1, watch: 2, high: 3 };

  let currentRange = '5m';
  let overrideHistory = null;
  let latest = null;
  let timer = null;
  let resizing = null;

  function formatWindowLabel(data, range) {
    if (range === '1h') return '1h window · 1m step';
    if (range === '24h') return '24h window · rollup';
    if (range === '7d') return '7d window · rollup';
    return `${Math.round(data.windowSeconds / 60)}m window · ${data.sampleSeconds}s step`;
  }

  function render(data) {
    const nowTs = Number.isFinite(data.ts) ? data.ts : Date.now();
    const isPublic = Boolean(data.publicMode);

    // Toggle sensitive host identity cells based on Public Privacy Mode
    byId('hostname').hidden = isPublic;
    byId('cell-gw-pid').hidden = isPublic;
    byId('cell-host-load').hidden = isPublic;
    byId('pass-foot').hidden = isPublic;
    const hostUpCell = byId('cell-host-uptime');
    if (hostUpCell) hostUpCell.classList.toggle('pass-cell-wide', isPublic);

    const metrics = {
      cpu: { value: data.cpu.value, limits: data.thresholds.cpu },
      ram: { value: data.ram.percent, limits: data.thresholds.ram },
      swap: { value: data.swap.percent, limits: data.thresholds.swap },
      disk: { value: data.disk.percent, limits: data.thresholds.disk },
    };

    const meta = RANGE_META[currentRange] || RANGE_META['5m'];
    const histSource = currentRange !== '5m' && overrideHistory && overrideHistory.range === currentRange
      ? overrideHistory
      : data;

    const trendCol = byId('board-trend-col');
    if (trendCol) trendCol.textContent = meta.label;

    const keys = ['cpu', 'ram', 'swap', 'disk'];
    let worst = null;
    for (const key of keys) {
      const { value, limits } = metrics[key];
      const st = stateOf(value, limits);
      const row = rowOf(key);
      row.dataset.state = st.state;
      row.querySelector('[data-value]').textContent = String(value);

      const badge = row.querySelector('[data-badge]');
      badge.textContent = st.word;
      badge.dataset.state = st.state;

      drawSpark(row.querySelector('[data-plot]'), histSource[key]?.history || data[key].history, limits, histSource.ts || nowTs, meta);

      const rank = STATE_RANK[st.state];
      const ratio = value / limits.high;
      if (!worst || rank > worst.rank || (rank === worst.rank && ratio > worst.ratio)) {
        worst = { key, rank, ratio, state: st.state, value, watch: limits.watch, high: limits.high };
      }
    }

    rowOf('cpu').querySelector('[data-detail]').textContent = !isPublic && Array.isArray(data.host.loadavg)
      ? `${data.cpu.cores} cores · load ${data.host.loadavg.map((n) => n.toFixed(2)).join(' / ')}`
      : `${data.cpu.cores} cores`;
    rowOf('ram').querySelector('[data-detail]').textContent =
      `${fmtBytes(data.ram.used)} / ${fmtBytes(data.ram.total)} · ${fmtBytes(data.ram.free)} available`;
    rowOf('swap').querySelector('[data-detail]').textContent = data.swap.used === 0
      ? `0 B / ${fmtBytes(data.swap.total)} used`
      : `${fmtBytes(data.swap.used)} / ${fmtBytes(data.swap.total)} used · ${fmtBytes(data.swap.free)} free`;
    rowOf('disk').querySelector('[data-detail]').textContent = data.disk.unavailable
      ? 'Could not read / filesystem.'
      : `${fmtBytes(data.disk.used)} / ${fmtBytes(data.disk.total)} on / · ${fmtBytes(data.disk.free)} free`;

    const gw = data.gateway;
    const gwBadge = byId('gw-badge');
    const gwUptime = byId('gw-uptime');
    const gwAlert = byId('gw-alert');
    const gwAlertDetail = byId('gw-alert-detail');
    const gwAlertAction = byId('gw-alert-action');

    if (gw.state === 'running') {
      gwBadge.textContent = 'RUNNING';
      gwBadge.dataset.state = 'ok';
      gwUptime.textContent = gw.processUptimeSec !== null ? fmtDuration(gw.processUptimeSec) : 'Running';
      gwUptime.dataset.state = 'ok';
      gwAlert.hidden = true;
    } else if (gw.state === 'stopped') {
      gwBadge.textContent = 'STOPPED';
      gwBadge.dataset.state = 'high';
      gwUptime.textContent = 'Stopped';
      gwUptime.dataset.state = 'high';
      gwAlert.hidden = false;
      gwAlert.dataset.state = 'high';
      if (isPublic) {
        gwAlertDetail.textContent = 'Agent gateway is currently unavailable.';
        gwAlertAction.textContent = 'Sign in to inspect status and restart.';
      } else {
        gwAlertDetail.textContent = gw.detail;
        gwAlertAction.textContent = '';
        gwAlertAction.append('Start it with ');
        const code = document.createElement('code');
        code.textContent = 'hermes gateway start';
        gwAlertAction.append(code, '.');
      }
    } else {
      gwBadge.textContent = 'CHECK';
      gwBadge.dataset.state = 'watch';
      gwUptime.textContent = 'Unclear';
      gwUptime.dataset.state = 'watch';
      gwAlert.hidden = false;
      gwAlert.dataset.state = 'watch';
      gwAlertDetail.textContent = isPublic ? 'Agent gateway status requires attention.' : gw.detail;
      gwAlertAction.textContent = isPublic ? 'Sign in for details.' : 'Check ~/.hermes/gateway.pid.';
    }

    function channelState(value) {
      if (!value) return { text: 'none', state: 'idle' };
      if (/^connected$/i.test(value)) return { text: value, state: 'ok' };
      if (/fatal|error|disconnected|failed|offline/i.test(value)) return { text: value, state: 'high' };
      return { text: value, state: 'watch' };
    }

    function channelVerdict(channels, targetState) {
      const bad = channels.filter((c) => c.state === targetState);
      if (!bad.length) return null;
      if (bad.length === 2) {
        return bad[0].text === bad[1].text
          ? `${bad[0].label} and ${bad[1].label} are ${bad[0].text}.`
          : `${bad[0].label} is ${bad[0].text}; ${bad[1].label} is ${bad[1].text}.`;
      }
      return `${bad[0].label} is ${bad[0].text}.`;
    }

    const tg = { label: 'Telegram', ...channelState(gw.telegram) };
    const wa = { label: 'WhatsApp', ...channelState(gw.whatsapp) };
    const channels = [tg, wa];

    byId('gw-pid').textContent = gw.pid !== null ? String(gw.pid) : 'none';
    byId('gw-telegram').textContent = tg.text;
    byId('gw-telegram').dataset.state = tg.state;
    byId('gw-whatsapp').textContent = wa.text;
    byId('gw-whatsapp').dataset.state = wa.state;
    byId('host-uptime').textContent = fmtDuration(data.uptime.seconds);
    if (!isPublic && Array.isArray(data.host.loadavg)) {
      byId('host-load').textContent = data.host.loadavg.map((n) => n.toFixed(2)).join(' / ');
      byId('host-platform').textContent = `${data.host.hostname} · ${data.host.platform}`;
      byId('hostname').textContent = data.host.hostname;
    }
    byId('stamp').textContent = `${clock.format(new Date(nowTs))} WIB`;
    byId('window-meta').textContent = formatWindowLabel(data, currentRange);

    const chHigh = channelVerdict(channels, 'high');
    const chWatch = channelVerdict(channels, 'watch');

    if (gw.state === 'stopped') {
      setVerdict(
        isPublic
          ? 'Gateway is stopped. Sign in to inspect and restart.'
          : 'Gateway is stopped. Run hermes gateway start to bring the agent back.',
        'high',
      );
    } else if (gw.state !== 'running') {
      setVerdict(isPublic ? 'Gateway status unclear. Sign in for details.' : `Gateway status unclear: ${gw.detail}.`, 'watch');
    } else if (worst.state === 'high') {
      setVerdict(`${LABELS[worst.key]} is high at ${worst.value}% (limit ${worst.high}%).`, 'high');
    } else if (chHigh) {
      setVerdict(chHigh, 'high');
    } else if (worst.state === 'watch') {
      setVerdict(`${LABELS[worst.key]} is elevated at ${worst.value}% (watch ${worst.watch}%, high ${worst.high}%).`, 'watch');
    } else if (chWatch) {
      setVerdict(chWatch, 'watch');
    } else {
      setVerdict('All systems normal.', 'ok');
    }
  }

  function setConnPill(text, state) {
    const pill = byId('conn-pill');
    if (!pill) return;
    pill.textContent = text;
    pill.dataset.state = state;
  }

  let lastOkAt = 0;

  async function poll() {
    try {
      const res = await fetch('/api/stats', { credentials: 'same-origin', cache: 'no-store' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      latest = await res.json();
      lastOkAt = Date.now();
      setConnPill('LIVE · 5S', 'ok');
      render(latest);
      if (window.CommandCenter && typeof window.CommandCenter.onStats === 'function') {
        window.CommandCenter.onStats(latest);
      }
    } catch {
      setConnPill(lastOkAt && (Date.now() - lastOkAt < 20000) ? 'STALE' : 'RETRYING', 'high');
      setVerdict('Cannot reach /api/stats. Retrying every 5s.', 'high');
    }
  }

  function schedule() {
    clearInterval(timer);
    timer = setInterval(poll, 5000);
  }

  window.addEventListener('resize', () => {
    clearTimeout(resizing);
    resizing = setTimeout(() => {
      if (latest) render(latest);
      if (window.CommandCenter && typeof window.CommandCenter.onResize === 'function') {
        window.CommandCenter.onResize();
      }
    }, 150);
  });

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearInterval(timer);
    else { poll(); schedule(); }
  });

  window.GateBoard = {
    fmtBytes,
    fmtRate,
    fmtDuration,
    clock,
    shortClock,
    dayClock,
    drawSpark,
    drawDualSpark,
    refreshStats: poll,
    getLatest: () => latest,
    setRangeData(range, data) {
      currentRange = range || '5m';
      overrideHistory = range !== '5m' ? data : null;
      if (latest) render(latest);
    },
  };

  bindTheme();
  poll();
  schedule();
}());