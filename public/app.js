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

  const LABELS = {
    cpu: 'CPU',
    ram: 'Memory',
    swap: 'Swap',
    disk: 'Disk',
  };

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const SPAN_MS = 5 * 60 * 1000;
  const GAP_MS = 15000;

  function fmtBytes(n) {
    if (!Number.isFinite(n) || n <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    const v = n / 1024 ** i;
    return `${v >= 10 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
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

  // Shared 5-minute 0-100% scale anchored to server timestamp (nowTs)
  // so browser clock drift cannot shift or hide samples.
  function drawSpark(svg, history, limits, nowTs) {
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const rect = svg.getBoundingClientRect();
    const width = Math.round(rect.width);
    const height = Math.round(rect.height);
    if (width < 40 || height < 24) return;

    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

    const padTop = 18;
    const gutter = 5;
    const axisY = height - gutter + 0.5;
    const innerH = Math.max(10, axisY - padTop);
    const t0 = nowTs - SPAN_MS;
    const xOf = (t) => Math.min(width, Math.max(0, ((t - t0) / SPAN_MS) * width));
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
      if (run.length && p.t - run[run.length - 1].t > GAP_MS) {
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
      const markX = cx < 68 ? Math.min(width - 38, Math.max(cx + 4, 68)) : Math.min(cx + 4, Math.max(0, width - 38));
      const mark = svgEl('text', {
        x: markX.toFixed(1),
        y: Math.max(11, highY - 5).toFixed(1),
      });
      mark.textContent = shortClock.format(new Date(crossing.t));
      svg.appendChild(mark);
    }
  }

  function setVerdict(text, state) {
    const verdict = byId('verdict');
    if (verdict.textContent !== text) verdict.textContent = text;
    verdict.dataset.state = state;
  }

  const STATE_RANK = { idle: 0, ok: 1, watch: 2, high: 3 };

  function render(data) {
    const nowTs = Number.isFinite(data.ts) ? data.ts : Date.now();
    const metrics = {
      cpu: { value: data.cpu.value, limits: data.thresholds.cpu },
      ram: { value: data.ram.percent, limits: data.thresholds.ram },
      swap: { value: data.swap.percent, limits: data.thresholds.swap },
      disk: { value: data.disk.percent, limits: data.thresholds.disk },
    };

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

      drawSpark(row.querySelector('[data-plot]'), data[key].history, limits, nowTs);

      const rank = STATE_RANK[st.state];
      const ratio = value / limits.high;
      if (!worst || rank > worst.rank || (rank === worst.rank && ratio > worst.ratio)) {
        worst = { key, rank, ratio, state: st.state, value, watch: limits.watch, high: limits.high };
      }
    }

    rowOf('cpu').querySelector('[data-detail]').textContent =
      `${data.cpu.cores} cores · load ${data.host.loadavg.map((n) => n.toFixed(2)).join(' / ')}`;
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
      gwAlertDetail.textContent = gw.detail;
      gwAlertAction.innerHTML = 'Start it with <code>hermes gateway start</code>.';
    } else {
      gwBadge.textContent = 'CHECK';
      gwBadge.dataset.state = 'watch';
      gwUptime.textContent = 'Unclear';
      gwUptime.dataset.state = 'watch';
      gwAlert.hidden = false;
      gwAlert.dataset.state = 'watch';
      gwAlertDetail.textContent = gw.detail;
      gwAlertAction.textContent = 'Check ~/.hermes/gateway.pid.';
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
    byId('host-load').textContent = data.host.loadavg.map((n) => n.toFixed(2)).join(' / ');
    byId('host-platform').textContent = `${data.host.hostname} · ${data.host.platform}`;
    byId('hostname').textContent = data.host.hostname;
    byId('stamp').textContent = `${clock.format(new Date(nowTs))} WIB`;
    byId('window-meta').textContent = `${Math.round(data.windowSeconds / 60)}m window · ${data.sampleSeconds}s step`;

    const chHigh = channelVerdict(channels, 'high');
    const chWatch = channelVerdict(channels, 'watch');

    if (gw.state === 'stopped') {
      setVerdict('Gateway is stopped. Run hermes gateway start to bring the agent back.', 'high');
    } else if (gw.state !== 'running') {
      setVerdict(`Gateway status unclear: ${gw.detail}.`, 'watch');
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

  let latest = null;
  let timer = null;
  let resizing = null;

  async function poll() {
    try {
      const res = await fetch('/api/stats', { cache: 'no-store' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      latest = await res.json();
      render(latest);
    } catch {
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
    }, 150);
  });

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearInterval(timer);
    else { poll(); schedule(); }
  });

  poll();
  schedule();
}());