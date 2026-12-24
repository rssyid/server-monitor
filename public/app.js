'use strict';

(function () {
  const el = (sel) => document.querySelector(sel);
  const entryOf = (key) => document.querySelector(`.entry[data-key="${key}"]`);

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
    uptime: 'Uptime',
    gateway: 'Gateway',
  };

  const SVG_NS = 'http://www.w3.org/2000/svg';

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
    if (limits === null) return { state: 'idle', word: 'Idle' };
    if (value >= limits.high) return { state: 'high', word: 'High' };
    if (value >= limits.watch) return { state: 'watch', word: 'Watch' };
    if (value === 0) return { state: 'idle', word: 'Idle' };
    return { state: 'ok', word: 'In range' };
  }

  function setPlate(entry, state, word) {
    const plate = entry.querySelector('[data-plate]');
    plate.textContent = word;
    plate.dataset.state = state;
  }

  function svgEl(name, attrs) {
    const node = document.createElementNS(SVG_NS, name);
    for (const key in attrs) node.setAttribute(key, attrs[key]);
    return node;
  }

  // One shared five-minute axis per entry: the axis rule with minute ticks
  // under it, the high line dashed above, the trace filling the space between.
  // The value scale fits the reading, so a quiet metric still shows its shape;
  // the high line is only drawn when it falls inside that scale.
  const STRIP = {
    padTop: 14,
    gutter: 6,       // room for the minute ticks below the axis rule
    floor: 2,        // keeps a 0 % reading clear of the axis rule
    gapMs: 15000,    // a longer pause between samples breaks the trace
    spanMs: 5 * 60 * 1000,
  };

  function drawStrip(svg, history, limits, lead) {
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const rect = svg.getBoundingClientRect();
    const width = Math.round(rect.width);
    const height = Math.round(rect.height);
    if (width < 40 || height < 20) return null;

    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

    const now = Date.now();
    const t0 = now - STRIP.spanMs;
    const xOf = (t) => ((t - t0) / STRIP.spanMs) * width;

    const points = (history || [])
      .filter((p) => Number.isFinite(p.t) && Number.isFinite(p.v) && p.t >= t0)
      .sort((a, b) => a.t - b.t);

    const high = limits ? limits.high : 100;
    // Every strip shares one 0-100 scale, so a low reading reads as low.
    const top = 100;

    const axisY = height - STRIP.gutter + 0.5;
    const innerH = Math.max(8, axisY - STRIP.padTop);
    const yOf = (v) => axisY - STRIP.floor
      - (Math.max(0, Math.min(top, v)) / top) * (innerH - STRIP.floor);

    const runs = [];
    let run = [];
    for (const p of points) {
      if (run.length && p.t - run[run.length - 1].t > STRIP.gapMs) {
        runs.push(run);
        run = [];
      }
      run.push(p);
    }
    if (run.length) runs.push(run);

    // minute ticks hang below the axis rule, never through the trace
    for (let i = 0; i <= 5; i += 1) {
      const x = Math.min(width - 0.5, Math.max(0.5, (i / 5) * width));
      svg.appendChild(svgEl('line', {
        x1: x.toFixed(1), x2: x.toFixed(1), y1: axisY.toFixed(1), y2: height,
        class: 'tick',
      }));
    }

    svg.appendChild(svgEl('line', {
      x1: 0, x2: width, y1: axisY.toFixed(1), y2: axisY.toFixed(1), class: 'axis',
    }));

    const half = yOf(top / 2);
    svg.appendChild(svgEl('line', {
      x1: 0, x2: width, y1: half.toFixed(1), y2: half.toFixed(1), class: 'grid-rule',
    }));

    if (limits) {
      const y = yOf(high);
      svg.appendChild(svgEl('line', { x1: 0, x2: width, y1: y, y2: y, class: 'threshold' }));
      const label = svgEl('text', { x: 0, y: Math.max(9, y - 4).toFixed(1) });
      label.textContent = `HIGH ${high}%`;
      svg.appendChild(label);
    }

    if (points.length === 0) return top;

    for (const seg of runs) {
      const coords = seg.map((p) => [
        Math.min(width, Math.max(0, xOf(p.t))),
        yOf(p.v),
      ]);
      if (coords.length === 1) {
        svg.appendChild(svgEl('circle', {
          cx: coords[0][0].toFixed(1), cy: coords[0][1].toFixed(1), r: 1.6, class: 'head',
        }));
        continue;
      }
      const line = coords
        .map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`)
        .join(' ');
      svg.appendChild(svgEl('path', { d: line, class: 'reading-line', fill: 'none' }));
    }

    const last = points[points.length - 1];
    svg.appendChild(svgEl('rect', {
      x: Math.min(width - 4, Math.max(0, xOf(last.t) - 2)).toFixed(1),
      y: Math.min(axisY - 4, Math.max(STRIP.padTop - 2, yOf(last.v) - 2)).toFixed(1),
      width: 4, height: 4, class: 'head',
    }));

    if (limits) {
      const crossing = points.find((p) => p.v >= high);
      if (crossing) {
        const x = Math.min(width - 0.5, Math.max(0.5, xOf(crossing.t)));
        svg.appendChild(svgEl('line', {
          x1: x.toFixed(1), x2: x.toFixed(1), y1: STRIP.padTop - 2, y2: height, class: 'onset',
        }));
        const mark = svgEl('text', { x: Math.min(x + 4, width - 34).toFixed(1), y: 9 });
        mark.textContent = shortClock.format(new Date(crossing.t));
        svg.appendChild(mark);
      }
    }

    return top;
  }

  function render(data) {
    const metal = ['cpu', 'ram', 'swap', 'disk'];
    const metrics = {
      cpu: { value: data.cpu.value, limits: data.thresholds.cpu },
      ram: { value: data.ram.percent, limits: data.thresholds.ram },
      swap: { value: data.swap.percent, limits: data.thresholds.swap },
      disk: { value: data.disk.percent, limits: data.thresholds.disk },
    };

    // severity decides which entry gets the full apparatus
    let worst = null;
    for (const key of metal) {
      const { value, limits } = metrics[key];
      const ratio = value / limits.high;
      if (!worst || ratio > worst.ratio) worst = { key, ratio };
    }
    for (const key of metal) {
      entryOf(key).classList.toggle('lead', key === worst.key);
    }

    for (const key of metal) {
      const entry = entryOf(key);
      const { value, limits } = metrics[key];
      const { state, word } = stateOf(value, limits);
      entry.querySelector('[data-value]').textContent = String(value);
      setPlate(entry, state, word);
      drawStrip(entry.querySelector('[data-plot]'), data[key].history, limits, key === worst.key);
      entry.querySelector('[data-scale]').textContent = '0\u2013100 %';
    }

    const cpu = entryOf('cpu');
    cpu.querySelector('[data-of]').textContent = `${data.cpu.cores} cores`;
    cpu.querySelector('[data-note]').textContent =
      `Load average ${data.host.loadavg[0].toFixed(2)} over one minute, ${data.host.loadavg[1].toFixed(2)} over five, across all cores.`;

    const ram = entryOf('ram');
    ram.querySelector('[data-of]').textContent = `of ${fmtBytes(data.ram.total)}`;
    ram.querySelector('[data-note]').textContent =
      `${fmtBytes(data.ram.used)} committed, ${fmtBytes(data.ram.free)} still free.`;

    const swap = entryOf('swap');
    swap.querySelector('[data-of]').textContent = `of ${fmtBytes(data.swap.total)}`;
    swap.querySelector('[data-note]').textContent = data.swap.used === 0
      ? `Nothing swapped out; ${fmtBytes(data.swap.total)} allocated and untouched.`
      : `${fmtBytes(data.swap.used)} moved to swap, ${fmtBytes(data.swap.free)} of the file free.`;

    const disk = entryOf('disk');
    disk.querySelector('[data-of]').textContent = `of ${fmtBytes(data.disk.total)}, root`;
    disk.querySelector('[data-note]').textContent = data.disk.unavailable
      ? 'The root filesystem could not be read; the figure above is not a reading.'
      : `${fmtBytes(data.disk.used)} used, ${fmtBytes(data.disk.free)} free on the root filesystem.`;

    const up = entryOf('uptime');
    up.querySelector('[data-value]').textContent = fmtDuration(data.uptime.seconds);
    up.querySelector('[data-note]').textContent =
      `${data.host.hostname} · ${data.host.platform} · no restart since this reading began.`;

    const gw = entryOf('gateway');
    const gateway = data.gateway;
    gw.querySelector('[data-value]').textContent = gateway.state === 'running'
      ? fmtDuration(gateway.processUptimeSec)
      : gateway.state === 'stopped' ? 'Not running' : 'Unclear';
    if (gateway.state === 'running') {
      setPlate(gw, 'ok', 'Running');
      const parts = [gateway.detail];
      if (gateway.telegram) parts.push(`Telegram ${gateway.telegram}`);
      gw.querySelector('[data-note]').textContent =
        `${parts.join(' · ')}. Read from /proc and the gateway pid file, never from a systemd unit.`;
    } else if (gateway.state === 'stopped') {
      setPlate(gw, 'high', 'Stopped');
      gw.querySelector('[data-note]').textContent =
        `${gateway.detail}. Start it with "hermes gateway start"; until then the agent cannot answer.`;
    } else {
      setPlate(gw, 'watch', 'Unclear');
      gw.querySelector('[data-note]').textContent = `${gateway.detail}.`;
    }

    document.getElementById('machine').textContent = data.host.hostname;

    const verdict = document.getElementById('verdict');
    let sentence;
    if (gateway.state === 'stopped') {
      sentence = 'The gateway process is not running, so the agent cannot answer until it is started.';
    } else {
      const { value, limits } = metrics[worst.key];
      const { state } = stateOf(value, limits);
      sentence = state === 'ok' || state === 'idle'
        ? 'Every measure sits inside range. Nothing needs attention.'
        : `${LABELS[worst.key]} is the entry to watch: ${value}% against a high line of ${limits.high}%.`;
    }
    if (verdict.textContent !== sentence) verdict.textContent = sentence;

    document.getElementById('stamp').textContent = `Last reading ${clock.format(new Date(data.ts))} WIB`;
    document.getElementById('provenance').textContent =
      `Sources: /proc/meminfo, /proc/stat, statfs on /, gateway.pid · one sample every ${data.sampleSeconds} s`;
    document.getElementById('cadence').textContent =
      `Window ${Math.round(data.windowSeconds / 60)} minutes, ${data.sampleSeconds} s per sample`;

    document.getElementById('index').querySelectorAll('li').forEach((li) => {
      const key = li.dataset.key;
      const state = key === 'gateway'
        ? (gateway.state === 'running' ? 'ok' : gateway.state === 'stopped' ? 'high' : 'watch')
        : key === 'uptime' ? 'ok' : stateOf(metrics[key].value, metrics[key].limits).state;
      li.dataset.state = state;
    });

    markInView();
  }

  // Guide words: the head rule names the first and last entry you can currently
  // reach without scrolling, the way a lexicon prints its running heads.
  function markInView() {
    const entries = Array.from(document.querySelectorAll('.sheet .entry'));
    const visible = entries.filter((entry) => {
      const r = entry.getBoundingClientRect();
      return r.bottom > 0 && r.top < window.innerHeight;
    });
    const first = visible[0] || entries[0];
    const last = visible[visible.length - 1] || entries[entries.length - 1];
    document.getElementById('guide-first').textContent = LABELS[first.dataset.key] || '';
    document.getElementById('guide-last').textContent = LABELS[last.dataset.key] || '';

    const keys = new Set(visible.map((e) => e.dataset.key));
    document.getElementById('index').querySelectorAll('li').forEach((li) => {
      li.dataset.inview = keys.has(li.dataset.key) ? 'true' : 'false';
    });
  }

  let latest = null;
  let timer = null;
  let resizing = null;

  async function poll() {
    try {
      const response = await fetch('/api/stats', { cache: 'no-store' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      latest = await response.json();
      render(latest);
    } catch (error) {
      const verdict = document.getElementById('verdict');
      const message = 'The reading stopped: the page cannot reach /api/stats. It keeps retrying every five seconds.';
      if (verdict.textContent !== message) verdict.textContent = message;
    }
  }

  function schedule() {
    clearInterval(timer);
    timer = setInterval(poll, 5000);
  }

  window.addEventListener('scroll', markInView, { passive: true });
  window.addEventListener('resize', () => {
    clearTimeout(resizing);
    resizing = setTimeout(() => {
      if (latest) render(latest);
      markInView();
    }, 150);
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearInterval(timer);
    else { poll(); schedule(); }
  });

  poll();
  schedule();
}());