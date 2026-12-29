'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const tls = require('tls');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');
const { augmentedEnv, findExecutable } = require('./hermes');
const { validateProbeTarget } = require('./security');

function stripCaddyComment(line) {
  let inQuote = '';
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '\\' && inQuote) {
      i += 1;
      continue;
    }
    if ((ch === '"' || ch === "'") && (!inQuote || inQuote === ch)) {
      inQuote = inQuote ? '' : ch;
      continue;
    }
    if (ch === '#' && !inQuote) {
      return line.slice(0, i);
    }
  }
  return line;
}

function countBraces(line) {
  let delta = 0;
  let inQuote = '';
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '\\' && inQuote) {
      i += 1;
      continue;
    }
    if ((ch === '"' || ch === "'") && (!inQuote || inQuote === ch)) {
      inQuote = inQuote ? '' : ch;
      continue;
    }
    if (!inQuote) {
      if (ch === '{') delta += 1;
      else if (ch === '}') delta -= 1;
    }
  }
  return delta;
}

function parseCaddyfile(content) {
  if (typeof content !== 'string') return [];
  const lines = content.split(/\r?\n/);
  const routes = [];
  let depth = 0;
  let current = null;
  let skipBlock = false;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const clean = stripCaddyComment(lines[idx]).trim();
    if (!clean) continue;
    const braceDelta = countBraces(clean);

    if (depth === 0) {
      if (clean === '{' || clean.startsWith('{')) {
        skipBlock = true;
        depth += braceDelta;
        continue;
      }
      if (/^\([^)]+\)\s*\{/.test(clean)) {
        skipBlock = true;
        depth += braceDelta;
        continue;
      }
      const braceIdx = clean.indexOf('{');
      if (braceIdx !== -1) {
        const header = clean.slice(0, braceIdx).trim();
        const rawLabels = header.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
        const domains = rawLabels.map((lbl) => lbl.replace(/^https?:\/\//i, '').replace(/\/.*$/, ''));
        current = {
          rawLabels,
          domains,
          upstreams: [],
          staticRoot: null,
          hasFileServer: false,
          tlsDirective: null,
          line: idx + 1,
        };
        skipBlock = false;
        const afterOpen = clean.slice(braceIdx + 1).replace(/\}\s*$/, '').trim();
        if (afterOpen) inspectDirective(current, afterOpen);
        depth += braceDelta;
        if (depth === 0 && current) {
          routes.push(current);
          current = null;
        }
        continue;
      }
    } else if (!skipBlock && current) {
      inspectDirective(current, clean);
    }

    depth = Math.max(0, depth + braceDelta);
    if (depth === 0) {
      if (current) {
        routes.push(current);
        current = null;
      }
      skipBlock = false;
    }
  }

  return routes;
}

function inspectDirective(route, line) {
  const rp = line.match(/\breverse_proxy\s+([^{\n]+)/i);
  if (rp) {
    const tokens = rp[1].trim().split(/\s+/).filter((t) => t && !t.startsWith('@') && !t.startsWith('{') && t !== '}');
    for (const tok of tokens) {
      if (tok === 'to') continue;
      if (!route.upstreams.includes(tok)) route.upstreams.push(tok);
    }
  }
  const rt = line.match(/^\s*root\s+(?:\*\s+)?(\S+)/i);
  if (rt) route.staticRoot = rt[1];
  if (/\bfile_server\b/i.test(line)) route.hasFileServer = true;
  const tlsMatch = line.match(/^\s*tls\s+([^{\n]+)/i);
  if (tlsMatch) route.tlsDirective = tlsMatch[1].trim();
}

function readCaddyRoutes(caddyfilePath = '/etc/caddy/Caddyfile') {
  try {
    const content = fs.readFileSync(caddyfilePath, 'utf8');
    return {
      available: true,
      path: caddyfilePath,
      error: null,
      routes: parseCaddyfile(content),
    };
  } catch (err) {
    return {
      available: false,
      path: caddyfilePath,
      error: err.code === 'ENOENT' ? `Caddyfile not found at ${caddyfilePath}` : err.message,
      routes: [],
    };
  }
}

function parseSsOutput(stdout) {
  const ports = [];
  if (typeof stdout !== 'string') return ports;
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;
    const proto = cols[0];
    const local = cols[4];
    const lastColon = local.lastIndexOf(':');
    const portStr = lastColon !== -1 ? local.slice(lastColon + 1) : '';
    const port = parseInt(portStr, 10);
    if (!Number.isFinite(port)) continue;
    const addr = lastColon !== -1 ? local.slice(0, lastColon) : local;
    const procCol = cols.slice(6).join(' ');
    const procMatch = procCol.match(/\("([^"]+)",pid=(\d+)/);
    ports.push({
      proto,
      localAddress: addr,
      port,
      process: procMatch ? procMatch[1] : '',
      pid: procMatch ? parseInt(procMatch[2], 10) : null,
    });
  }
  ports.sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto));
  return ports;
}

function listListeningPorts() {
  return new Promise((resolve) => {
    execFile('ss', ['-tulpnH'], { timeout: 5000, env: augmentedEnv() }, (err, stdout, stderr) => {
      if (err) {
        resolve({ available: false, error: String(stderr || err.message).trim(), ports: [] });
        return;
      }
      resolve({ available: true, error: null, ports: parseSsOutput(stdout) });
    });
  });
}

function checkTlsCert(hostname, port = 443, timeoutMs = 5000) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, rejectUnauthorized: false },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const validTo = cert && cert.valid_to ? cert.valid_to : null;
          const expiryMs = validTo ? Date.parse(validTo) : NaN;
          const daysRemaining = Number.isFinite(expiryMs)
            ? Math.floor((expiryMs - Date.now()) / 86400000)
            : null;
          done({
            validTo: Number.isFinite(expiryMs) ? new Date(expiryMs).toISOString() : null,
            daysRemaining,
            issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
            authorized: Boolean(socket.authorized),
            error: socket.authorized ? null : (socket.authorizationError || null),
          });
        } catch (err) {
          done({ validTo: null, daysRemaining: null, issuer: null, authorized: false, error: err.message });
        } finally {
          socket.end();
        }
      },
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      done({ validTo: null, daysRemaining: null, issuer: null, authorized: false, error: 'TLS check timed out' });
    });
    socket.on('error', (err) => {
      done({ validTo: null, daysRemaining: null, issuer: null, authorized: false, error: err.message });
    });
  });
}

function normalizeProbeUrl(input) {
  const s = String(input || '').trim();
  if (!s) return null;
  if (/^https?:\/\//i.test(s)) return s;
  if (s.startsWith(':') || s.includes('*')) return null;
  if (s.includes('localhost') || s.startsWith('127.0.0.1') || s.startsWith('[')) {
    return `http://${s}`;
  }
  return `https://${s}`;
}

async function probeSite(target, { fetchImpl = global.fetch, checkTls = checkTlsCert } = {}) {
  const url = normalizeProbeUrl(target);
  if (!url) {
    return { target, url: null, reachable: false, statusCode: null, latencyMs: null, error: 'Not a probeable domain or URL', tls: null };
  }
  const check = validateProbeTarget(url);
  if (!check.ok) {
    return { target, url: null, reachable: false, statusCode: null, latencyMs: null, error: check.error, tls: null };
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { target, url: null, reachable: false, statusCode: null, latencyMs: null, error: 'Invalid URL', tls: null };
  }

  const start = Date.now();
  let reachable = false;
  let statusCode = null;
  let latencyMs = null;
  let error = null;

  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    });
    reachable = true;
    statusCode = res.status;
    latencyMs = Date.now() - start;
    if (res.body && typeof res.body.cancel === 'function') {
      res.body.cancel().catch(() => {});
    }
  } catch (err) {
    latencyMs = Date.now() - start;
    error = err.name === 'TimeoutError' ? 'Request timed out (5s)' : err.message;
  }

  let tlsInfo = null;
  if (parsed.protocol === 'https:') {
    tlsInfo = await checkTls(parsed.hostname, Number(parsed.port) || 443);
  }

  return { target, url, reachable, statusCode, latencyMs, error, tls: tlsInfo };
}

function createSiteProber({ ttlMs = 60000, concurrency = 5, fetchImpl = global.fetch, checkTls = checkTlsCert } = {}) {
  const cache = new Map();

  async function probeAll(targets, { forceRefresh = false } = {}) {
    const now = Date.now();
    const unique = Array.from(new Set(targets.map((t) => String(t || '').trim()).filter(Boolean)));
    const results = {};
    const queue = [];

    for (const target of unique) {
      const hit = cache.get(target);
      if (!forceRefresh && hit && now - hit.at < ttlMs) {
        results[target] = hit.value;
      } else {
        queue.push(target);
      }
    }

    async function worker() {
      while (queue.length > 0) {
        const target = queue.shift();
        const value = await probeSite(target, { fetchImpl, checkTls });
        cache.set(target, { at: Date.now(), value });
        results[target] = value;
      }
    }

    const workers = Array.from({ length: Math.min(concurrency, queue.length) }, () => worker());
    await Promise.all(workers);
    return results;
  }

  return { probeAll, clearCache: () => cache.clear() };
}

function resolveCaddyBin(configuredBin = '') {
  return findExecutable([configuredBin, process.env.CADDY_BIN, 'caddy', '/usr/bin/caddy', '/usr/local/bin/caddy']);
}

function validateCaddyfile(content, { caddyBin = '' } = {}) {
  return new Promise((resolve) => {
    const resolved = resolveCaddyBin(caddyBin);
    if (!resolved.found) {
      resolve({
        valid: false,
        unavailable: true,
        output: 'Caddy binary not found. Set CADDY_BIN in .env or Audit > Settings.',
      });
      return;
    }
    const tmpFile = path.join(os.tmpdir(), `caddyfile-val-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
    try {
      fs.writeFileSync(tmpFile, String(content || ''), { mode: 0o600 });
    } catch (err) {
      resolve({ valid: false, output: `Could not create temp validation file: ${err.message}` });
      return;
    }

    execFile(
      resolved.bin,
      ['validate', '--config', tmpFile, '--adapter', 'caddyfile'],
      { timeout: 10000, maxBuffer: 1024 * 1024, env: augmentedEnv() },
      (err, stdout, stderr) => {
        try { fs.unlinkSync(tmpFile); } catch { /* ignore */ }
        const output = [stdout, stderr].filter(Boolean).join('\n').trim();
        resolve({
          valid: !err,
          output: output || (err ? err.message : 'Valid Caddyfile.'),
        });
      },
    );
  });
}

function writeWithSudoTee(targetPath, content) {
  return new Promise((resolve) => {
    const child = spawn('sudo', ['-n', 'tee', targetPath], { stdio: ['pipe', 'ignore', 'pipe'], env: augmentedEnv() });
    let stderr = '';
    child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });
    child.on('error', (err) => resolve({ ok: false, error: err.message }));
    child.on('close', (code) => {
      if (code === 0) resolve({ ok: true });
      else resolve({
        ok: false,
        error: `sudo tee failed (${stderr.trim() || `exit ${code}`}). Configure passwordless sudoers for Caddy (see SETUP.md).`,
      });
    });
    child.stdin.end(content);
  });
}

async function writeCaddyfile(caddyfilePath, content, { useSudo = false } = {}) {
  try {
    const tmp = `${caddyfilePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmp, content, 'utf8');
    fs.renameSync(tmp, caddyfilePath);
    return { ok: true, method: 'direct' };
  } catch (err) {
    if ((err.code === 'EACCES' || err.code === 'EPERM') && useSudo) {
      const res = await writeWithSudoTee(caddyfilePath, content);
      return res.ok ? { ok: true, method: 'sudo' } : res;
    }
    return {
      ok: false,
      error: (err.code === 'EACCES' || err.code === 'EPERM')
        ? `Permission denied writing ${caddyfilePath}. Enable CADDY_USE_SUDO=true and add the sudoers rule from SETUP.md.`
        : err.message,
    };
  }
}

function reloadCaddy({ caddyfilePath = '/etc/caddy/Caddyfile', caddyBin = '', useSudo = false } = {}) {
  return new Promise((resolve) => {
    if (useSudo) {
      execFile('sudo', ['-n', 'systemctl', 'reload', 'caddy'], { timeout: 10000, env: augmentedEnv() }, (err, stdout, stderr) => {
        if (!err) {
          resolve({ ok: true, method: 'sudo systemctl reload caddy', output: String(stdout || 'Caddy reloaded.').trim() });
          return;
        }
        resolve({
          ok: false,
          output: `Caddy reload denied: ${String(stderr || err.message).trim()}. Add the scoped sudoers rule from SETUP.md.`,
        });
      });
      return;
    }

    const resolved = resolveCaddyBin(caddyBin);
    if (!resolved.found) {
      resolve({ ok: false, output: 'Caddy binary not found. Set CADDY_BIN in .env or Audit > Settings.' });
      return;
    }

    execFile(
      resolved.bin,
      ['reload', '--config', caddyfilePath, '--adapter', 'caddyfile'],
      { timeout: 10000, env: augmentedEnv() },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({ ok: true, method: 'caddy reload', output: String(stdout || stderr || 'Caddy reloaded.').trim() });
          return;
        }
        resolve({
          ok: false,
          output: `${String(stderr || err.message).trim()} (if running non-root, enable CADDY_USE_SUDO=true and see SETUP.md).`,
        });
      },
    );
  });
}

module.exports = {
  parseCaddyfile,
  readCaddyRoutes,
  parseSsOutput,
  listListeningPorts,
  checkTlsCert,
  normalizeProbeUrl,
  probeSite,
  createSiteProber,
  resolveCaddyBin,
  validateCaddyfile,
  writeCaddyfile,
  reloadCaddy,
};
