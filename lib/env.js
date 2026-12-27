'use strict';

const fs = require('fs');
const path = require('path');

function parseEnvText(text) {
  const out = {};
  if (typeof text !== 'string') return out;
  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!match) continue;
    const key = match[1];
    let val = match[2];
    if ((val.startsWith('"') && val.endsWith('"') && val.length >= 2)) {
      val = val.slice(1, -1).replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    } else if (val.startsWith("'") && val.endsWith("'") && val.length >= 2) {
      val = val.slice(1, -1);
    } else {
      const hashIdx = val.indexOf(' #');
      if (hashIdx !== -1) val = val.slice(0, hashIdx).trimEnd();
      else val = val.trimEnd();
    }
    out[key] = val;
  }
  return out;
}

function loadEnv(envPath, targetEnv = process.env) {
  try {
    const content = fs.readFileSync(envPath, 'utf8');
    const parsed = parseEnvText(content);
    for (const [k, v] of Object.entries(parsed)) {
      if (targetEnv[k] === undefined) targetEnv[k] = v;
    }
    return parsed;
  } catch {
    return {};
  }
}

function formatEnvValue(val) {
  const s = String(val ?? '');
  if (s === '') return '';
  if (/[\s#'"`$\\]/.test(s)) {
    return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r')}"`;
  }
  return s;
}

function upsertEnvVars(envPath, updates) {
  let lines = [];
  try {
    lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  const remaining = new Map(Object.entries(updates));
  const out = lines.map((line) => {
    const match = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (match && remaining.has(match[1])) {
      const key = match[1];
      const val = remaining.get(key);
      remaining.delete(key);
      return `${key}=${formatEnvValue(val)}`;
    }
    return line;
  });

  if (remaining.size > 0) {
    if (out.length > 0 && out[out.length - 1] !== '') out.push('');
    for (const [key, val] of remaining.entries()) {
      out.push(`${key}=${formatEnvValue(val)}`);
    }
  }

  const finalText = out.join('\n').replace(/\n*$/, '\n');
  fs.mkdirSync(path.dirname(envPath), { recursive: true });
  const tmpPath = `${envPath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmpPath, finalText, { mode: 0o600 });
  fs.renameSync(tmpPath, envPath);
  try {
    fs.chmodSync(envPath, 0o600);
  } catch {
    /* best effort on non-POSIX */
  }
}

module.exports = { parseEnvText, loadEnv, formatEnvValue, upsertEnvVars };
