'use strict';

const fs = require('fs');
const { readTailFile } = require('./hermes');

const MAX_CHUNK_BYTES = 65536;

function streamFileTail(sources, req, res, { initialLines = 200, pollMs = 1000 } = {}) {
  const valid = (sources || []).filter((s) => s && s.path);
  if (!valid.length) {
    res.status(404).json({ error: 'No readable log file available.' });
    return;
  }

  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-store');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') res.flushHeaders();

  const sendEvent = (event, data) => {
    try {
      res.write(`event: ${event}\n`);
      res.write(`data: ${JSON.stringify(data)}\n\n`);
    } catch { /* socket closed */ }
  };

  const trackers = valid.map((src) => {
    let offset = 0;
    let remainder = '';
    try {
      const tail = readTailFile(src.path, initialLines);
      offset = tail.size;
      const prefix = valid.length > 1 ? `[${src.label}] ` : '';
      if (tail.content) {
        for (const line of tail.content.split(/\r?\n/)) {
          sendEvent('line', { line: `${prefix}${line}`, stream: src.label });
        }
      }
    } catch (err) {
      sendEvent('line', { line: `[${src.label}] ${err.message}`, stream: src.label });
    }
    return { label: src.label, path: src.path, offset, remainder };
  });

  const pollTimer = setInterval(() => {
    for (const tr of trackers) {
      let st;
      try {
        st = fs.statSync(tr.path);
      } catch {
        continue;
      }
      if (st.size < tr.offset) {
        tr.offset = 0;
        tr.remainder = '';
        sendEvent('line', { line: `[${tr.label}: log rotated/truncated]`, stream: tr.label });
      }
      if (st.size <= tr.offset) continue;

      const toRead = Math.min(MAX_CHUNK_BYTES, st.size - tr.offset);
      let fd;
      try {
        fd = fs.openSync(tr.path, 'r');
        const buf = Buffer.alloc(toRead);
        fs.readSync(fd, buf, 0, toRead, tr.offset);
        tr.offset += toRead;
        const text = tr.remainder + buf.toString('utf8');
        const lines = text.split(/\r?\n/);
        tr.remainder = lines.pop();
        const prefix = valid.length > 1 ? `[${tr.label}] ` : '';
        for (const line of lines) {
          sendEvent('line', { line: `${prefix}${line}`, stream: tr.label });
        }
      } catch {
        /* ignore transient read error */
      } finally {
        if (fd !== undefined) {
          try { fs.closeSync(fd); } catch { /* ignore */ }
        }
      }
    }
  }, pollMs);

  const keepalive = setInterval(() => {
    try { res.write(': keepalive\n\n'); } catch { /* ignore */ }
  }, 15000);

  req.on('close', () => {
    clearInterval(pollTimer);
    clearInterval(keepalive);
  });
}

module.exports = { streamFileTail };
