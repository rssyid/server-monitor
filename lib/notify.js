'use strict';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function maskChatId(chatId) {
  const s = String(chatId || '').trim();
  if (!s) return '';
  if (s.length <= 4) return '****';
  return `${'*'.repeat(Math.max(2, s.length - 4))}${s.slice(-4)}`;
}

function createNotifier({ store, envRef = process.env, fetchImpl = global.fetch }) {
  function getCredentials() {
    const token = String(envRef.TELEGRAM_BOT_TOKEN || '').trim();
    const chatId = String(envRef.TELEGRAM_CHAT_ID || '').trim();
    return { token, chatId, configured: Boolean(token && chatId) };
  }

  function getStatus() {
    const creds = getCredentials();
    const cfg = store.readConfig();
    return {
      configured: creds.configured,
      chatIdMasked: maskChatId(creds.chatId),
      enabled: Boolean(cfg.notifications?.enabled),
      events: {
        onDeploySuccess: Boolean(cfg.notifications?.onDeploySuccess),
        onDeployFail: Boolean(cfg.notifications?.onDeployFail),
        onServiceAction: Boolean(cfg.notifications?.onServiceAction),
        onConfigSave: Boolean(cfg.notifications?.onConfigSave),
        onCaddyReload: Boolean(cfg.notifications?.onCaddyReload),
      },
    };
  }

  async function sendMessage(html) {
    const creds = getCredentials();
    if (!creds.configured) {
      return { ok: false, error: 'TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are not configured in .env.' };
    }
    try {
      const url = `https://api.telegram.org/bot${creds.token}/sendMessage`;
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: creds.chatId,
          text: String(html),
          parse_mode: 'HTML',
          disable_web_page_preview: true,
        }),
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const json = await res.json();
          if (json?.description) detail = json.description;
        } catch {
          /* ignore */
        }
        return { ok: false, error: `Telegram API error: ${detail}` };
      }
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  function formatEvent(title, lines = []) {
    const head = `<b>${escapeHtml(title)}</b>`;
    const body = lines.map((l) => escapeHtml(l)).join('\n');
    return body ? `${head}\n${body}` : head;
  }

  function notifyEvent(eventKey, title, lines = []) {
    const creds = getCredentials();
    if (!creds.configured) return Promise.resolve({ ok: false, skipped: true });
    const cfg = store.readConfig();
    if (!cfg.notifications?.enabled) return Promise.resolve({ ok: false, skipped: true });
    if (eventKey && cfg.notifications[eventKey] === false) return Promise.resolve({ ok: false, skipped: true });
    const text = formatEvent(title, lines);
    return sendMessage(text).catch((err) => ({ ok: false, error: err.message }));
  }

  return {
    getStatus,
    sendMessage,
    formatEvent,
    notifyEvent,
  };
}

module.exports = {
  escapeHtml,
  maskChatId,
  createNotifier,
};
