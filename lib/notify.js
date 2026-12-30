'use strict';

const { redactSecrets } = require('./security');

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

function createNotifier({ store, envRef = process.env, fetchImpl = global.fetch, waRoutes = null }) {
  let waRoutesRef = waRoutes;
  function setWaRoutes(instance) {
    waRoutesRef = instance;
  }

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
        onSecurityAlert: cfg.notifications?.onSecurityAlert !== false,
        onLoginNewIp: cfg.notifications?.onLoginNewIp !== false,
        onBotCommand: Boolean(cfg.notifications?.onBotCommand),
      },
    };
  }

  async function callTelegramApi(method, payload = {}, { timeoutMs = 8000, signal } = {}) {
    const creds = getCredentials();
    if (!creds.token) {
      return { ok: false, status: 0, error: 'TELEGRAM_BOT_TOKEN is not configured in .env.' };
    }
    const safeMethod = String(method || '').replace(/[^a-zA-Z0-9_]/g, '');
    if (!safeMethod) {
      return { ok: false, status: 0, error: 'Invalid Telegram API method.' };
    }
    try {
      const url = `https://api.telegram.org/bot${creds.token}/${safeMethod}`;
      const fetchSignal = signal || AbortSignal.timeout(timeoutMs);
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: fetchSignal,
      });
      let json = null;
      try {
        json = typeof res.json === 'function' ? await res.json() : null;
      } catch {
        json = null;
      }
      if (!res.ok || (json && json.ok === false)) {
        const detail = json?.description || `HTTP ${res.status}`;
        return {
          ok: false,
          status: json?.error_code || res.status,
          error: `Telegram API error: ${redactSecrets(detail)}`,
        };
      }
      return { ok: true, status: res.status, result: json?.result ?? null };
    } catch (err) {
      return { ok: false, status: 0, error: redactSecrets(err?.message || 'Telegram request failed') };
    }
  }

  async function sendMessage(html, opts = {}) {
    const creds = getCredentials();
    const targetChatId = opts.chatId || creds.chatId;
    if (!creds.token || !targetChatId) {
      return { ok: false, error: 'TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are not configured in .env.' };
    }
    const payload = {
      chat_id: targetChatId,
      text: redactSecrets(String(html)),
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    };
    if (opts.silent) payload.disable_notification = true;
    if (opts.replyMarkup) payload.reply_markup = opts.replyMarkup;

    const res = await callTelegramApi('sendMessage', payload, { timeoutMs: 5000 });
    if (!res.ok) return { ok: false, error: res.error, status: res.status };
    return { ok: true, messageId: res.result?.message_id ?? null };
  }

  async function editMessageText(chatId, messageId, html, replyMarkup = null) {
    const payload = {
      chat_id: chatId,
      message_id: messageId,
      text: redactSecrets(String(html)),
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    };
    if (replyMarkup) payload.reply_markup = replyMarkup;
    return callTelegramApi('editMessageText', payload, { timeoutMs: 5000 });
  }

  async function answerCallbackQuery(callbackQueryId, text = '', showAlert = false) {
    const payload = { callback_query_id: String(callbackQueryId || '') };
    if (text) payload.text = redactSecrets(String(text)).slice(0, 190);
    if (showAlert) payload.show_alert = true;
    return callTelegramApi('answerCallbackQuery', payload, { timeoutMs: 4000 });
  }

  function formatEvent(title, lines = []) {
    const head = `<b>${escapeHtml(redactSecrets(title))}</b>`;
    const body = lines.map((l) => escapeHtml(redactSecrets(l))).join('\n');
    return body ? `${head}\n${body}` : head;
  }

  function notifyEvent(eventKey, title, lines = [], opts = {}) {
    if (waRoutesRef && typeof waRoutesRef.dispatchMonitorAlert === 'function') {
      const topic = eventKey === 'onBotCommand' ? 'security' : 'deploy';
      Promise.resolve(waRoutesRef.dispatchMonitorAlert(topic, title, lines)).catch(() => {});
    }
    const creds = getCredentials();
    if (!creds.configured) return Promise.resolve({ ok: false, skipped: true });
    const cfg = store.readConfig();
    if (!cfg.notifications?.enabled) return Promise.resolve({ ok: false, skipped: true });
    if (eventKey && cfg.notifications[eventKey] === false) return Promise.resolve({ ok: false, skipped: true });
    const text = formatEvent(title, lines);
    return sendMessage(text, opts).catch((err) => ({ ok: false, error: err.message }));
  }

  function notifySecurity(title, lines = [], replyMarkup = null) {
    if (waRoutesRef && typeof waRoutesRef.dispatchMonitorAlert === 'function') {
      Promise.resolve(waRoutesRef.dispatchMonitorAlert('security', `SECURITY: ${title}`, lines)).catch(() => {});
    }
    const creds = getCredentials();
    if (!creds.configured) return Promise.resolve({ ok: false, skipped: true });
    const cfg = store.readConfig();
    if (!cfg.notifications?.enabled || cfg.notifications?.onSecurityAlert === false) {
      return Promise.resolve({ ok: false, skipped: true });
    }
    const text = formatEvent(`SECURITY: ${title}`, lines);
    return sendMessage(text, replyMarkup ? { replyMarkup } : {}).catch((err) => ({ ok: false, error: err.message }));
  }

  return {
    getCredentials,
    getStatus,
    callTelegramApi,
    sendMessage,
    editMessageText,
    answerCallbackQuery,
    formatEvent,
    notifyEvent,
    notifySecurity,
    setWaRoutes,
  };
}

module.exports = {
  escapeHtml,
  maskChatId,
  createNotifier,
};
