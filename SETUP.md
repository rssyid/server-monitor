# VPS Setup Guide

This guide covers deploying the authenticated **Server Monitor / VPS Command Center v2** on an Ubuntu VPS running **PM2** (Node.js & Python apps), **Caddy**, and **Hermes Gateway** (CLI, non-systemd).

No new runtime npm dependencies were added (`express` is still the only dependency).

## 1. Pull code and install dependencies

If `node_modules/` already exists on your VPS:

```bash
git pull origin main
```

For a fresh clone:

```bash
npm install
```

## 2. Configure login credentials

No default password is shipped. Run the interactive bootstrap script once to write `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` (`scrypt`), `SESSION_SECRET`, and `COOKIE_SECURE=auto` into `.env` (mode `0600`):

```bash
npm run setup-auth
```

> **Note on plain HTTP (`http://<VPS_IP>:3001`)**: `COOKIE_SECURE=auto` omits the `Secure` cookie flag over HTTP so login works immediately on `IP:3001`, and automatically sets `Secure` once placed behind HTTPS (see Step 6).

## 3. Run or restart under PM2

```bash
# First time:
pm2 start server.js --name server-monitor
pm2 save

# Updating an existing instance:
pm2 restart server-monitor
```

## 4. Optional: Non-root Caddy editing & reload

If `server-monitor` runs as `root`, editing `/etc/caddy/Caddyfile` and running `caddy reload` work without extra setup.

If `server-monitor` runs as a non-root user (for example `ubuntu`), enable `CADDY_USE_SUDO=true` in `.env` (automatically inherited by the app) or in **Audit & Settings**, and add a minimal scoped `sudoers` file:

```bash
sudo visudo -f /etc/sudoers.d/server-monitor-caddy
```

Add (replace `ubuntu` with your PM2 user):

```sudoers
ubuntu ALL=(root) NOPASSWD: /usr/bin/tee /etc/caddy/Caddyfile
ubuntu ALL=(root) NOPASSWD: /bin/systemctl reload caddy
```

The app always validates your draft with `caddy validate` on a temporary file and saves a `.bak` backup inside `data/backups/` before writing `/etc/caddy/Caddyfile`.

## 5. Interactive Telegram Bot & Watchdog

Create a **dedicated** bot via `@BotFather` (do **not** reuse Hermes Gateway's bot token in Long Polling mode, because Telegram only permits one `getUpdates` consumer per token and returns `409 Conflict`).

Add these to `.env` (tokens stay strictly server-side and are never sent to the browser), then restart `server-monitor`:

```env
TELEGRAM_BOT_TOKEN=123456:your-dedicated-bot-token
TELEGRAM_CHAT_ID=your-numeric-chat-id
TELEGRAM_BOT_MODE=polling
# Optional extra authorized numeric Telegram user/chat IDs (comma-separated):
TELEGRAM_ALLOWED_USER_IDS=
```

- **Modes** (`TELEGRAM_BOT_MODE`, also switchable in **Security & Bot**):
  - `polling` (default): works immediately with no public HTTPS endpoint.
  - `webhook`: receives updates at `POST /api/webhooks/telegram`, verified with `X-Telegram-Bot-Api-Secret-Token` (rotate in **Security & Bot**).
  - `off`: disables interactive commands (outbound alerts still work).
- **Zero-trust authorization**: both `chat.id` and `from.id` must match numeric IDs in `TELEGRAM_CHAT_ID` / `TELEGRAM_ALLOWED_USER_IDS`. Unauthorized attempts are dropped, audited (`bot.unauthorized`), and alerted to the owner.
- **Commands**: `/menu`, `/status`, `/apps`, `/hermes`, `/logs [service]`, `/net`, `/watchdog`, `/ops`, `/security`, `/help`. Every mutating action requires a **2-step inline confirmation** (single-use 60s nonce).
- **Watchdog** defaults (configurable in **Audit & Settings**, snoozable from **Overview**, **Security & Bot**, or `/watchdog`):
  - **CPU / RAM / Swap / Disk**: alert after staying `HIGH` for `60s`
  - **Hermes gateway / channels / PM2 crashes**: alert after `15s`
  - **PM2 restart loops**: alert when `>= 3` restarts occur within `5m`
  - **SSL expiry**: checked every `6h`, alert when `<= 14d` remaining
  - **Cooldown & recovery**: `30m` cooldown per alert key, with `RECOVERED` message when healthy again
  - **Opt-in Auto-Heal**: disabled by default; when enabled in **Audit & Settings**, attempts bounded restarts (default max `3/hr`).

## 6. Put port 3001 behind Caddy HTTPS

```caddy
monitor.example.com {
    reverse_proxy 127.0.0.1:3001
}
```

Set `TRUST_PROXY=true` in `.env`, reload Caddy, restart `server-monitor`, and optionally delete `3001/tcp` from UFW. In v3, `X-Forwarded-Proto` is **only** trusted when `TRUST_PROXY=true`. Session cookies automatically upgrade to `Secure`, HSTS is enabled over HTTPS, and the HTTP advisory banner disappears.

## 7. Security v3: TOTP 2FA, IP Allowlist & Emergency Recovery

- **TOTP 2FA**: Open **Security & Bot → Enable TOTP 2FA** to scan an offline pure-JS SVG QR code with your authenticator app and save your 8 single-use recovery codes.
- **Emergency SSH recovery (if authenticator phone & recovery codes are lost)**:
  ```bash
  node scripts/setup-auth.js --disable-totp
  pm2 restart server-monitor
  ```
- **Optional IP/CIDR Allowlist**: Set `ADMIN_ALLOWED_IPS` in `.env` (e.g., `127.0.0.1,203.0.113.10,10.0.0.0/8`) to restrict `/api/auth/login` and `/api/admin/*`.
- **Sessions & CSRF**: Sessions are HMAC-SHA256 hashed with `SESSION_SECRET`, expire on idle timeout (`SESSION_IDLE_TIMEOUT_MIN=480`), require per-session `X-CSRF-Token`, and can be revoked individually in **Security & Bot** or via `/security` in Telegram.
- **Strict CSP & Redaction**: All inline scripts are eliminated (`/theme-init.js`), `.env` secrets are redacted server-side until explicitly revealed (audited), and logs/notifications automatically mask common tokens and credentials.

## 8. Optional: GitHub Auto-Deploy Webhook

1. Open **Apps → Edit** on any git-linked app.
2. Under **GitHub Auto-Deploy Webhook**, check **Enable auto-deploy on push to target branch** and click **Rotate** to generate a 32-byte HMAC-SHA256 secret (then **Save app**).
3. In your GitHub repo **Settings → Webhooks → Add webhook**:
   - **Payload URL**: copy from the Edit panel (`https://<domain>/api/webhooks/github/<appId>`)
   - **Content type**: `application/json`
   - **Secret**: copy from the Edit panel
   - **Events**: Just the `push` event

Webhooks verify `X-Hub-Signature-256` over raw bytes, reject replayed `X-GitHub-Delivery` IDs (`409`), rate-limit bursts, filter strictly to the configured branch, and always deploy safely with `git pull --ff-only`.

## 9. Ops tab safety notes

- **Cron jobs**: edits always write a `crontab__<ts>.bak` snapshot to `data/backups/` first; pausing uses `# [paused]`.
- **Trim Hermes logs (`>5 MB`)**: uses in-place `truncate(0)` so the running Hermes process retains its open inode.
- **Prune old data**: keeps the newest 30 deploy logs and 10 `.bak` snapshots per config prefix.

## Runtime data directory

All local state lives in `data/` (gitignored, mode `0600`):
- `data/config.json` — managed apps, webhook configs, thresholds, watchdog rules (including snooze/auto-heal), bot config, TOTP encrypted secret & hashed recovery codes, command presets, extra allowlisted configs, and notification toggles
- `data/watchdog.json` — active watchdog alerts and recent alert/recovery history
- `data/metrics-1m.ndjson` — 1-minute metric rollups (pruned to 7 days)
- `data/deploys.ndjson` & `data/deploy-logs/` — secret-redacted deploy, rollback, provision, and ops job logs
- `data/audit.ndjson` — operator & security audit log
- `data/sessions.json` — HMAC-hashed active sessions with per-session CSRF tokens (`0600`)
- `data/backups/` — automatic `.bak` snapshots before config and crontab edits
