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

## 5. Optional: Telegram notifications & Watchdog

Add these to `.env` (tokens stay strictly server-side and are never sent to the browser), then restart `server-monitor`:

```env
TELEGRAM_BOT_TOKEN=123456:your-bot-token
TELEGRAM_CHAT_ID=your-chat-id
```

The **Watchdog** checks automatically using balanced anti-spam defaults (configurable in **Audit & Settings**):
- **CPU / RAM / Swap / Disk**: alert after staying `HIGH` for `60s`
- **Hermes gateway / channels / PM2 crashes**: alert after `15s`
- **PM2 restart loops**: alert when `>= 3` restarts occur within `5m`
- **SSL expiry**: checked every `6h`, alert when `<= 14d` remaining
- **Cooldown & recovery**: `30m` cooldown per alert key, with `RECOVERED` message when healthy again

## 6. Put port 3001 behind Caddy HTTPS

```caddy
monitor.example.com {
    reverse_proxy 127.0.0.1:3001
}
```

Set `TRUST_PROXY=true` in `.env`, reload Caddy, restart `server-monitor`, and optionally delete `3001/tcp` from UFW. Session cookies automatically upgrade to `Secure`, and the HTTP advisory banner disappears.

## 7. Optional: GitHub Auto-Deploy Webhook

1. Open **Apps → Edit** on any git-linked app.
2. Under **GitHub Auto-Deploy Webhook**, check **Enable auto-deploy on push to target branch** and click **Rotate** to generate a 32-byte HMAC-SHA256 secret (then **Save app**).
3. In your GitHub repo **Settings → Webhooks → Add webhook**:
   - **Payload URL**: copy from the Edit panel (`https://<domain>/api/webhooks/github/<appId>`)
   - **Content type**: `application/json`
   - **Secret**: copy from the Edit panel
   - **Events**: Just the `push` event

Webhooks verify `X-Hub-Signature-256` over raw bytes, filter strictly to the configured branch, and always deploy safely with `git pull --ff-only`.

## 8. Ops tab safety notes

- **Cron jobs**: edits always write a `crontab__<ts>.bak` snapshot to `data/backups/` first; pausing uses `# [paused]`.
- **Trim Hermes logs (`>5 MB`)**: uses in-place `truncate(0)` so the running Hermes process retains its open inode.
- **Prune old data**: keeps the newest 30 deploy logs and 10 `.bak` snapshots per config prefix.

## Runtime data directory

All local state lives in `data/` (gitignored):
- `data/config.json` — managed apps, webhook configs, thresholds, watchdog rules, command presets, extra allowlisted configs, and notification toggles
- `data/watchdog.json` — active watchdog alerts and recent alert/recovery history
- `data/metrics-1m.ndjson` — 1-minute metric rollups (pruned to 7 days)
- `data/deploys.ndjson` & `data/deploy-logs/` — deploy, rollback, provision, and ops job logs
- `data/audit.ndjson` — operator audit log
- `data/sessions.json` — hashed active sessions (`0600`)
- `data/backups/` — automatic `.bak` snapshots before config and crontab edits
