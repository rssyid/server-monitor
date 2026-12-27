# VPS Setup Guide

This guide covers deploying the authenticated **Server Monitor / VPS Command Center** on an Ubuntu VPS running **PM2** (Node.js & Python apps), **Caddy**, and **Hermes Gateway** (CLI, non-systemd).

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

> **Note on plain HTTP (`http://<VPS_IP>:3001`)**: `COOKIE_SECURE=auto` omits the `Secure` cookie flag over HTTP so login works immediately on `IP:3001`, and automatically sets `Secure` once placed behind HTTPS (see Step 5).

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

If `server-monitor` runs as a non-root user (for example `ubuntu`), enable `CADDY_USE_SUDO=true` in `.env` (or in **Audit & Settings**) and add a minimal scoped `sudoers` file:

```bash
sudo visudo -f /etc/sudoers.d/server-monitor-caddy
```

Add (replace `ubuntu` with your PM2 user):

```sudoers
ubuntu ALL=(root) NOPASSWD: /usr/bin/tee /etc/caddy/Caddyfile
ubuntu ALL=(root) NOPASSWD: /bin/systemctl reload caddy
```

The app always validates your draft with `caddy validate` on a temporary file and saves a `.bak` backup inside `data/backups/` before writing `/etc/caddy/Caddyfile`.

## 5. Optional: Telegram notifications

Add these to `.env` (tokens stay strictly server-side and are never sent to the browser), then restart `server-monitor`:

```env
TELEGRAM_BOT_TOKEN=123456:your-bot-token
TELEGRAM_CHAT_ID=your-chat-id
```

You can toggle individual events and send a test message from **Audit & Settings**.

## 6. Optional: Put port 3001 behind Caddy HTTPS

Whenever you want HTTPS instead of plain `http://<VPS_IP>:3001`, add a block to `/etc/caddy/Caddyfile`:

```caddy
status.example.com {
    reverse_proxy 127.0.0.1:3001
}
```

Then set `TRUST_PROXY=true` in `.env`, reload Caddy, and restart `server-monitor`. Session cookies will automatically upgrade to `Secure`, and the HTTP advisory banner will disappear.

## Runtime data directory

All local state lives in `data/` (gitignored):
- `data/config.json` — managed apps, metric thresholds, path overrides, extra allowlisted configs, and notification toggles
- `data/metrics-1m.ndjson` — 1-minute metric rollups (pruned to 7 days)
- `data/deploys.ndjson` & `data/deploy-logs/` — deploy history and saved logs
- `data/audit.ndjson` — operator audit log
- `data/sessions.json` — hashed active sessions (`0600`)
- `data/backups/` — automatic `.bak` snapshots before config edits (up to 20 per file)
