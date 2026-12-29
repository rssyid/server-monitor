# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

One person: the owner of this single Ubuntu VPS, checking health from both desktop and mobile browsers during the day and late at night (for example when the Telegram or WhatsApp bot feels slow or stops responding), and operating deployed web services without opening SSH for routine tasks.

## Product Purpose

Provide two layers inside one **Gate Board** interface with a manual **Day / Night lamp mode toggle** (`localStorage` + `prefers-color-scheme` default, loaded via external `/theme-init.js` for strict CSP):
1. **Public homepage (`/`) with Privacy Mode**: Live health state of this one machine — verdict, CPU, RAM, swap, disk on `/`, host uptime, interactive 5-minute trend sparklines, and gateway running status (`RUNNING`/`STOPPED`) — while redacting hostname, OS/kernel, PID, load average, and CLI recovery commands until authenticated.
2. **Authenticated 8-Tab Command Center**: Protected by `scrypt` credentials, optional **RFC 6238 TOTP 2FA** (offline pure-JS SVG QR + 8 single-use recovery codes), **HMAC-SHA256 keyed sessions**, **per-session CSRF tokens**, idle timeout, and optional **IP/CIDR allowlist (`ADMIN_ALLOWED_IPS`)**. Tabs: `Overview`, `Apps`, `Hermes`, `Configs`, `Network`, `Ops`, `Security`, `Audit`. Adds hybrid PM2 (Node.js & Python) and Caddy discovery, GitHub update checking, safe 1-click deploys, 10-commit rollback, per-app HMAC-SHA256 GitHub webhooks with `X-GitHub-Delivery` replay guard, inline **New from GitHub** provisioning wizard, live SSE log tailing with semantic level highlighting, regex filter & smart auto-scroll, Hermes Gateway controls, strict allowlist config editor with **server-side `.env` redaction**, unified diff preview, dirty-state guards & `.bak` backups, **Ops** (command presets, crontab manager, storage breakdown & safe cleanup), **Security & Bot** (security posture checklist, TOTP 2FA, active device session manager, password rotation, interactive dual-mode Telegram Ops & Security Bot with zero-trust numeric auth & 2-step signed nonce confirmations), 7-day metric history, network I/O + listening ports + SSL expiry probes, and automated Telegram **Watchdog** alerting with sustain/cooldown/snooze/recovery/opt-in bounded auto-heal.

## Positioning

It reports and operates this specific machine's real state — including how the agent gateway actually runs (a tracked CLI process verified via `gateway.pid` and `/proc/<pid>`, not a systemd unit), PM2 Node/Python apps, Caddy routes, and user crontab — instead of a generic monitoring template.

## Operating Context

Zero-build Express 4 app serving static HTML, CSS, and vanilla JS from `public/` under strict `Content-Security-Policy` (`script-src 'self'`, zero `'unsafe-inline'`). Runs behind Caddy HTTPS (`TRUST_PROXY=true`, `COOKIE_SECURE=auto`). Interface language is plain, direct English written for an operator scanning quickly. Supports both automatic OS theme detection and manual Day/Night lamp switching persisted without FOUC.

## Capabilities and Constraints

Confirmed: Express 4 backend, zero new runtime dependencies (Node.js built-ins only), file-backed JSON/NDJSON persistence in `data/` (`0600`), public `GET /api/stats` redacted when unauthenticated, all `/api/admin/*` routes gated by optional IP allowlist + `requireAuth` + `requireCsrf` (enforcing `X-Requested-With`, `Sec-Fetch-Site`, `Origin`/`Referer`, and per-session `X-CSRF-Token`), GitHub webhooks verified via HMAC-SHA256 over raw request bytes with replay protection, Telegram webhooks verified via `X-Telegram-Bot-Api-Secret-Token`, and secret redaction across logs and notifications. Constraints: keep the public `/` first viewport fast and intact, never state a fact the backend did not verify, never expose secrets or internal host metadata publicly, and keep UI strictly aligned with Gate Board (`DESIGN.md`).

## Brand Commitments

None established.

## Evidence on Hand

Live values from `/api/stats` and authenticated `/api/admin/*` endpoints tracing directly to `/proc`, `/proc/net/dev`, `statfs`, `gateway.pid`, `pm2 jlist`, `git`, `crontab`, `du`, `ss`, `caddy`, and HTTP/TLS probes. Any illustrative data used during testing stays isolated in temporary directories.

## Product Principles

- A status that cannot be true is worse than no status: every indicator must trace to a real check.
- Protect public reconnaissance: redact hostname, OS/kernel, PID, load avg, and recovery commands before login.
- Defense in depth: strict CSP, HMAC-keyed sessions, per-session CSRF, optional TOTP 2FA & IP allowlist, server-side `.env` redaction, secret-redacted logs, SSRF/path guards, and zero-trust bot authorization with 2-step confirmations.
- Keep routine operations safe: fast-forward pulls by default, HMAC-verified webhooks, `caddy validate` before writes, automatic `.bak` backups, inode-preserving log truncation, diff previews, dirty-state guards, and explicit confirmation dialogs for mutating actions.
- Keep the code small and free of unnecessary abstractions or dependencies.

## Accessibility & Inclusion

Target WCAG AA text contrast (at least 4.5:1 for body text, 3:1 for large text) in both Day and Night modes. Status must be conveyed by words and badge styling, never by color alone. Live-updating regions announce changes politely without stealing focus, tabs implement ARIA `tablist`/`tab` keyboard navigation, dialogs use native `<dialog>` focus trapping with focus restoration, mobile inputs use `16px` font-size to prevent iOS Safari auto-zoom, and motion respects `prefers-reduced-motion`.
