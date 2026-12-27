# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

One person: the owner of this single Ubuntu VPS, checking health from both desktop and mobile browsers during the day and late at night (for example when the Telegram or WhatsApp bot feels slow or stops responding), and operating deployed web services without opening SSH for routine tasks.

## Product Purpose

Provide two layers inside one **Gate Board** interface:
1. **Public homepage (`/`)**: Live health state of this one machine — CPU (5-second interval delta), RAM (`MemAvailable`), swap, disk on `/`, host uptime, and the real status of the Hermes gateway process and its connected messaging channels (Telegram and WhatsApp).
2. **Authenticated Command Center**: Protected by `scrypt` credentials and `HttpOnly` session cookies. Gives the owner hybrid PM2 (Node.js & Python) and Caddy route discovery, safe 1-click GitHub deploys with live SSE logs, Hermes Gateway Start/Stop/Restart and log tailing, a strict allowlist config editor (`.env`, Hermes config, `Caddyfile`) with secret masking and `.bak` backups, 7-day metric history (`5m / 1h / 24h / 7d`), network I/O + listening ports + SSL expiry probes, audit/deploy logs, editable alert thresholds, and optional Telegram notifications.

## Positioning

It reports and operates this specific machine's real state — including how the agent gateway actually runs (a tracked CLI process verified via `gateway.pid` and `/proc/<pid>`, not a systemd unit), PM2 Node/Python apps, and Caddy routes — instead of a generic monitoring template.

## Operating Context

Zero-build Express 4 app serving static HTML, CSS, and vanilla JS from `public/`, reachable on port 3001 (plain HTTP by default via `COOKIE_SECURE=auto`, upgradeable behind Caddy HTTPS). Interface language is plain, direct English written for an operator scanning quickly. Supports light and dark viewing automatically via `prefers-color-scheme`.

## Capabilities and Constraints

Confirmed: Express 4 backend, zero new runtime dependencies (Node.js built-ins only), file-backed JSON/NDJSON persistence in `data/`, public `GET /api/stats` unchanged, all `/api/admin/*` routes gated by `requireAuth` + CSRF protection. Constraints: keep the public `/` first viewport fast and intact with automatic 5-second refresh, never state a fact the backend did not verify, never expose secrets in logs or browser defaults, and keep UI strictly aligned with Gate Board (`DESIGN.md`).

## Brand Commitments

None established.

## Evidence on Hand

Live values from `/api/stats` and authenticated `/api/admin/*` endpoints tracing directly to `/proc`, `/proc/net/dev`, `statfs`, `gateway.pid`, `pm2 jlist`, `git`, `ss`, `caddy`, and HTTP/TLS probes. Any illustrative data used during testing must stay isolated in temporary directories.

## Product Principles

- A status that cannot be true is worse than no status: every indicator must trace to a real check.
- Show the answer in one view on `/`: all six signals fit on desktop, and the gateway state leads on mobile.
- State problems plainly with the cause, unit, limit, and next command.
- Keep routine operations safe: fast-forward pulls by default, `caddy validate` before writes, automatic `.bak` backups, masked secrets, and explicit confirmation dialogs for mutating actions.
- Keep the code small and free of unnecessary abstractions or dependencies.

## Accessibility & Inclusion

Target WCAG AA text contrast (at least 4.5:1 for body text, 3:1 for large text) in both light and dark themes. Status must be conveyed by words and badge styling, never by color alone. Live-updating regions announce changes politely without stealing focus, dialogs use native `<dialog>` focus trapping, and motion respects `prefers-reduced-motion`.
