# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

One person: the owner of this single Ubuntu VPS, checking health from both desktop and mobile browsers during the day and late at night (for example when the Telegram or WhatsApp bot feels slow or stops responding), and operating deployed web services without opening SSH for routine tasks.

## Product Purpose

Provide two layers inside one **Gate Board** interface with a manual **Day / Night lamp mode toggle** (`localStorage` + `prefers-color-scheme` default):
1. **Public homepage (`/`) with Privacy Mode**: Live health state of this one machine — verdict, CPU, RAM, swap, disk on `/`, host uptime, 5-minute trends, and gateway running status (`RUNNING`/`STOPPED`) — while redacting hostname, OS/kernel, PID, load average, and CLI recovery commands until authenticated.
2. **Authenticated 7-Tab Command Center**: Protected by `scrypt` credentials and `HttpOnly` session cookies (`Overview`, `Apps`, `Hermes`, `Configs`, `Network`, `Ops`, `Audit`). Adds hybrid PM2 (Node.js & Python) and Caddy discovery, GitHub update checking, safe 1-click deploys, 10-commit rollback, per-app HMAC-SHA256 GitHub auto-deploy webhooks, an inline **New from GitHub** provisioning wizard, live SSE log tailing with search/filter across all log viewers, Hermes Gateway controls, strict allowlist config editor with secret masking & `.bak` backups, **Ops** (command presets, crontab manager, storage breakdown & safe cleanup), 7-day metric history, network I/O + listening ports + SSL expiry probes, and automated Telegram **Watchdog** alerting with sustain/cooldown/recovery.

## Positioning

It reports and operates this specific machine's real state — including how the agent gateway actually runs (a tracked CLI process verified via `gateway.pid` and `/proc/<pid>`, not a systemd unit), PM2 Node/Python apps, Caddy routes, and user crontab — instead of a generic monitoring template.

## Operating Context

Zero-build Express 4 app serving static HTML, CSS, and vanilla JS from `public/`. Runs behind Caddy HTTPS (`TRUST_PROXY=true`, `COOKIE_SECURE=auto`). Interface language is plain, direct English written for an operator scanning quickly. Supports both automatic OS theme detection and manual Day/Night lamp switching persisted without FOUC.

## Capabilities and Constraints

Confirmed: Express 4 backend, zero new runtime dependencies (Node.js built-ins only), file-backed JSON/NDJSON persistence in `data/`, public `GET /api/stats` redacted when unauthenticated, all `/api/admin/*` routes gated by `requireAuth` + CSRF protection, GitHub webhooks verified via HMAC-SHA256 over raw request bytes. Constraints: keep the public `/` first viewport fast and intact, never state a fact the backend did not verify, never expose secrets or internal host metadata publicly, and keep UI strictly aligned with Gate Board (`DESIGN.md`).

## Brand Commitments

None established.

## Evidence on Hand

Live values from `/api/stats` and authenticated `/api/admin/*` endpoints tracing directly to `/proc`, `/proc/net/dev`, `statfs`, `gateway.pid`, `pm2 jlist`, `git`, `crontab`, `du`, `ss`, `caddy`, and HTTP/TLS probes. Any illustrative data used during testing stays isolated in temporary directories.

## Product Principles

- A status that cannot be true is worse than no status: every indicator must trace to a real check.
- Protect public reconnaissance: redact hostname, OS/kernel, PID, load avg, and recovery commands before login.
- Keep routine operations safe: fast-forward pulls by default, HMAC-verified webhooks, `caddy validate` before writes, automatic `.bak` backups, inode-preserving log truncation, masked secrets, and explicit confirmation dialogs for mutating actions.
- Keep the code small and free of unnecessary abstractions or dependencies.

## Accessibility & Inclusion

Target WCAG AA text contrast (at least 4.5:1 for body text, 3:1 for large text) in both Day and Night modes. Status must be conveyed by words and badge styling, never by color alone. Live-updating regions announce changes politely without stealing focus, dialogs use native `<dialog>` focus trapping, and motion respects `prefers-reduced-motion`.
