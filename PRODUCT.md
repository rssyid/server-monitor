# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

One person: the owner of this single VPS, checking health from both desktop and mobile browsers during the day and late at night (for example when the Telegram or WhatsApp bot feels slow or stops responding). The job is a fast health check ("is anything wrong right now?"), followed by a quick look at the metric or process causing trouble.

## Product Purpose

Show the live state of this one machine: CPU (5-second interval delta), RAM (`MemAvailable`), swap, disk on `/`, host uptime, and the real status of the Hermes gateway process and its connected messaging channels (Telegram and WhatsApp). Success means the owner can answer "is anything wrong?" on a single desktop screen or the top of a phone screen, and see the cause and recovery command immediately when something fails.

## Positioning

It reports this specific machine's real state, including how the agent gateway actually runs (a tracked process verified via `gateway.pid` and `/proc/<pid>`, not a systemd unit), instead of a generic monitoring template.

## Operating Context

Single page, no login, auto-refresh every 5 seconds, reachable on port 3001 over the public internet. Interface language is plain, direct English written for an operator scanning quickly. Supports both light and dark viewing via `prefers-color-scheme`. No build step: Express 4 serves static HTML, CSS, and JS from `public/`.

## Capabilities and Constraints

Confirmed: Express 4 backend, single `/api/stats` endpoint, static front end, no framework, no build tooling, zero new runtime dependencies. Metrics available are CPU, RAM, swap, disk, uptime, and gateway process state, with a rolling five-minute history served by the backend. Constraints: keep one page, no login, keep automatic 5-second refresh, keep the interface in English, keep port 3001 publicly reachable, show all 6 signals with live 5-minute trends directly (no hidden tabs), and never state a fact the backend did not verify.

## Brand Commitments

None established.

## Evidence on Hand

Live values from `/api/stats` on this host. No external benchmarks, no testimonials, no customer claims. Any illustrative data used during design must be labelled synthetic.

## Product Principles

- A status that cannot be true is worse than no status: every indicator must trace to a real check.
- Show the answer in one view: all six signals fit on desktop, and the gateway state leads on mobile.
- State problems plainly with the cause, unit, limit, and next command.
- Keep the code small and free of unnecessary abstractions or dependencies.

## Accessibility & Inclusion

Target WCAG AA text contrast (at least 4.5:1 for body text, 3:1 for large text) in both light and dark themes. Status must be conveyed by words and badge styling, never by color alone. Live-updating regions announce changes politely without stealing focus, and motion respects `prefers-reduced-motion`.
