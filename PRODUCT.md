# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

One person: the owner of this single VPS, who opens the page occasionally from a desktop browser. The job is a fast health check ("is anything wrong right now?"), followed by a closer look at the specific metric that looks off.

## Product Purpose

Show the live state of this one machine: CPU, RAM, swap, disk on `/`, uptime, and the real status of the Hermes gateway process that runs the agent. Success means the owner can answer "is anything wrong?" within seconds, and can read the detail behind a worrying number without leaving the page.

## Positioning

It reports this specific machine's real state, including how the agent gateway actually runs (a tracked process, not a systemd unit), rather than the generic placeholder dashboard whose status panel cannot be true.

## Operating Context

Single page, no login, auto-refresh on a fixed interval, reachable on port 3001 over the public internet. Interface language is English. Visits are occasional and short, from a desktop browser. No build step: Express serves static HTML from `public/`.

## Capabilities and Constraints

Confirmed: Express 4 backend, single `/api/stats` endpoint, static front end, no framework, no build tooling. Metrics available are CPU, RAM, swap, disk, uptime, and gateway process state. A rolling five-minute history of the live metrics may be added and served by the backend. Constraints the owner set: keep one page, no login, keep automatic refresh, keep the interface in English, keep port 3001 publicly reachable. The page must not state a fact the backend cannot verify.

## Brand Commitments

None established.

## Evidence on Hand

Live values from `/api/stats` on this host. No external benchmarks, no testimonials, no customer claims. Any illustrative data used during design must be labelled synthetic.

## Product Principles

- A status that cannot be true is worse than no status: every indicator must trace to a real check.
- Answer the glance first, then reward the closer look.
- One machine, one page: no dashboard furniture the owner does not use.
- State the number plainly, including its unit, threshold, and time range.

## Accessibility & Inclusion

Target WCAG AA text contrast. Status must be conveyed by words or shape, never by colour alone. Continuously updating regions must be announced politely to assistive technology and must not steal focus.
