---
name: "Gate Board"
description: "A matte-slate top shell paired with a segmented Machine Pass, fixed-column Live Metric Board, and authenticated VPS Command Center boards."
colors:
  ground: "#e6e8eb"
  surface: "#f7f8fa"
  surface-alt: "#eef0f3"
  shell: "#14181d"
  shell-ink: "#f1f5f9"
  shell-muted: "#9aa8b8"
  shell-rule: "#28303b"
  ink: "#111418"
  ink-muted: "#4b5563"
  rule: "#cfd4dc"
  rule-soft: "#dfe3e8"
  ok-ink: "#156f4b"
  ok-bg: "#e3f5ec"
  ok-border: "#b6dec9"
  ok-shell: "#4ade9a"
  watch-ink: "#111418"
  watch-bg: "#ffd400"
  watch-border: "#d4b000"
  watch-row: "#fef7d6"
  watch-row-muted: "#4d4520"
  high-ink: "#ffffff"
  high-bg: "#c4361f"
  high-border: "#9f2916"
  high-row: "#fdebe8"
  high-row-muted: "#5c312a"
  high-text: "#a52714"
  high-shell: "#ff7a66"
  idle-bg: "#eef0f3"
  stroke-axis: "#7d8694"
  stroke-grid: "#c9cfd8"
  stroke-trace-2: "#5b6778"
  ground-dark: "#0d1014"
  surface-dark: "#161b22"
  surface-alt-dark: "#1c222b"
  shell-dark: "#0a0d11"
  shell-muted-dark: "#93a2b5"
  shell-rule-dark: "#212833"
  ink-dark: "#e8ecf0"
  ink-muted-dark: "#9aa5b4"
  rule-dark: "#2a313c"
  rule-soft-dark: "#212730"
  ok-bg-dark: "#102a20"
  ok-border-dark: "#1e523d"
  watch-border-dark: "#e5be00"
  watch-row-dark: "#2b240b"
  watch-row-muted-dark: "#cec5a3"
  high-border-dark: "#e55942"
  high-row-dark: "#2d1412"
  high-row-muted-dark: "#dbb7b1"
  high-text-dark: "#ff9482"
  idle-border-dark: "#363f4c"
  stroke-axis-dark: "#626e80"
  stroke-trace-2-dark: "#8a97a8"
typography:
  verdict:
    fontFamily: "Barlow, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: "20px"
    fontWeight: 500
    lineHeight: 1.3
    letterSpacing: "-0.01em"
  metric-value:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "28px"
    fontWeight: 600
    lineHeight: 1
    letterSpacing: "-0.03em"
  pass-primary:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "28px"
    fontWeight: 600
    lineHeight: 1.15
    letterSpacing: "-0.02em"
  metric-name:
    fontFamily: "Barlow, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: "16px"
    fontWeight: 600
    lineHeight: 1.25
  body:
    fontFamily: "Barlow, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  detail:
    fontFamily: "Barlow, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.35
  meta:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "12px"
    fontWeight: 500
    lineHeight: 1.35
  label:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0.08em"
rounded:
  sharp: "2px"
spacing:
  tight: "12px"
  row: "16px"
  panel: "20px"
  page: "24px"
components:
  badge-ok:
    backgroundColor: "{colors.ok-bg}"
    textColor: "{colors.ok-ink}"
    rounded: "{rounded.sharp}"
    padding: "4px 8px"
  badge-watch:
    backgroundColor: "{colors.watch-bg}"
    textColor: "{colors.watch-ink}"
    rounded: "{rounded.sharp}"
    padding: "4px 8px"
  badge-high:
    backgroundColor: "{colors.high-bg}"
    textColor: "{colors.high-ink}"
    rounded: "{rounded.sharp}"
    padding: "4px 8px"
  badge-idle:
    backgroundColor: "{colors.idle-bg}"
    textColor: "{colors.ink-muted}"
    rounded: "{rounded.sharp}"
    padding: "4px 8px"
  panel:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sharp}"
    padding: "16px 20px"
  topbar:
    backgroundColor: "{colors.shell}"
    textColor: "{colors.shell-ink}"
    padding: "16px 24px 18px"
  button-primary:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.surface}"
    rounded: "{rounded.sharp}"
    padding: "6px 12px"
  button-ghost:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sharp}"
    padding: "6px 12px"
  button-danger:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.high-text}"
    rounded: "{rounded.sharp}"
    padding: "6px 12px"
  console-pane:
    backgroundColor: "{colors.shell}"
    textColor: "{colors.shell-ink}"
    rounded: "{rounded.sharp}"
    padding: "14px 16px"
---

# Design System: Gate Board

## Overview

**Creative North Star: "The Gate Board"**

Server Monitor pairs a segmented **Machine Pass** with a fixed-column **Live Metric Board**, inspired by airport departure documents where changed states light up in place instead of hiding inside nested cards. When authenticated, the same flat hairline system extends into the **VPS Command Center** via a single top navigation strip (`Overview`, `Apps`, `Hermes`, `Configs`, `Network`, `Audit`), inline workspaces for app registration and live deploy output, and native `<dialog>` prompts reserved strictly for sign-in and mutating confirmations.

The surface is built for fast day-and-night health checks and routine VPS operations on desktop and phone, adapting automatically through `prefers-color-scheme`. It rejects white SaaS card grids, drop shadows, glass effects, decorative icons, and scrolling editorial essays.

**Key Characteristics:**
- Public `/` keeps all six signals (Gateway, Host uptime, CPU, Memory, Swap, Disk) and four 5-minute trends inside one desktop viewport.
- Matte-slate top shell holds the hostname, WIB timestamp, Sign in / session controls, one-line verdict, and (when authenticated) the tab strip.
- Color stays strictly semantic: emerald for OK/Running, signal yellow for Watch, vermilion for High/Stopped.
- Machine Pass moves above the metric rows on mobile so a stopped gateway and its start command lead the first screen.
- Routine editing and live streaming stay inline alongside the boards; `<dialog>` is reserved for authentication and destructive/mutating confirmations.

## Colors

Neutral structural surfaces stay quiet so semantic signal colors carry immediate meaning across light and dark modes.

### Light mode (default)
- **Slate Shell** (`#14181d`), **Shell Ink** (`#f1f5f9`), **Shell Muted** (`#9aa8b8`), **Shell Rule** (`#28303b`): top verdict bar, nav strip, and console log panes.
- **Concrete Ground** (`#e6e8eb`), **Panel Surface** (`#f7f8fa`), **Subheader Surface** (`#eef0f3`): main canvas, inputs, and board framing.
- **Carbon Ink** (`#111418`), **Muted Slate** (`#4b5563`), **Hairline Rule** (`#cfd4dc`), **Soft Divider** (`#dfe3e8`): typography, neutral buttons, and grid lines.
- **Signal OK** (`#156f4b` on `#e3f5ec`, `#b6dec9` border; `#4ade9a` on dark shell).
- **Signal Watch** (`#111418` on `#ffd400`, `#d4b000` border; `#fef7d6` row highlight with `#4d4520` detail text).
- **Signal High** (`#ffffff` on `#c4361f`, `#9f2916` border; `#fdebe8` row highlight with `#5c312a` detail text and `#a52714` figure/threshold text; `#ff7a66` on dark shell).
- **Secondary Trace** (`#5b6778` dashed): outbound TX line on the dual network throughput sparkline.

### Dark mode (`prefers-color-scheme: dark`)
- **Night Ground** (`#0d1014`), **Night Surface** (`#161b22`), **Night Subheader** (`#1c222b`), **Night Shell** (`#0a0d11`).
- **Night Ink** (`#e8ecf0`), **Night Muted** (`#9aa5b4`), **Night Rule** (`#2a313c`), **Night Soft Rule** (`#212730`).
- **Dark Signals**: OK (`#4ade9a` on `#102a20`, `#1e523d` border), Watch (`#111418` on `#ffd400`; `#2b240b` row tint with `#cec5a3` detail text), High (`#ffffff` on `#c4361f`; `#2d1412` row tint with `#dbb7b1` detail text and `#ff9482` figure/threshold text).
- **Dark Secondary Trace** (`#8a97a8` dashed): outbound TX line on dark ground.

### Named Rules
**The Quarantined Signal Rule.** Never spend yellow, red, or green on decorative chrome, icons, or chart fills; reserve them strictly for status badges, verdict text, threshold lines, alerted rows, and the final destructive confirmation button inside `#confirm-dialog`.

## Typography

**UI & Prose Font:** `Barlow` (fallback `system-ui, -apple-system, "Segoe UI", sans-serif`) for headings, row names, alert explanations, and metric summaries.
**Data & Apparatus Font:** `JetBrains Mono` (fallback `ui-monospace, SFMono-Regular, Menlo, monospace`) for tabular figures, badges, column headers, buttons, nav tabs, PIDs, commands, logs, config editors, and timestamps. Always set `font-variant-numeric: tabular-nums`.

### Hierarchy
- **Verdict / View Title** (`Barlow`, 500–600, `20px` desktop / `16px` mobile verdict, line-height `1.2–1.3`, tracking `-0.01em`): single-sentence status summary and Command Center view titles.
- **Pass Primary / Metric Value** (`JetBrains Mono`, 600, `28px`, line-height `1`–`1.15`, tracking `-0.02em` to `-0.03em`): gateway uptime/state and live percentages.
- **Metric Name** (`Barlow`, 600, `16px`, line-height `1.25`): board row title.
- **Body / Alert** (`Barlow`, 400, `13px`–`14px`, line-height `1.45`): operator details, dialogs, and alert messages.
- **Meta / Logs** (`JetBrains Mono`, 500, `12px`, line-height `1.35–1.5`): hostnames, timestamps, console output, config text, and inline code.
- **Labels, Badges & Controls** (`JetBrains Mono`, 500–600, `11px`, uppercase, tracking `0.06em`–`0.1em`): minimum functional font size for badges, column headers, nav tabs, buttons, and SVG chart annotations.

## Layout

Single container centered at `max-width: 1180px`:
- **Desktop (`> 900px`)**: `24px` horizontal padding. Overview uses a 2-column grid (`360px` Machine Pass left, `minmax(0, 1fr)` Live Metric Board right, `20px` gap) with equal-height columns. Board columns align to `minmax(210px, 1.6fr) 76px minmax(170px, 1.4fr) 88px`. Command Center splits use `360px / 1fr` (Hermes), `280px / 1fr` (Configs), and `1fr / 1fr` (Network lower split & Audit logs).
- **Tablet & Mobile (`≤ 900px`)**: `16px` horizontal padding, single-column stack. Column headers hide, metric rows wrap into `id | val | status` over full-width `48px` sparklines, operator rows stack cleanly with left-aligned actions, and the top nav strip scrolls horizontally without page overflow down to `320px`.

## Elevation & Depth

Completely flat. No `box-shadow`, no blur/glass layers, and no offset shadows. Hierarchy comes from the matte-slate top bar and console panes against the neutral ground, single-pixel hairline borders (`#cfd4dc` light / `#2a313c` dark), and subtle tinted subheaders (`--surface-alt`).

## Shapes

Sharp technical geometry with a single `2px` border radius (`--radius`) on panels, badges, buttons, inputs, alert boxes, inline code chips, and dialogs. No pill buttons, no circular avatars, and no one-sided colored border stripes.

## Components

- **Top Shell Bar (`.topbar`)**: full-bleed matte-slate header containing `Server Monitor` imprint, authenticated hostname, live connection pill (`.conn-pill`: `LIVE · 5S` / `STALE` / `RETRYING`), WIB timestamp, authenticated Command Palette trigger (`⌘K`), Day/Night **Lamp Toggle** (`.btn-theme` with authored `14px` inline SVG lightbulb; rays on Day, unlit on Night), Sign in / session controls, `aria-live="polite"` verdict line, and authenticated 8-tab ARIA `tablist` strip (`.top-nav`: `Overview`, `Apps`, `Hermes`, `Configs`, `Network`, `Ops`, `Security`, `Audit`) with optional `.nav-badge` alert/update counts.
- **Machine Pass (`.pass`)**: segmented status panel holding Gateway heading, optional quick `Restart` button, live status badge, uptime/state readout, conditional `.pass-alert` band, `<dl>` grid (`Telegram`, `WhatsApp`, `Host uptime`, plus authenticated-only `PID`, `Load avg`, and provenance footer).
- **Live Metric Board (`.board`)**: fixed-column table-like panel displaying `CPU`, `Memory`, `Swap`, and `Disk` rows with interactive sparklines and optional authenticated `5m / 1h / 24h / 7d` range switcher.
- **Overview Summary Drill-Down (`.summary-strip`, `.summary-cell-btn`)**: 4 clickable tiles jumping directly to `Apps` and `Network`.
- **Operator Boards (`.panel`, `.op-cols`, `.op-row`)**: fixed-column registries for Managed Apps (with search + `All / Issues / Updates` filter pills and 1-row action group), unlinked PM2/Caddy services, clickable domain links (`.domain-link`), Caddy HTTP/TLS routes, listening ports, PM2 resource usage, command presets, cron jobs, deploys/rollbacks, watchdog history, active sessions, and searchable/exportable audit events.
- **Security & Bot View (`#view-security`, `.posture-grid`, `.qr-box`, `.recovery-grid`)**: security posture checklist, offline pure-JS SVG QR enrollment for RFC 6238 TOTP 2FA with 8 single-use recovery codes, password rotation form, interactive Telegram Bot transport/command log panel + Watchdog snooze bar, and per-device session revocation list.
- **Watchdog Alert Strip (`.watchdog-strip`)**: conditional full-width alert band on Overview shown only while one or more watchdog alerts are active, with quick `Snooze 1h` and `Open Security & Bot` actions.
- **Storage Breakdown Rows (`.storage-row`, `.storage-bar-track`)**: flat monochrome proportional bar chart using `--ink` fill inside `--surface-alt` track paired with tabular byte readouts and safe cleanup bar.
- **Buttons (`.btn`, `.btn-primary`, `.btn-danger`, `.btn-shell`, `.btn-sm`, `.btn-theme`)**: sharp uppercase monospace controls with `1px` borders, `2px` radius, neutral slate/ink styling (`.btn-danger-solid` appears exclusively inside `#confirm-dialog`).
- **Inline Console, Live Logs & Filter Toolbar (`.console-panel`, `.log-toolbar`, `.log-view`)**: full-width matte-slate monospace terminal pane for SSE deploy/rollback/provision/ops streaming and live-followed PM2/Hermes logs with safe DOM-based semantic level highlighting (`.log-line-err`, `.log-line-warn`, `.log-line-ts`), regex filter toggle, smart auto-scroll pause + `Jump bottom`, `Clear`, and `Download .log`.
- **Config Editor (`.config-split`, `.env-row-4`, `.code-textarea`, `.diff-panel`)**: allowlisted file list paired with Key/Value (server-side redacted secrets with `__SM_MASKED__` preservation, key search, copy) and Raw editing modes, `UNSAVED` dirty-state badge, inline unified diff preview (`.diff-add`, `.diff-del`, `.diff-ctx`), and `.bak` snapshot list.
- **Command Palette (`dialog.cc-palette`) & Toast Stack (`.toast-stack`)**: `Cmd/Ctrl+K` quick-jump palette for tabs, apps, configs, and actions; flat hairline toast stack (`aria-live="polite"`) for non-blocking feedback (auto-dismiss success, persistent errors).
- **Status Badge (`.badge`)**: uppercase monospace chip (`2px` radius, `min-width: 68px`, `padding: 4px 8px`, 1px border) paired with explicit text (`OK`, `IDLE`, `WATCH`, `HIGH`, `WARN`, `RISK`, `RUNNING`, `STOPPED`, `CHECK`, `ONLINE`, `DEPLOYING`, `ACTIVE`, `PAUSED`, `ALERT`, `MUTED`, `RECOVERED`, `ENABLED`, `OFF`, `POLLING`, `WEBHOOK`, `CONFLICT`).
- **Interactive Sparkline (`.spark`, `.spark-net`, `.spark-tooltip`)**: inline SVG anchored to server `data.ts`, dashed `HIGH` threshold line, `1.5px` trace stroke (solid RX / dashed TX on network throughput), onset marker with haloed timestamp, and pointer/touch hover scrub crosshair with floating monospace readout.
- **Native Dialogs (`dialog.cc-dialog`)**: flat hairline modals used strictly for Sign-in (with step-2 TOTP / recovery input & lockout countdown), destructive/mutating confirmations, and the Command Palette.

## Do's and Don'ts

### Do:
- **Do** keep all functional labels, badges, captions, buttons, and SVG annotations at `11px` or larger.
- **Do** pair every color state with explicit text so meaning never relies on color alone.
- **Do** use `data.ts` (server clock) for sparkline X-axes so browser clock drift cannot shift readings.
- **Do** maintain WCAG AA contrast (`≥ 4.5:1`) in both Day and Night modes, supporting both OS `prefers-color-scheme` and explicit `data-theme` lamp toggle without FOUC.
- **Do** keep routine forms, wizards, rollback pickers, and live streaming consoles inline rather than stacking modals.

### Don't:
- **Don't** add shadows, gradients, rounded side-stripe bars, nested cards, eyebrow kickers, section numbers, or decorative icons/emojis (use authored crisp line SVGs only where requested, such as the Day/Night lamp button).
- **Don't** put unverified claims or placeholder states in the UI; every status must trace to a real host check.
- **Don't** add client frameworks, charting libraries, or build steps.
- **Don't** unmask `.env` or webhook secret values by default.
