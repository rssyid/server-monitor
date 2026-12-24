---
name: "Gate Board"
description: "A matte-slate top shell paired with a segmented Machine Pass and fixed-column Live Metric Board for one VPS."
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
    padding: "4px 10px"
  badge-watch:
    backgroundColor: "{colors.watch-bg}"
    textColor: "{colors.watch-ink}"
    rounded: "{rounded.sharp}"
    padding: "4px 10px"
  badge-high:
    backgroundColor: "{colors.high-bg}"
    textColor: "{colors.high-ink}"
    rounded: "{rounded.sharp}"
    padding: "4px 10px"
  badge-idle:
    backgroundColor: "{colors.idle-bg}"
    textColor: "{colors.ink-muted}"
    rounded: "{rounded.sharp}"
    padding: "4px 10px"
  panel:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sharp}"
    padding: "18px 20px"
  topbar:
    backgroundColor: "{colors.shell}"
    textColor: "{colors.shell-ink}"
    padding: "16px 24px 18px"
---

# Design System: Gate Board

## Overview

**Creative North Star: "The Gate Board"**

Server Monitor pairs a segmented **Machine Pass** with a fixed-column **Live Metric Board**, inspired by airport departure documents where changed states light up in place instead of hiding inside tabs or nested cards. The surface is built for fast day-and-night health checks on desktop and phone, adapting automatically through `prefers-color-scheme`.

It rejects white SaaS card grids, drop shadows, glass effects, decorative icons, and scrolling editorial essays. Hairline borders organize data, and color only appears where a system state needs attention.

**Key Characteristics:**
- All six signals (Gateway, Host uptime, CPU, Memory, Swap, Disk) and four 5-minute trends fit in one desktop viewport.
- Matte-slate top shell holds the hostname, WIB timestamp, and one-line verdict.
- Color stays strictly semantic: emerald for OK/Running, signal yellow for Watch, vermilion for High/Stopped.
- Machine Pass moves above the metric rows on mobile so a stopped gateway and its start command lead the first screen.

## Colors

Neutral structural surfaces stay quiet so semantic signal colors carry immediate meaning across light and dark modes.

### Light mode (default)
- **Slate Shell** (`#14181d`), **Shell Ink** (`#f1f5f9`), **Shell Muted** (`#9aa8b8`), **Shell Rule** (`#28303b`): top verdict bar.
- **Concrete Ground** (`#e6e8eb`), **Panel Surface** (`#f7f8fa`), **Subheader Surface** (`#eef0f3`): main canvas and board framing.
- **Carbon Ink** (`#111418`), **Muted Slate** (`#4b5563`), **Hairline Rule** (`#cfd4dc`), **Soft Divider** (`#dfe3e8`): typography and grid lines.
- **Signal OK** (`#156f4b` on `#e3f5ec`, `#b6dec9` border; `#4ade9a` on dark shell).
- **Signal Watch** (`#111418` on `#ffd400`, `#d4b000` border; `#fef7d6` row highlight with `#4d4520` detail text).
- **Signal High** (`#ffffff` on `#c4361f`, `#9f2916` border; `#fdebe8` row highlight with `#5c312a` detail text and `#a52714` figure/threshold text; `#ff7a66` on dark shell).

### Dark mode (`prefers-color-scheme: dark`)
- **Night Ground** (`#0d1014`), **Night Surface** (`#161b22`), **Night Subheader** (`#1c222b`), **Night Shell** (`#0a0d11`).
- **Night Ink** (`#e8ecf0`), **Night Muted** (`#9aa5b4`), **Night Rule** (`#2a313c`), **Night Soft Rule** (`#212730`).
- **Dark Signals**: OK (`#4ade9a` on `#102a20`, `#1e523d` border), Watch (`#111418` on `#ffd400`; `#2b240b` row tint with `#cec5a3` detail text), High (`#ffffff` on `#c4361f`; `#2d1412` row tint with `#dbb7b1` detail text and `#ff9482` figure/threshold text).

### Named Rules
**The Quarantined Signal Rule.** Never spend yellow, red, or green on decorative chrome, icons, or chart fills; reserve them strictly for status badges, verdict text, threshold lines, and alerted rows.

## Typography

**UI & Prose Font:** `Barlow` (fallback `system-ui, -apple-system, "Segoe UI", sans-serif`) for headings, row names, alert explanations, and metric summaries.
**Data & Apparatus Font:** `JetBrains Mono` (fallback `ui-monospace, SFMono-Regular, Menlo, monospace`) for tabular figures, badges, column headers, PIDs, commands, and timestamps. Always set `font-variant-numeric: tabular-nums`.

### Hierarchy
- **Verdict** (`Barlow`, 500, `20px` desktop / `16px` mobile, line-height `1.3`, tracking `-0.01em`): single-sentence status summary in the top bar.
- **Pass Primary / Metric Value** (`JetBrains Mono`, 600, `28px`, line-height `1`–`1.15`, tracking `-0.02em` to `-0.03em`): gateway uptime/state and live percentages.
- **Metric Name** (`Barlow`, 600, `16px`, line-height `1.25`): row title.
- **Body / Alert** (`Barlow`, 400, `13px`–`14px`, line-height `1.45`): operator details and recovery instructions.
- **Meta** (`JetBrains Mono`, 500, `12px`, line-height `1.35`): hostname, timestamps, footer provenance, and inline code.
- **Labels & Badges** (`JetBrains Mono`, 500–600, `11px`, uppercase, tracking `0.08em`–`0.1em`): minimum functional font size for badges, column headers, and SVG chart annotations.

## Layout

Single container centered at `max-width: 1180px`:
- **Desktop (`> 900px`)**: `24px` horizontal padding, 2-column grid (`360px` Machine Pass left, `minmax(0, 1fr)` Live Metric Board right, `20px` gap), equal-height columns via `align-items: stretch`. Board columns align to `minmax(210px, 1.6fr) 76px minmax(170px, 1.4fr) 88px`.
- **Tablet & Mobile (`≤ 900px`)**: `16px` horizontal padding, single-column stack with Machine Pass on top and Live Metric Board below. Column headers hide and each metric row wraps cleanly into a compact 2-row grid (`id | val | status` over full-width `48px` sparkline) with zero horizontal overflow down to `320px`.

## Elevation & Depth

Completely flat. No `box-shadow`, no blur/glass layers, and no offset shadows. Hierarchy comes from the matte-slate top bar against the neutral ground, single-pixel hairline borders (`#cfd4dc` light / `#2a313c` dark), and subtle tinted subheaders (`--surface-alt`).

## Shapes

Sharp technical geometry with a single `2px` border radius (`--radius`) on panels, badges, alert boxes, and inline code chips. No pill buttons, no circular avatars, and no one-sided colored border stripes.

## Components

- **Top Shell Bar (`.topbar`)**: full-bleed matte-slate header containing `Server Monitor` imprint, hostname, WIB timestamp, and `aria-live="polite"` verdict line.
- **Machine Pass (`.pass`)**: segmented status panel holding Gateway heading, live status badge, gateway uptime/state readout, conditional tinted `.pass-alert` band (visible only when stopped or unclear), `<dl>` grid (`Telegram`, `WhatsApp`, `PID`, `Host uptime`, and full-width `Load avg`), and compact provenance footer.
- **Live Metric Board (`.board`)**: fixed-column table-like panel displaying `CPU`, `Memory`, `Swap`, and `Disk` rows, each carrying detail text, right-aligned tabular percentage, inline 5-minute SVG sparkline, and status badge. Rows tinted `--watch-row` or `--high-row` hold their highlight until the metric returns in range.
- **Status Badge (`.badge`)**: uppercase monospace pill (`2px` radius, `min-width: 72px`, `padding: 4px 10px`, 1px border) displaying `OK`, `IDLE`, `WATCH`, `HIGH`, `RUNNING`, `STOPPED`, or `CHECK`.
- **5-Minute Sparkline (`.spark`)**: inline SVG on a shared `0–100%` scale anchored to server `data.ts`, with minute ticks, 50% faint guide, dashed `HIGH` threshold line (`11px` label), `1.5px` trace stroke (gaps broken above 15s), `4×4` square head marker, and vertical onset line with WIB `HH:MM` timestamp on threshold crossings.

## Do's and Don'ts

### Do:
- **Do** keep all functional labels, badges, captions, and SVG annotations at `11px` or larger.
- **Do** pair every color state with explicit text (`OK`, `WATCH`, `HIGH`, `RUNNING`, `STOPPED`, `CHECK`) so meaning never relies on color alone.
- **Do** use `data.ts` (server clock) for the sparkline X-axis so browser clock drift cannot shift readings.
- **Do** maintain WCAG AA contrast (`≥ 4.5:1`) in both light and dark modes, tinting muted text on dark slate from slate (`#9aa8b8`).

### Don't:
- **Don't** add shadows, gradients, rounded side-stripe bars, nested cards, or decorative icons/emojis.
- **Don't** put unverified claims or placeholder states in the UI; every status must trace to `/proc`, `statfs`, or `gateway.pid`.
- **Don't** add client frameworks, charting libraries, or build steps.
