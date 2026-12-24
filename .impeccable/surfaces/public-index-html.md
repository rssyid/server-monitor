---
version: 1
slug: "public-index-html"
primary_target: "public/index.html"
related_targets: []
---

## Direction contract

- **THESIS:** Pair a segmented Machine Pass (identity, verdict, Hermes gateway state, host uptime) with a fixed-column Live Metric Board (CPU, Memory, Swap, Disk + synchronized 5-minute sparklines), refusing both the SaaS card grid and the scrolling editorial essay.
- **OWN-WORLD:** Matte slate shell (`#14181d`) over high-contrast neutral surfaces (`#e6e8eb` ground / `#f7f8fa` panel in light mode; `#0d1014` ground / `#161b22` panel in dark mode via `prefers-color-scheme`), Barlow UI prose paired with JetBrains Mono tabular figures/labels/commands, and reserved signal color only on status badges and alerted rows (`#ffd400` / `#111418` for watch, `#c4361f` / `#e54836` for high/stopped, `#156f4b` / `#34c785` for ok/running). Zero shadows, zero nested cards, zero decorative icons, zero rounded side-stripe bars.
- **STORY:** The owner opens the page on desktop or phone (day or night), reads the top verdict bar and Machine Pass in under two seconds (seeing `hermes gateway start` immediately if the agent is down), then scans the four fixed metric rows and their synchronized 5-minute trends.
- **FIRST VIEWPORT:** Desktop (`>900px`): compact matte-slate top bar (title, hostname, live verdict, WIB time) over a balanced 2-column split (`360px` Machine Pass left + `1fr` Live Metric Board right) fitting all 6 signals and all 4 sparklines above the fold. Mobile (`≤900px`): single-column stack with compact top bar, Machine Pass first (gateway status + recovery command visible immediately), and Live Metric Board below with full-width 5-minute sparklines and zero horizontal overflow.
- **FORM:** Winning catalog challenger `vernacular-ephemera-boarding-pass-and-gate-board` (beat Assigned #4 on both audience identification and product clarity in `operate` mode), `seed:9c5885e32f4d087c`.
- **FINISH:** "unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance"
