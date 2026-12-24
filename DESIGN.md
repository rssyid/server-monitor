---
name: "Field guide"
version: 1
platform: web
surface: server-monitor dashboard
---

# Design

A field lexicon for one machine. Five measurements are set as entries on cool
paper stock; hairline rules do all the dividing; colour exists only inside a
bordered status plate. The system replaced a white card grid.

## Palette

| Token | Value | Job |
|---|---|---|
| `--paper` | `#f1f2ef` | ground, cool not cream |
| `--ink` | `#15171a` | reading, rules, plates' frame |
| `--ink-soft` | `#4e5350` | notes, captions, provenance (6.98:1 on paper) |
| `--rule` | `#c9ccc5` | entry separators |
| `--rule-soft` | `#dcdfd8` | intra-chart guides |
| `--ok` | `#1f6b4a` | in-range plate (5.73:1) |
| `--watch` | `#8a6413` | watch plate (4.78:1) |
| `--high` | `#b0351f` | high or stopped plate (5.54:1) |

Colour is quarantined: it may appear only as the 1px frame and lettering of a
status plate. Charts, rules, and figures are ink.

## Type

- `--face-text`: Gelasio (Georgia-metric serif) for entry names, notes, verdict.
  Prose measure `68ch`.
- `--face-apparatus`: Archivo for figures, units, plates, captions, guide words,
  index. Always `font-variant-numeric: tabular-nums`.
- Scale: 46/32/24 value, 22 verdict, 17/15 entry name, 14 note, 12.5 apparatus,
  11 captions and plates (never below 11).
- One spacing unit, `--step: 6px`; entry padding 21px, section gaps 4–7 units.

## Structure

- Masthead: imprint (h1), hostname, head rule carrying **guide words** — the
  first and last entry currently in view, recomputed on scroll.
- Verdict sentence, then the sheet.
- Sheet: entries in fixed order (CPU, Memory, Swap, Disk, Uptime, Gateway). One
  column of readings with the entry name in a 96px left margin.
- Severity decides apparatus: the entry nearest its high line becomes the lead,
  taking a 46px figure, a full-weight rule, and a 96px strip; the rest hold
  32px figures and 64px strips. Order never changes, so guide words stay true.
- Shoulder: sticky index of all six entries; the in-view range is marked with an
  ink underline, the state with ink colour only.
- Strips: one shared five-minute axis per entry — minute ticks, the metric's
  high line dashed and labelled, the reading as a 1.25px ink line, a 4px head
  at the newest sample, and a vertical mark at the first threshold crossing.

## Motion

None on load; the strip redraws in place every five seconds. The one authored
moment is the head moving along the line and the threshold mark appearing.
`prefers-reduced-motion` removes transitions.

## Rules held

- No cards, shadows, radii, gradients, icon tiles, or emoji.
- No colour outside a plate; state is always a word, never colour alone.
- Every number carries its unit, its total, and its window.
- Nothing asserted that the backend did not read: the gateway entry is checked
  against `/proc/<pid>` and `gateway.pid`, never a systemd unit.
