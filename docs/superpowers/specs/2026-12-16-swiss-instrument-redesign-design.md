# proofpatch frontend — "Swiss Instrument" redesign

**Date:** 2026-12-16
**Status:** awaiting approval
**Scope:** `frontend/` only (Next.js app). No backend, API, or data-flow changes.
**Visual reference:** `2026-12-16-swiss-instrument-mockup.html` (the direction C card, approved by the user). Where this spec is vague, the mockup is the reference.

## Intent and why

proofpatch works, and its bench identity (grey canvas, navy ink, semantic red/green/indigo) is sound — but every surface sits at the same visual weight, with flat bordered cards and almost no motion. The result reads like a utility panel rather than a product someone is proud to show. The goal is Antigravity-grade polish and motion across the **whole working surface** (entry screen, run view, proof bench, report, findings, trace panel, gallery), without adopting Antigravity's palette.

After reviewing three directions visually (A Aurora Bench, B Dark Proof Lab, C Swiss Instrument), the user chose **C — Swiss Instrument**: white, monochrome, editorial. Huge tight display type, hairline rules instead of cards, numbered sections, the form as an underlined row. Colour appears only where it carries meaning: the evidence (exploit red, fixed green, route indigo). The craft lives in typography, spacing, and timing rather than gradients or glow.

## Goals

- Every surface in the app restyled as one coherent system: header, entry hero, run form, gallery, run header, step rail, proof bench, report, proposed proof, findings, trace panel, tag chips, and the `ui/` primitives they use.
- A small, reusable motion vocabulary: typewriter headline (once), in-view reveal with stagger, hairline draw, step-rail progression, marker highlight sweep. All CSS-driven, all disabled under `prefers-reduced-motion`.
- Sharper hierarchy: one display-scale moment per screen, mono for labels/meta/code, hairline rules to separate sections instead of nested boxes.
- Preserve all existing functionality, state handling, copy, accessibility attributes, and responsive behaviour.

## Non-goals

- No dark mode.
- No changes to `src/lib/api.ts`, `useRun.ts`, backend, or run semantics.
- No copy rewrite (section eyebrows/numbering are the only added text).
- No new routes or information-architecture changes; same sections in the same order.
- No animation library; no new heavy dependencies (fonts via existing `next/font/google` only).

## Anti-goals

- Gradients, glows, glassmorphism, aurora halos, pill-shaped cards.
- Decoration competing with evidence; colour used for anything other than exploit / fixed / route.
- Motion that delays content, blocks interaction, or cannot be reduced.
- Lowering contrast or shrinking code text below current sizes (12.5px mono minimum).

## Approaches considered

| | Direction | What it is | Why not / why chosen |
|---|---|---|---|
| A | **Aurora Bench** | Current light bench identity + pastel aurora halos, 24px radii, pills, soft shadows | Closest to Antigravity; lowest risk. Rejected: gradients and soft cards are the opposite of the restraint the user wanted. |
| B | **Dark Proof Lab** | Near-black canvas, drifting dust, blue-violet aurora, glass cards, glowing evidence panes | Biggest wow on first load. Rejected: reads as product launch rather than a workbench; dense code/report surfaces are harder to read in long sessions. |
| C | **Swiss Instrument** | White, monochrome, hairline rules, Geist display, numbered sections, underlined form, colour only in evidence | **Chosen.** Most timeless and senior; keeps dense evidence surfaces readable; polish is felt in timing and rhythm. |

## Design system (decided)

### Colour tokens (`globals.css`)

| Token | Value | Use |
|---|---|---|
| `--background` | `#ffffff` | Canvas |
| `--foreground` | `#101114` | Ink |
| `--muted-foreground` | `#6b6f78` | Secondary text |
| `--border` | `#e3e4e8` | Hairlines |
| `--muted` / `--secondary` | `#f6f6f7` | Quiet hover fills |
| `--exploit` / `--exploit-soft` | `#c0262d` / `#fbeceb` | Attack works |
| `--fixed` / `--fixed-soft` | `#1e7a4c` / `#e8f3ed` | Fix holds |
| `--route` / `--route-soft` | `#3949ab` / `#eceefa` | Nexus routing |
| `--code` | `#101114` | **Background** of request/response panes (light text `#f1f2f4` on top) |

Semantic meanings are unchanged. **Code panes stay dark**: near-black (`--code`) squares with light text, as in the approved mockup — they are the deliberate dark moments on a white page. Radius collapses to **2px** for interactive controls and **0** for cards, panes, inputs, and chips — no pills anywhere. Shadows are removed; depth comes from hairlines and whitespace.

**Colour exceptions:** exploit red is also allowed for failure/error states that have no evidence meaning — the "run stopped" alert, the step rail's error state, the patch-failed message, and the header status dot when the worker is offline or Docker is off. The status dot is: solid ink = ready, solid exploit red = offline/not provable, hollow ring = still connecting. Nothing else gets colour.

### Typography

- **Display + UI body:** Geist (`next/font/google`, self-hosted) — display weight 500, tracking `-0.04em` to `-0.05em`, line-height ~1.0; body 15px / 1.6.
- **Mono:** IBM Plex Mono (kept) for code, step numbers, eyebrows, status line, routes, meta.
- **Scale:** hero `clamp(2.4rem, 5.6vw, 4.25rem)`; section `h2` ~1.25rem/600; mono eyebrow 11px uppercase tracking `.08em`; body 15px; small 13px; code 12.5px.
- Section headers follow a numbered pattern **only where every section is always present**: the entry screen is `01 — Run a proof` and `02 — Saved runs`. On the run view, sections are conditional (proof, report and findings appear at different times), so content sections use unnumbered mono eyebrows (`Proof`, `Proposed proof`, `Report`, `Findings`) and the step rail alone carries the `01–07` sequence. No numbering is computed at runtime.

### Layout

- Max width ~1200px, generous vertical rhythm; sections separated by 1px hairlines rather than card borders.
- Two-column grid preserved: main content + 320px sticky aside (trace panel), now hairline-framed.
- Forms are underlined rows, not cards.

### Motion vocabulary

All durations 150–250ms, `cubic-bezier(0.2, 0, 0, 1)`; everything collapses to instant under `prefers-reduced-motion` (existing global rule).

1. **Typewriter headline** — entry hero types once on mount, caret blinking; skipped when reduced motion or on repeat views. Used in exactly one place.
2. **Reveal** — sections/cards fade + translate up 8px on entering viewport via `IntersectionObserver`; stagger children by ~40ms.
3. **Hairline draw** — section rules scale in from the left.
4. **Step rail** — 2px bars; done bars are ink; running bar is an indeterminate ink sweep; mono step numbers (`01`–`07`) with `tabular-nums`.
5. **Proof sweep** — before/after panes enter with a short stagger; the marker highlight in the "before" pane sweeps in via animated background size; absent in "after".
6. Optional: run-meta numbers (files, candidates) count up once.

No animation library. Hooks/components live under `src/components/motion/` (e.g. `reveal.tsx`, `typewriter.tsx`).

## Surface-by-surface

| Surface | Change |
|---|---|
| **Header** (`page.tsx`) | Wordmark with small square mark; worker/sandbox status as a mono line with square status dot; hairline bottom rule. |
| **Entry hero** | Mono eyebrow (`01 — Run a proof`); huge Geist headline with typewriter; muted lede; hairline below. |
| **RunForm** | No card. Underline tabs; URL input as a large mono field with a 1px ink bottom border; "Try:" links; black square CTA (`↗`); helper text as mono caption. Paste tab: hairline-bordered square textarea. |
| **Gallery** | Numbered section `02 — Saved runs`; rows divided by hairlines (no outer card); hover fill `#f6f6f7`; mono repo names; outcome in semantic colour. |
| **Run header** | Mono kicker + mono repo `h1`; underlined "New run"; hairline. |
| **StepRail** | 7 columns, mono `01`–`07` + labels; 2px bars; done/running/error states as above; skipped/error notes in small text. |
| **ProofBench** | Section spans the **main column** edge to edge with hairline top/bottom (no break-out past the aside; page grid and sticky trace panel unchanged); mono eyebrow + Geist title; before/after split by a 1px vertical hairline; square dark code panes; marker sweep; diff in mono with semantic add/del colours; verdict copy unchanged. |
| **Report** | Mono eyebrow `Report`; summary as Geist lead; three-column `dl` separated by hairlines; square outline download button. |
| **ProposedProof** | Dashed hairline frame, square ink panes. |
| **Findings** | Numbered section; hairline-separated rows; mono routes; 10-tick score as square ticks; proven row tinted `exploit-soft` with an exploit left rule. |
| **TracePanel** | Hairline-framed sticky aside; mono heading; square model tags; hairline rows; live indicator pulse. |
| **TagLinks** | Square 1px hairline chips, mono 11px. |
| **`ui/` primitives** | Button (2px radius, ink primary / hairline outline), Tabs (underline), Input/Textarea (bottom-rule / hairline), Badge, Tooltip (square, ink surface), ScrollArea, Separator — restyled to the tokens so nothing looks leftover. |

## Constraints

- Next.js 16.5.1 with breaking changes vs. training data — consult `frontend/node_modules/next/dist/docs/` before writing code that touches framework APIs.
- Tailwind v4 CSS-first tokens in `src/app/globals.css`; `bun` only (`bun install/dev/build/lint`), never npm.
- Existing shadcn/base-ui primitives in `src/components/ui/` stay; restyle them rather than replacing them.
- Keep `aria-*` labels, `role="alert"`, `aria-live`, focus-visible styles (route indigo ring), keyboard access, and responsive breakpoints.
- Working tree already has uncommitted changes from other work — do not revert or commit anything outside this redesign.

## Builder calls (settled here)

- Body font: Geist for both display and body (with Plex Mono for mono) — fewer families, more cohesive than adding Inter.
- Exact easing/duration values and stagger timings: at builder's discretion within the stated range.
- Count-up on run-meta numbers: nice-to-have; skip if it complicates state updates.
- Motion primitives file layout: `src/components/motion/`.
- Section numbering labels are the only new copy.

## Verification

- `bun run build` and `bun run lint` pass.
- App renders correctly at entry, mid-run, and finished states at mobile and desktop widths, verified against the **local worker** (already running on `:8000`, sandbox enabled) and the **saved gallery runs** via `bun run dev` — entry screen, a replayed gallery run (proof bench + report + findings), and a fresh live run. No test fixtures and no changes to `useRun.ts`.
- With `prefers-reduced-motion: reduce`, all content appears immediately and nothing animates.
- Keyboard focus is visible on every interactive element; contrast meets WCAG AA for text.
