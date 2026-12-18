# Split Verdict UI Improvement Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the proofpatch frontend from the monochrome "Swiss Instrument" look to the "Split verdict" look from the user's Design canvas: Outfit/Instrument Sans/Geist Mono type, indigo primary, warm taupe neutrals, hairline ring elevation, square corners, uppercase tracked labels, and a before/after split as the page's signature card.

**This is an improvement, not a redesign:** every existing feature, state, data flow, `aria-*` attribute and responsive behaviour stays. Only the visual language, plus the home-page storytelling sections the canvas adds (hero example, coverage stats), change.

**Spec:** the Design canvas "ProofPatch — Split verdict" (claude.ai artifact `9WieBnVD2oLwHLDcJkAJ7j`, artboards Home / Run in progress / Proven and fixed) and the SakzPredict design system tokens it installs (light + dark).

## Decisions (from the canvas; stated here so they are reviewable)

- **Fonts:** keep the current Geist (display + body) and IBM Plex Mono (code/labels/figures) — the user asked to keep them. Only the canvas's palette, elevation, corner and label conventions are adopted.
- **Palette:** SakzPredict light and dark token values, mapped onto the existing token names so no data-layer changes are needed. `--exploit`/`--exploit-soft` map to the NO family; `--fixed`/`--fixed-soft` map to the YES family, with `--fixed` at `oklch(0.45 0.13 158)` on light for text contrast (per the canvas handoff note). `--route` follows `--primary`.
- **Elevation:** hairline rings instead of plain borders on cards (`0 0 0 1px` foreground at 5%/10%), one soft `--shadow-panel` behind the hero proof card. Square corners everywhere (`--radius: 0`).
- **Labels and buttons:** 12px (labels 10–11px) semibold uppercase, `letter-spacing: 0.1em`, mono where numeric. Primary button is indigo; segmented tab fill is ink (as in the canvas).
- **Dark mode stays.** The toggle and pre-paint script are kept; the `.dark` block gets the SakzPredict dark surfaces. The status line and theme toggle stay in the header even though the canvas omits them — they are features, not styling.
- **Code panes go light.** Request/response text sits on the card (mono, tinted headers `--no-surface`/`--yes-surface`), matching the canvas; the old dark `--code` panes remain only where a run's raw log/markdown is shown (build log, CLI report).
- **Hero:** static headline "Same attack. Different ending." with the mono eyebrow, replacing the typewriter (component file stays, unused by the hero; remove the import so lint passes).
- **Home gains two storytelling sections from the canvas:** the static before/after + patch example from the real vuln-express run, and a coverage stats grid that replaces the old supported-stacks list (same data, new form).
- **Header nav anchors** (`Run a proof`, `Saved runs`, `Coverage`) as in the canvas.
- **The logo mark stays as is** (same split-square concept as the canvas's square-with-slash); brand assets (`lib/brand.ts`, og images, PDF) are out of scope.

## Global Constraints

- Scope is `frontend/` only, plus this plan and a BUILD_LOG line. No `src/lib/api.ts`, `src/lib/useRun.ts`, `src/lib/format.ts`, backend or worker changes.
- `bun` only (`bun run build`, `bun run lint`, `bun run dev`); never npm.
- No new dependencies; no animation library.
- Keep all existing copy except where the canvas explicitly replaces it (hero headline/subtitle/eyebrow, saved-runs note, coverage copy, CTA labels already match).
- Keep every `aria-*`, `role`, keyboard behaviour, focus ring, and the reduced-motion rules; every animation used (scan, shimmer, sweep, pulse) must be disabled under `prefers-reduced-motion: reduce`.
- Contrast: body text ≥ 4.5:1 including 11px grey labels; the fixed-green on light is `oklch(0.45 0.13 158)`, not the surface green.
- Verification per task: `bun run build` + `bun run lint`, then a browser check with `bun run dev`.

---

### Task 1: Tokens, fonts, elevation

**Files:**
- Modify: `frontend/src/app/globals.css`
- Modify: `frontend/src/app/layout.tsx`

- [ ] Swap fonts in `layout.tsx` to `Outfit`, `Instrument_Sans`, `Geist_Mono` from `next/font/google`, variables `--font-outfit`, `--font-instrument`, `--font-geist-mono`.
- [ ] In `globals.css`: map `@theme inline` `--font-sans: var(--font-instrument)`, `--font-heading: var(--font-outfit)`, `--font-mono: var(--font-geist-mono)`; set `--radius: 0`.
- [ ] Replace `:root` and `.dark` colour values with the SakzPredict set (background, foreground, primary, primary-foreground, secondary, muted, muted-foreground, accent, card, popover, border, input, ring, destructive), keeping the existing token names; add `--yes`, `--yes-foreground`, `--yes-surface`, `--no`, `--no-surface`; re-point `--exploit`/`--exploit-soft`/`--fixed`/`--fixed-soft`/`--route`/`--route-soft` at the new families (dark mode: brightened yes/no, `color-mix` surfaces, no Solana brand colours).
- [ ] Add elevation utilities in `@theme`: `--shadow-card` (ring 5%), `--shadow-popover` (ring 10%), `--shadow-panel` (`0 20px 80px -50px rgba(0,0,0,0.35)`).
- [ ] Add the `.grid-bg` fine-grid hero background (24px grid, radial mask, both `-webkit-` and standard), from the canvas `.pp-fine`.
- [ ] `::selection` → primary/primary-foreground; keep the motion keyframes and reduced-motion block; add `scan` and `shimmer` keyframes (guarded) for the run screen.
- [ ] Verify: build + lint pass; page renders in Instrument Sans with indigo links/selection.

### Task 2: UI primitives

**Files:**
- Modify: `frontend/src/components/ui/button.tsx`, `tabs.tsx`, `badge.tsx`, `input.tsx`, `textarea.tsx`, `tooltip.tsx`, `scroll-area.tsx`

- [ ] Button: square, uppercase 12px semibold `tracking-[0.1em]`, default `bg-primary text-primary-foreground hover:bg-primary/80`, outline `border-border bg-transparent hover:bg-muted`, `lg` = `h-11 px-8`.
- [ ] Badge: square text badge — 10px semibold uppercase tracked, no background; variants default (foreground), secondary (muted-foreground), destructive (destructive), plus new `yes`/`no` variants; `chip` mode with muted background.
- [ ] Tabs: segmented control — list gets `shadow-popover` ring, triggers `h-9 px-4` uppercase 12px, active = `bg-foreground text-background`, inactive = muted-foreground; drop the underline pseudo-element (only RunForm uses Tabs).
- [ ] Input: bottom-rule only (`border-0 border-b border-input bg-transparent focus-visible:border-foreground`); Textarea: `bg-muted` with popover ring, square.
- [ ] Tooltip/ScrollArea: square corners.
- [ ] Verify: build + lint pass.

### Task 3: Home — hero, example, form, saved runs, coverage

**Files:**
- Modify: `frontend/src/components/home.tsx`, `run-form.tsx`, `gallery.tsx`
- Create: `frontend/src/components/example-proof.tsx`
- Modify or replace: `frontend/src/components/supported-stacks.tsx` (becomes the coverage grid)
- Delete: nothing (SectionLabel, Reveal, Typewriter files stay; only unused imports are removed)

- [ ] Header: nav anchors + status line + theme toggle in the canvas's arrangement.
- [ ] Hero: `.grid-bg` backdrop, mono eyebrow "No exploit, no finding. No failed re-attack, no fix.", Outfit-900 headline "Same attack. Different ending.", subtitle from the canvas.
- [ ] New `ExampleProof`: the split before/after card (SQLi on POST /login from the real vuln-express run: tinted headers, NO/YES badges, marker highlights) plus the patch snippet card with `+2 −2` counts — static content exactly as in the canvas, marked as from a real run.
- [ ] RunForm: "Run a proof" heading with segmented tabs beside it, card (`shadow-popover` + `shadow-panel`), underline URL input (mono 18px), example chips (ring-popover), paste textarea, note + indigo CTA row. CTA labels and notes already match the canvas.
- [ ] Gallery: "Saved runs" heading + note from the canvas; rows as a 4-column grid (repo mono / flaw / YES badge / arrow) with hover bg, inside a ring card.
- [ ] Coverage: 4-column stats grid with big mono figures — proven count and names (full support), coming-soon (map support), detected (no timeline), and the "auto" Nexus column; same SUPPORTED data source.
- [ ] Verify: build + lint pass; home shows hero, example, form, saved runs (worker gallery), coverage; no console errors.

### Task 4: Run and result views

**Files:**
- Modify: `frontend/src/components/home.tsx` (run header), `step-rail.tsx`, `proof-bench.tsx`, `findings.tsx`, `trace-panel.tsx`, `report.tsx`

- [ ] Run header: mono eyebrow (mode/stack line), big Outfit headline for the repo name, stats line (files / candidates / model calls in mono bold), `New run` outline button.
- [ ] StepRail: canvas form — 7 columns (auto-fit), 4px track (done=foreground, running=indigo scan sweep, error=destructive), `01 · done` mono status line, label with active weight; keep skip-note dedupe and error notes.
- [ ] ProofBench: split card with tinted panel headers + badges ("Attack works" NO / "Same attack fails" YES / "re-firing…" while patching), light mono panes, marker highlight on `--no-surface`/`--yes-surface`, patch card (explanation header, file + `+n −n` counts, diff rows on soft surfaces, normal-use footer chip).
- [ ] Findings: ring card, row grid (route bold mono + kind / score right / where / status uppercase), proven row tinted, keep guards/unresolved notes and the collapse toggle.
- [ ] TracePanel: ring card, "Nexus routing" header + copy, model chips as `color-mix(in oklch, var(--primary) 10%, transparent)` with primary text, rows task/mono model/latency; keep live scroll and error rows.
- [ ] Report: summary prose in Outfit, download buttons, 3-column definition grid, footer note — canvas arrangement; `ProposedProof` restyled to match (dashed ring card).
- [ ] Verify: build + lint pass; open a saved gallery run live and check run + finished states, and the reason-only proposed-proof state.

### Task 5: Log and wrap-up

- [ ] BUILD_LOG.md line for today describing the change and what it was tested on.
- [ ] Final pass: `bun run build`, `bun run lint`, browser check of home + one saved run in both light and dark themes, mobile width spot-check.
