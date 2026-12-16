# Swiss Instrument Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle the whole proofpatch frontend as "Swiss Instrument" — white, monochrome, hairline-ruled, Geist display type, colour only in the evidence — with a small, reduced-motion-safe motion vocabulary.

**Architecture:** All visual decisions live in Tailwind v4 tokens in `src/app/globals.css` plus per-component class changes; nothing in `src/lib/` changes. Two tiny client primitives (`Reveal`, `Typewriter`) under `src/components/motion/` add scroll-reveal and the one-time hero typewriter; everything else is CSS. Fonts switch to self-hosted Geist + IBM Plex Mono via `next/font/google`.

**Tech Stack:** Next.js 16.5.1 (App Router, Turbopack), React 19.3, Tailwind CSS v4 (CSS-first `@theme`), `@base-ui/react` + shadcn primitives, `@hugeicons/react`, bun.

**Spec:** `docs/superpowers/specs/2026-12-16-swiss-instrument-redesign-design.md` (visual reference: `docs/superpowers/specs/2026-12-16-swiss-instrument-mockup.html`, direction C card).

## Global Constraints

- Scope is `frontend/` only. Do not touch `src/lib/api.ts`, `src/lib/useRun.ts`, backend, or run semantics.
- `bun` only (`bun run build`, `bun run lint`, `bun run dev`); never npm.
- No new dependencies, no animation library, no dark mode, no gradients/glows/glass/pills.
- Radius: 2px on interactive controls, 0 on cards/panes/inputs/chips. No shadows.
- Colour only for exploit `#c0262d`, fixed `#1e7a4c`, route `#3949ab`, and the spec's error exception (run-stopped alert, step error, patch-failed text, status dot when offline/not provable). Status dot: solid ink = ready, solid exploit = offline/not provable, hollow ring = connecting.
- Code panes stay dark: background `--code` `#101114`, text `#f1f2f4`, 12.5px mono minimum.
- All motion 150–250ms, `cubic-bezier(0.2, 0, 0, 1)`, disabled under `prefers-reduced-motion: reduce`. Content must be visible in SSR HTML; motion is armed only after mount.
- Section labels: entry `01 — Run a proof`, `02 — Saved runs`; run view uses unnumbered eyebrows (`Proof`, `Proposed proof`, `Report`, `Findings`); step rail carries `01–07`.
- Keep all existing copy, `aria-*`, `role="alert"`, `aria-live`, keyboard access and responsive behaviour.
- **Do not commit or revert anything** — the working tree has unrelated in-progress changes and the user has not asked for commits. Leave all edits uncommitted.
- There is no frontend test runner and adding one is out of scope. Each task's verification is `bun run build` + `bun run lint` plus the stated browser check (`bun run dev` on `http://localhost:3000`; the worker is already running on `:8000` with sandbox enabled and saved gallery runs exist).

## Review Focus

- **Content never stuck hidden:** if JS fails, the observer never fires, or reduced motion is on, `Reveal`/`Typewriter` content must render immediately — SSR HTML is fully visible and hiding is armed only in an effect.
- **Long unbroken strings:** URLs, markers and stack traces inside square code panes and mono inputs must wrap or scroll, never overflow the main column.
- **Mobile widths:** hero clamp headline, 7-step rail (wraps to rows), mono status line, and stacked before/after panes must not overlap or clip.
- **Conditional run states:** reason-only (`ProposedProof`, no `ProofBench`), unproven finish, CLI run with raw report, and the error alert must show no orphan labels or empty bordered sections.
- **Focus visibility:** restyled underline tabs, bottom-rule input, square buttons and gallery rows keep a visible route-indigo `focus-visible` ring.

---

### Task 1: Tokens, fonts, base CSS

**Files:**
- Modify: `frontend/src/app/globals.css`
- Modify: `frontend/src/app/layout.tsx`

**Interfaces:**
- Produces: CSS tokens `--background #ffffff`, `--foreground #101114`, `--muted-foreground #6b6f78`, `--border #e3e4e8`, `--muted`/`--secondary`/`--accent` `#f6f6f7`, `--input #c6cdd8`, `--code #101114`, `--radius 0.125rem`; font vars `--font-geist`, `--font-plex-mono` mapped to `--font-sans`, `--font-heading`, `--font-mono`; keyframes `type-blink`, `mark-sweep`, `step-sweep`, `pulse-dot`; reveal CSS `[data-reveal][data-armed]:not([data-shown])`; typewriter CSS `.tw-word` / `.tw-caret`.

- [ ] **Step 1: Swap the body font in `layout.tsx`.** Import `Geist, IBM_Plex_Mono` from `next/font/google`; `const geist = Geist({ variable: "--font-geist", subsets: ["latin"] })`; keep `plexMono` as `--font-plex-mono`; html className uses `${geist.variable} ${plexMono.variable} h-full antialiased`.
- [ ] **Step 2: Update `globals.css` tokens and theme.** In `@theme inline` point `--font-sans` and `--font-heading` at `var(--font-geist)`. In `:root` set the values listed in Interfaces (keep semantic exploit/fixed/route and their soft variants unchanged; keep `--ring: #3949ab`). Update the header comment to describe the Swiss Instrument system (white, monochrome, colour only in evidence, dark code panes as the deliberate dark moment).
- [ ] **Step 3: Base rules and motion CSS.** Remove the Plex-specific `font-feature-settings: "ss02"`; add `::selection { background: var(--foreground); color: var(--background); }`. Add the four keyframes: `type-blink` (50% opacity 0), `mark-sweep` (background-size 0% → 100% 100%), `step-sweep` (translateX -100% → 250%), `pulse-dot` (opacity 1 → .35). Add the reveal rules: armed-but-not-shown fade is `opacity: 0; transform: translateY(8px)`, armed-but-not-shown draw (`[data-reveal="draw"]`) is `transform: scaleX(0)` with `transform-origin: left`; transition `opacity .22s, transform .22s cubic-bezier(.2,0,0,1)` with `transition-delay: var(--reveal-delay, 0ms)`. Add `.tw-word` (inline-block; when `[data-typing="true"]` on the parent: opacity 0, `animation: tw-in 1ms linear forwards`, `animation-delay: calc(var(--i) * 45ms + 120ms)`) with `@keyframes tw-in { to { opacity: 1 } }`, and `.tw-caret` (inline-block width 0.08em, height 0.82em, background currentColor, `animation: type-blink 1.1s steps(1) infinite`). Keep the existing `prefers-reduced-motion` block; inside it also set `.tw-word { opacity: 1 !important; animation: none !important }` and `.tw-caret { animation: none }`.
- [ ] **Step 4: Verify.** Run `bun run build` and `bun run lint` — both pass. Start `bun run dev` and load `http://localhost:3000`: the page renders in Geist on white with square corners; no console errors.
- [ ] **Step 5: Do not commit** (see Global Constraints).

### Task 2: UI primitives

**Files:**
- Modify: `frontend/src/components/ui/button.tsx`, `tabs.tsx`, `input.tsx`, `textarea.tsx`, `badge.tsx`, `tooltip.tsx`, `scroll-area.tsx`

**Interfaces:**
- Consumes: Task 1 tokens.
- Produces: same exported component names/props; `TabsList` default variant now renders the underline style (no callers need `variant="line"`).

- [ ] **Step 1: Button.** `rounded-[2px]` everywhere (replace `rounded-lg` and the `rounded-[min(...)]` size overrides); default variant `bg-primary text-primary-foreground hover:bg-primary/85`; outline `border-border bg-background hover:bg-muted`; `lg` becomes `h-11 gap-2 px-5 text-sm font-medium`; keep focus ring in `ring-ring/50`.
- [ ] **Step 2: Tabs.** Make the default list the underline pattern: `h-auto gap-6 rounded-none border-b border-border bg-transparent p-0`; trigger `h-auto rounded-none px-0 pb-2.5 text-[13px] text-muted-foreground data-active:text-foreground`, ink underline via the existing `after:` pseudo-element (`after:bg-foreground after:h-[1.5px]`). Keep the `line` variant working.
- [ ] **Step 3: Input / Textarea.** Input: `h-12 rounded-none border-0 border-b border-input bg-transparent px-0.5 focus-visible:border-foreground focus-visible:ring-0`. Textarea: `rounded-none border border-input bg-transparent focus-visible:border-foreground focus-visible:ring-0`. Keep `aria-invalid` styling.
- [ ] **Step 4: Badge, Tooltip, ScrollArea.** Badge `rounded-[2px]`; tooltip popup and arrow `rounded-[2px]`; scrollbar thumb `rounded-none`.
- [ ] **Step 5: Verify.** `bun run build` and `bun run lint` pass; entry page tabs render as underlined text with a bottom hairline and the URL field has only a bottom rule.
- [ ] **Step 6: Do not commit.**

### Task 3: Motion primitives and section label

**Files:**
- Create: `frontend/src/components/motion/reveal.tsx`
- Create: `frontend/src/components/motion/typewriter.tsx`
- Create: `frontend/src/components/section-label.tsx`

**Interfaces:**
- Consumes: Task 1 CSS.
- Produces:
  - `Reveal({ children, className, delay = 0, variant = "fade", as = "div" }: { children?: React.ReactNode; className?: string; delay?: number; variant?: "fade" | "draw"; as?: "div" | "section" | "li" | "p" })` — client component.
  - `Typewriter({ text, className }: { text: string; className?: string })` — client component.
  - `SectionLabel({ index, children, className }: { index?: string; children: React.ReactNode; className?: string })` — server component.

- [ ] **Step 1: Write `Reveal`.** `"use client"`. Renders the `as` tag with `className`, `data-reveal={variant}`, `style={{ "--reveal-delay": `${delay}ms` }}`. In `useEffect`: if `matchMedia("(prefers-reduced-motion: reduce)").matches` or `typeof IntersectionObserver === "undefined"`, set `data-shown="true"` on the node immediately; otherwise set `data-armed="true"`, observe the node, and on first intersection set `data-shown="true"` and unobserve. Server HTML must carry no `data-armed` so content is visible without JS.
- [ ] **Step 2: Write `Typewriter`.** `"use client"`. Renders `<span className={className}>` containing `text` split on spaces: each word is `<span className="tw-word" style={{ "--i": i }}>{word}</span>` followed by a space (outside the span so line breaks still work), then `<span className="tw-caret" aria-hidden="true" />`. In `useEffect`, if reduced motion is off, set `data-typing="true"` on the root span. Full text is always in the DOM for SSR and screen readers.
- [ ] **Step 3: Write `SectionLabel`.** Renders `<p className={cn("font-mono text-[11px] uppercase tracking-[0.08em] text-muted-foreground", className)}>` with `{index && <span className="tabular-nums">{index} — </span>}{children}`.
- [ ] **Step 4: Verify.** `bun run build` and `bun run lint` pass. In dev, confirm the rendered HTML of any page contains no `data-armed` attribute (view-source), and that with OS reduced motion enabled nothing hides.
- [ ] **Step 5: Do not commit.**

### Task 4: Header and entry hero

**Files:**
- Modify: `frontend/src/app/page.tsx`

**Interfaces:**
- Consumes: `Reveal`, `Typewriter`, `SectionLabel` from Task 3.
- Produces: header status mapping used by later tasks' visual checks.

- [ ] **Step 1: Header.** `<header>` becomes `flex items-center justify-between gap-4 border-b border-border py-4`. Wordmark button: `inline-flex items-center gap-2 font-heading text-[17px] font-semibold tracking-[-0.02em]` containing a `<span aria-hidden className="inline-block size-2.5 bg-foreground" />` then `proofpatch`. Status line: `flex items-center gap-2 text-right font-mono text-[11.5px] text-muted-foreground`, keep `aria-live="polite"` and the existing text strings; prepend a `<span aria-hidden className="inline-block size-1.5 shrink-0" />` whose classes are: `border border-muted-foreground` while `health === null && !workerDown` (hollow), `bg-exploit` when `workerDown` or (`health.public && !health.sandbox`), otherwise `bg-foreground`.
- [ ] **Step 2: Entry hero.** Replace the current hero block with a `<section>` containing: `<SectionLabel index="01">Run a proof</SectionLabel>`; `<h1 className="mt-4 font-heading text-balance text-[clamp(2.4rem,5.6vw,4.25rem)] font-medium leading-[1.0] tracking-[-0.045em]"><Typewriter text="Find a flaw, prove it, fix it, and prove the fix." /></h1>`; the existing lede paragraph as `mt-5 max-w-[56ch] text-[15.5px] leading-relaxed text-muted-foreground`; and `<Reveal variant="draw" className="mt-10 h-px w-full bg-border" />` (empty children allowed — type `children` as optional).
- [ ] **Step 3: Wrap page sections.** Wrap the run form and gallery in `<Reveal>` (staggered `delay={60}` / `delay={120}`) — they are client-rendered content, so hiding is armed after mount only. Update the outer container to `max-w-[1200px]`.
- [ ] **Step 4: Verify.** `bun run build`, `bun run lint`. In dev at 1280px and 390px widths: eyebrow shows `01 — RUN A PROOF`, headline types in once and wraps without overflow, hairline draws in, status dot matches worker state, no overlap on mobile.
- [ ] **Step 5: Do not commit.**

### Task 5: RunForm

**Files:**
- Modify: `frontend/src/components/run-form.tsx`

**Interfaces:**
- Consumes: Task 2 primitives, `SectionLabel`.

- [ ] **Step 1: Remove the card.** The `<form>` loses `rounded-lg border bg-card p-4 sm:p-5` — plain block; tabs use the default underline style with a `w-full` list (full-width bottom hairline).
- [ ] **Step 2: Fields.** Repo input: `h-14 px-0.5 font-mono text-[15px]` (Task 2 input supplies the bottom rule; keep `autoComplete="off"`, `spellCheck={false}`). Try links: `font-mono text-[12px] underline decoration-border underline-offset-4 hover:text-foreground hover:decoration-foreground`. Paste textarea: keep `min-h-40 font-mono text-[13px]`. Helper/caption text: `font-mono text-[11.5px] leading-relaxed text-muted-foreground`. Error stays `text-sm text-exploit` with `role="alert"`.
- [ ] **Step 3: CTA row.** Keep the existing submit logic and labels; Button `size="lg"` with a trailing `<span aria-hidden className="ml-1 font-normal">↗</span>`. Layout `mt-5 flex flex-col gap-3 border-t border-border pt-4 sm:flex-row sm:items-center sm:justify-between`.
- [ ] **Step 4: Verify.** `bun run build`, `bun run lint`. In dev: tab switching shows the ink underline moving; the URL field is a single underlined mono row; submit button is a black 2px-radius rectangle; both tabs fit at 390px; keyboard focus ring visible on tabs, input, links and button.
- [ ] **Step 5: Do not commit.**

### Task 6: Gallery

**Files:**
- Modify: `frontend/src/components/gallery.tsx`

**Interfaces:**
- Consumes: `SectionLabel`.
- Produces: `RunList` gains `index?: string` prop; the featured list is rendered with `index="02"` and label `Saved runs` (its note stays as the muted sub-line); the local list is rendered without an index.

- [ ] **Step 1: Section header.** Replace the `<h2>` with `<SectionLabel index={index}>{title}</SectionLabel>` followed by an `<h2 className="sr-only">{title}</h2>` for structure, then the note as `mt-1.5 max-w-[60ch] text-sm text-muted-foreground`.
- [ ] **Step 2: Rows.** `<ul className="mt-4 divide-y divide-border border-y border-border">`; row button `grid w-full gap-x-4 gap-y-0.5 px-3 py-3.5 text-left transition-colors hover:bg-muted focus-visible:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring`. Repo name stays mono `text-[13px]`; description `text-sm text-muted-foreground`; outcome text keeps its semantic colours from `outcome()`.
- [ ] **Step 3: Verify.** `bun run build`, `bun run lint`. In dev the saved-runs section reads `02 — SAVED RUNS`, rows are hairline-separated with hover fill, clicking opens the run, focus ring visible when tabbing.
- [ ] **Step 4: Do not commit.**

### Task 7: Run header and StepRail

**Files:**
- Modify: `frontend/src/app/page.tsx` (run header block)
- Modify: `frontend/src/components/step-rail.tsx`

**Interfaces:**
- Consumes: Task 1 CSS (`step-sweep`, `pulse-dot`).

- [ ] **Step 1: Run header.** Kicker: `font-mono text-[11.5px] text-muted-foreground` (existing text). Repo `h1`: `truncate font-mono text-[20px] font-medium tracking-[-0.02em]`. `New run` button: `font-mono text-[12px] underline decoration-border underline-offset-4 hover:decoration-foreground`. Wrap in `border-b border-border pb-4`.
- [ ] **Step 2: StepRail.** Grid stays `grid-cols-2 sm:grid-cols-4 lg:grid-cols-7`. Bar becomes `mb-2 h-0.5 rounded-none bg-border`; done → `bg-foreground`; error → `bg-exploit`; running → `bg-foreground/15` plus a `<span aria-hidden className="absolute inset-y-0 left-0 w-1/3 bg-foreground motion-safe:animate-[step-sweep_1.4s_ease-in-out_infinite]" />` inside a `relative overflow-hidden` bar. Replace the check/skip/error icons with a mono index `String(i + 1).padStart(2, "0")` (`font-mono text-[11px] tabular-nums text-muted-foreground`) followed by the label (`text-[12px] leading-snug`, pending muted, done/error foreground). Accessibility: give the `<li>` an `aria-label` describing state (`done`, `running`, `skipped`, `failed`) or keep an `sr-only` status word; keep `aria-current="step"` and the skipped/error notes (`text-[11px]`, error note `text-exploit`).
- [ ] **Step 3: Verify.** `bun run build`, `bun run lint`. Open a saved gallery run in dev: rail shows `01`–`07` with ink bars for done steps; trigger a live run to see the sweep on the running step; at 390px the rail wraps cleanly; screen-reader status text present.
- [ ] **Step 4: Do not commit.**

### Task 8: ProofBench

**Files:**
- Modify: `frontend/src/components/proof-bench.tsx`
- Modify: `frontend/src/app/globals.css` (add `.mark-sweep`)

**Interfaces:**
- Consumes: `SectionLabel`; Task 1 `mark-sweep` keyframe.

- [ ] **Step 1: Section shell.** `<section aria-labelledby="proof-title">` becomes `border-y border-border py-6` (no card, no radius, no shadow). Header: `<SectionLabel>Proof</SectionLabel>` above the `h2`; `h2` → `mt-2 font-heading text-2xl font-semibold tracking-[-0.03em]`; the where/via line and `TagLinks` keep their content.
- [ ] **Step 2: Before/after split.** Replace `grid gap-px bg-border` with `mt-5 grid md:grid-cols-2 md:divide-x md:divide-border`; each column `py-4 md:px-5 md:first:pl-0 md:last:pr-0` (stacked on mobile with `border-b border-border` before the second column). `Pane` becomes `rounded-none bg-code px-3.5 py-3 font-mono text-[12.5px] leading-relaxed text-[#f1f2f4]` (wrapping behaviour unchanged: `whitespace-pre-wrap break-words`). Labels: `text-[13px] font-medium` in `text-exploit` / `text-fixed` / muted, prefixed with an `✕` / `✓` glyph.
- [ ] **Step 3: Marker sweep.** In `Response`, the exploit-tone `<mark>` gets class `mark-sweep` (fixed tone stays a solid `bg-fixed` mark). Add `.mark-sweep { background-image: linear-gradient(90deg, var(--exploit), var(--exploit)); background-repeat: no-repeat; background-size: 0% 100%; animation: mark-sweep .42s cubic-bezier(.2,0,0,1) .22s forwards; }` to `globals.css`; under reduced motion it must end at `background-size: 100% 100%` (add an explicit rule in the reduced-motion block).
- [ ] **Step 4: Diff.** `Diff` becomes `border-t border-border bg-transparent` (no rounded/border box), rows keep semantic add/del colours and muted hunk headers; the fix explanation stays `text-sm`.
- [ ] **Step 5: Verify.** `bun run build`, `bun run lint`. Open a saved gallery run in dev: proof section has hairline top/bottom, two dark square panes split by a vertical hairline, red marker sweeps in on the before pane and is absent after; long response text wraps; at 390px panes stack with a horizontal hairline; reduced-motion CSS ends the mark at full width.
- [ ] **Step 6: Do not commit.**

### Task 9: Report, ProposedProof, Findings

**Files:**
- Modify: `frontend/src/components/report.tsx`
- Modify: `frontend/src/components/findings.tsx`

**Interfaces:**
- Consumes: `SectionLabel`.

- [ ] **Step 1: Report.** `<section>` becomes `border-t border-border pt-6` (drop `rounded-lg border bg-card p-5`). Header: `<SectionLabel>Report</SectionLabel>`; `h2` `mt-2 font-heading text-xl font-semibold tracking-[-0.03em]`; summary `mt-2 font-heading text-[1.35rem] leading-snug tracking-[-0.02em]`; download Button stays `variant="outline"`. The `dl` becomes `mt-5 grid gap-6 border-t border-border pt-5 md:grid-cols-3 md:divide-x md:divide-border` with each cell `md:px-5 md:first:pl-0 md:last:pr-0`; `dt` `font-mono text-[11px] uppercase tracking-[0.08em] text-muted-foreground`, `dd` `mt-1.5 text-sm leading-relaxed`. Provenance line stays `text-xs text-muted-foreground`.
- [ ] **Step 2: ProposedProof.** Section becomes `border-y border-dashed border-border py-6`; add `<SectionLabel>Proposed proof</SectionLabel>`; `h2` `mt-2 font-heading text-xl font-semibold tracking-[-0.03em]`; step panes `rounded-none bg-code text-[#f1f2f4]`.
- [ ] **Step 3: Findings.** Section: `<SectionLabel>Findings</SectionLabel>` + `h2` `mt-2 font-heading text-xl font-semibold tracking-[-0.03em]`; list `mt-4 divide-y divide-border border-y border-border`; rows `grid gap-x-4 gap-y-1.5 px-1 py-3.5 sm:grid-cols-[1fr_auto]`; proven row gets `border-l-2 border-exploit bg-exploit-soft/60 pl-3`; route stays mono `text-[13px]`; the 10 score ticks become `rounded-none`; status colours unchanged.
- [ ] **Step 4: Verify.** `bun run build`, `bun run lint`. In dev on a saved gallery run: Report, Findings render as hairline sections with mono eyebrows and no cards; a reason-only paste run shows `PROPOSED PROOF` with dashed hairlines and no ProofBench; an unproven finish shows no orphan labels; 390px width has no overflow.
- [ ] **Step 5: Do not commit.**

### Task 10: TracePanel and TagLinks

**Files:**
- Modify: `frontend/src/components/trace-panel.tsx`
- Modify: `frontend/src/components/tag-links.tsx`

**Interfaces:**
- Consumes: Task 1 tokens/keyframes.

- [ ] **Step 1: TracePanel.** Section becomes `flex max-h-[calc(100vh-6rem)] flex-col border border-border bg-card`; header `border-b border-border px-4 py-3`; `h2` `font-mono text-[11px] uppercase tracking-[0.08em] text-muted-foreground`; model chips `rounded-[2px] bg-route-soft px-1.5 py-0.5 font-mono text-[11px] text-route`; list rows `divide-y divide-border`, row `px-2 py-2`, error row keeps `bg-exploit-soft`; while `live`, prepend a `<span aria-hidden className="inline-block size-1.5 bg-route motion-safe:animate-[pulse-dot_1.2s_ease-in-out_infinite]" />` next to the heading.
- [ ] **Step 2: TagLinks.** Chip links become `rounded-[2px] border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] hover:border-foreground/50`.
- [ ] **Step 3: Verify.** `bun run build`, `bun run lint`. In dev: aside is a hairline-framed sticky panel with mono heading and square route chips; during a live run the heading dot pulses and rows append; tag chips on proof/findings are square mono chips with working tooltips.
- [ ] **Step 4: Do not commit.**

### Task 11: Whole-surface verification

**Files:** none (verification only; fix regressions in the owning file if found).

- [ ] **Step 1: Static checks.** `bun run build` and `bun run lint` both pass with no warnings introduced by this work.
- [ ] **Step 2: Desktop pass (1280px).** Entry screen: header, `01 — RUN A PROOF` hero with typewriter, underlined form, `02 — SAVED RUNS` gallery. Open a saved gallery run: run header, step rail, ProofBench, Report, Findings, TracePanel. Screenshot each; compare against the direction C card in the mockup for typography, hairlines, square corners, colour discipline.
- [ ] **Step 3: Mobile pass (390px).** Same screens; check hero wrapping, rail rows, stacked proof panes, report columns, no horizontal scrollbar.
- [ ] **Step 4: Conditional states.** Trigger a reason-only paste run (shows `PROPOSED PROOF`, no ProofBench) and check the error alert styling is the only non-evidence red besides the status dot.
- [ ] **Step 5: Motion and focus.** Confirm `prefers-reduced-motion` CSS leaves all content visible with no animation; tab through the entry screen and a run view and confirm visible route-indigo focus rings on every control.
- [ ] **Step 6: Report results.** Summarize what was verified with evidence (build/lint output, screenshots); list anything not verified.
- [ ] **Step 7: Do not commit.**
