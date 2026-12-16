# proofpatch Dark Theme Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a dark theme to the proofpatch frontend — a `.dark` token block over the Swiss Instrument design system, a no-flash inline script, and a small header toggle cycling system → light → dark → system.

**Architecture:** All colours are semantic CSS variables in `src/app/globals.css`, so a `.dark { … }` override block on `<html>` flips every surface. A tiny inline `<head>` script applies the stored theme before first paint; a new client component `ThemeToggle` owns the three-way mode, persistence (`localStorage["proofpatch-theme"]`), and OS/tab listeners.

**Tech Stack:** Next.js 16.5.1 (App Router, Turbopack), React 19.3, Tailwind CSS v4 (`@custom-variant dark (&:is(.dark *))` already defined), `@hugeicons/core-free-icons` (`Sun03Icon`, `Moon02Icon`, `ComputerIcon` verified present), bun.

**Spec:** `docs/superpowers/specs/2026-12-16-dark-theme-design.md`

**Worktree:** all paths below are relative to the worktree root `proofpatch/.claude/worktrees/dark-theme/`, branch `worktree-dark-theme`.

## Global Constraints

- `frontend/` only. No new dependencies, no changes to motion system or copy, no per-component `dark:` styling beyond the code-pane hairline, no theme for the mockup HTML.
- `bun` only (`bun install`, `bun run build`, `bun run lint`, `bun run dev`); never npm.
- Modes: `light`, `dark`, `system`; missing or invalid `localStorage["proofpatch-theme"]` = `system`; cycle order `system → light → dark → system`.
- Applied by toggling class `dark` on `document.documentElement`; `:root { color-scheme: light }`, `.dark { color-scheme: dark }`.
- Dark palette: `--background`/`--card`/`--popover` `#0d0e11`; `--foreground` `#f1f2f4`; `--primary` `#f1f2f4` / `--primary-foreground` `#0d0e11`; `--secondary`/`--muted`/`--accent` `#16181d` with foreground `#f1f2f4`; `--muted-foreground` `#9aa0ab`; `--border` `#24272d`; `--input` `#3a3f49`; `--ring` `#8b9bff`; `--destructive`/`--exploit` `#f2555c` / `--exploit-soft` `#2a1416`; `--fixed` `#3fbf85` / `--fixed-soft` `#0f2419`; `--route` `#8b9bff` / `--route-soft` `#171a2e`; `--code` `#171a20`.
- Toggle: 28px square (`size-7`), hairline `border-border`, 2px radius, hover `bg-muted`, route-indigo `focus-visible` ring; `aria-label="Theme: <mode>. Switch to <next>"` and matching `title`; server renders `system` and syncs after mount.
- Commits are fine here: this is an isolated worktree on branch `worktree-dark-theme`. Commit per task on that branch; never touch the main checkout.
- There is no frontend test runner; each task's gate is `bun run build` + `bun run lint` plus the stated browser check. The dev server for browser checks runs in the worktree on port **3001** (`bun run dev -- --port 3001`) because the main checkout already uses 3000; the worker is on `:8000` and saved gallery runs exist.

## Review Focus

- **No flash on reload in dark:** the inline script runs before first paint, is present in SSR HTML inside `<head>`, and `<html suppressHydrationWarning>` prevents a hydration warning when the class was added pre-hydration.
- **Bad storage values / storage throwing:** absent, corrupt (`"sepia"`), or throwing `localStorage` (private mode) falls back to `system` with no exception — in both the inline script and `ThemeToggle`.
- **Live changes:** in `system` mode an OS scheme change re-applies immediately; in forced `light`/`dark` an OS change is ignored; a `storage` event from another tab re-reads the mode.
- **Hydration mismatch:** server renders the `system` icon/label; the client syncs to the stored mode after mount with no React hydration error in the console.
- **Dark legibility / leftovers:** proof panes, marker highlight, diff add/del rows, exploit/fixed/route soft tints, tooltips, selection, scrollbars and focus rings are legible in dark, and no white surface (card, box, input) is left behind.

---

### Task 1: Dark tokens, pane hairlines, badge cleanup

**Files:**
- Modify: `frontend/src/app/globals.css`
- Modify: `frontend/src/components/proof-bench.tsx`
- Modify: `frontend/src/components/report.tsx`
- Modify: `frontend/src/app/page.tsx`
- Modify: `frontend/src/components/ui/badge.tsx`

**Interfaces:**
- Produces: `.dark { … }` token block in `globals.css` with the exact values in Global Constraints; `color-scheme` on `:root` and `.dark`; code panes carry `border border-transparent dark:border-border`.

- [ ] **Step 1: Add `color-scheme: light` to `:root` and the `.dark` block after `:root` in `globals.css`** with every token from Global Constraints (including `--card-foreground`/`--popover-foreground` `#f1f2f4`, `--secondary-foreground`/`--accent-foreground` `#f1f2f4`, `--destructive` `#f2555c`). Keep the existing `@custom-variant dark (&:is(.dark *));` line. Update the header comment to mention the dark palette.
- [ ] **Step 2: Pane hairlines.** In `proof-bench.tsx` `Pane` className, `report.tsx` `ProposedProof` step `<pre>`, and `page.tsx` the CLI report `<pre>`, add `border border-transparent dark:border-border` (keep `bg-code`, `text-[#f1f2f4]`, `rounded-none`).
- [ ] **Step 3: Badge cleanup.** Remove all `dark:` utility classes from `src/components/ui/badge.tsx` so the token block is the only dark styling in the primitives.
- [ ] **Step 4: Verify.** `bun run build` and `bun run lint` pass. In dev on port 3001, run `document.documentElement.classList.add("dark")` in the console on the entry screen and on a saved gallery run (`?run=20261215-153938-0844`): canvas, text, hairlines, buttons, tabs, gallery rows, proof panes (with hairline), diff rows, findings, trace panel and report are all dark and legible; removing the class restores light unchanged.
- [ ] **Step 5: Commit** on `worktree-dark-theme`: `git add -A frontend/src && git commit -m "Add dark palette tokens and pane hairlines"`.

### Task 2: No-flash script and hydration attribute

**Files:**
- Modify: `frontend/src/app/layout.tsx`

**Interfaces:**
- Consumes: Task 1 `.dark` class.
- Produces: `THEME_SCRIPT` string constant (or inline constant) and `<head>` script in root layout.

- [ ] **Step 1: Add `suppressHydrationWarning` to the `<html>` element** and a `<head>` containing `<script dangerouslySetInnerHTML={{ __html: THEME_SCRIPT }} />`.
- [ ] **Step 2: Write `THEME_SCRIPT`** as a tiny IIFE: inside `try { … } catch (e) {}`, read `localStorage.getItem("proofpatch-theme")`; if it is not `"light"` and not `"dark"`, treat as `"system"`; compute `dark = mode === "dark" || (mode === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches)`; if `dark`, `document.documentElement.classList.add("dark")`.
- [ ] **Step 3: Verify.** `bun run build` and `bun run lint` pass. `curl -s http://localhost:3001/ | grep -o 'proofpatch-theme'` finds the script in the SSR HTML; in the browser console set `localStorage.setItem("proofpatch-theme","dark")` and reload — the page is dark from first paint with no light flash and no hydration warning in the console; set `"sepia"` and reload — renders according to system, no error.
- [ ] **Step 4: Commit:** `git add frontend/src/app/layout.tsx && git commit -m "Apply stored theme before first paint"`.

### Task 3: ThemeToggle and header mount

**Files:**
- Create: `frontend/src/components/theme-toggle.tsx`
- Modify: `frontend/src/app/page.tsx`

**Interfaces:**
- Consumes: Task 1 `.dark` tokens; Task 2 storage key `"proofpatch-theme"`.
- Produces: `export function ThemeToggle(): React.JSX.Element` (client component, no props).

- [ ] **Step 1: Write `theme-toggle.tsx`.** `"use client"`. Types: `type ThemeMode = "light" | "dark" | "system"`; constants `STORAGE_KEY = "proofpatch-theme"`, `NEXT: Record<ThemeMode, ThemeMode> = { system: "light", light: "dark", dark: "system" }`, `LABEL: Record<ThemeMode, string> = { system: "System", light: "Light", dark: "Dark" }`, `ICON: Record<ThemeMode, typeof Sun03Icon> = { system: ComputerIcon, light: Sun03Icon, dark: Moon02Icon }`. Helper `readMode(): ThemeMode` that validates the stored string and returns `"system"` on anything else or on throw. Helper `apply(mode: ThemeMode)` that toggles `document.documentElement.classList.toggle("dark", resolvedDark)` using `window.matchMedia("(prefers-color-scheme: dark)").matches` for `system`. Component state `mode` starts as `"system"` (matches server render). `useEffect` on mount: `setMode(readMode())`. `useEffect` on `mode`: `apply(mode)`; if `mode === "system"`, subscribe to the media query `change` event calling `apply("system")` and unsubscribe on cleanup. A mount-time `window.addEventListener("storage", …)` re-reads the mode when `event.key === STORAGE_KEY`. Click handler: `const next = NEXT[mode]; localStorage.setItem(STORAGE_KEY, next); setMode(next);`. Render a `<button type="button">` with `size-7`, `grid place-items-center`, `rounded-[2px] border border-border`, `text-muted-foreground hover:bg-muted hover:text-foreground`, `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50`, `aria-label={`Theme: ${LABEL[mode]}. Switch to ${LABEL[NEXT[mode]]}`}`, `title` same string, containing `<HugeiconsIcon icon={ICON[mode]} size={15} aria-hidden />`.
- [ ] **Step 2: Mount in the header.** In `page.tsx`, wrap the status `<p>` and the toggle in a `<div className="flex items-center gap-3">` with `<ThemeToggle />` placed before the status paragraph; keep the status paragraph's `aria-live="polite"` and text unchanged.
- [ ] **Step 3: Verify.** `bun run build` and `bun run lint` pass. In dev on 3001: toggle cycles system → light → dark → system; icon and aria-label change each click; choice survives reload; dark persists with no flash; reloading with no stored key follows the OS scheme; in `system` mode changing OS scheme (or emulating via DevTools rendering) flips the page, and in forced `light`/`dark` it does not; a second tab toggling updates the first; keyboard focus shows the route-indigo ring; no hydration errors in console.
- [ ] **Step 4: Commit:** `git add frontend/src/components/theme-toggle.tsx frontend/src/app/page.tsx && git commit -m "Add header theme toggle (light/dark/system)"`.

### Task 4: Whole-surface verification

**Files:** none (verification only; fix regressions in the owning file if found).

- [ ] **Step 1: Static checks.** `bun run build` and `bun run lint` pass.
- [ ] **Step 2: Dark desktop pass (1280px) on port 3001.** Entry screen and saved run `?run=20261215-153938-0844`: check every surface listed in Review Focus; compare against the light theme for unchanged layout, motion and copy.
- [ ] **Step 3: Dark mobile pass (390px).** Entry and saved run: no overflow, toggle fits beside the status line.
- [ ] **Step 4: States.** Reason-only run `?run=20261215-150333-e131` in dark; focus rings, reduced-motion CSS, and `::selection` behave in dark.
- [ ] **Step 5: Report results** with evidence (build/lint output, browser checks) and commit any fixes on `worktree-dark-theme`.
