# proofpatch dark theme — short design

**Date:** 2026-12-16
**Status:** awaiting approval
**Scope:** `frontend/` only. Builds on the Swiss Instrument redesign (`2026-12-16-swiss-instrument-redesign-design.md`), which listed dark mode as a non-goal; this spec lifts that exclusion.

## Intent

Make proofpatch comfortable in low light while keeping the Swiss Instrument character: same hairlines, square corners, Geist type, and colour-only-for-evidence discipline — just inverted surfaces. The user wants a **small manual toggle in the header** cycling **light / dark / system**, with **system as the default**.

## Approaches considered

| | Approach | Verdict |
|---|---|---|
| A | CSS variables overridden under `.dark` on `<html>`, plus an inline no-flash script and a small client toggle | **Chosen.** The whole app already reads semantic tokens (`bg-background`, `text-foreground`, `border-border`, `bg-code`, `text-exploit`, …), so one token block flips everything; Tailwind's `@custom-variant dark` hook already exists in `globals.css`. |
| B | `prefers-color-scheme` media query only | Rejected: no manual override, and the user asked for a toggle. |
| C | Tailwind `dark:` variants on every component | Rejected: verbose, duplicates the token system, easy to miss surfaces. |

## Design

### Theme modes and persistence

- Three modes: `light`, `dark`, `system`. Stored in `localStorage["proofpatch-theme"]`; missing or invalid value = `system`.
- Resolved theme: `system` → `matchMedia("(prefers-color-scheme: dark)")`, otherwise the mode itself.
- Applied by toggling the `dark` class on `document.documentElement`. `:root { color-scheme: light }` and `.dark { color-scheme: dark }` so native controls and scrollbars follow.
- **No flash:** a tiny inline script in `<head>` (`layout.tsx`, `dangerouslySetInnerHTML`) reads localStorage, resolves the theme and adds `dark` before first paint. `<html suppressHydrationWarning>` so React tolerates the class added before hydration.
- While in `system` mode the toggle listens to the `prefers-color-scheme` change event and re-applies; it also listens to `storage` so other tabs stay in sync.

### Toggle (`frontend/src/components/theme-toggle.tsx`, new)

- Small square button (28px, hairline `border-border`, 2px radius, hover `bg-muted`, route-indigo `focus-visible` ring) placed in the header next to the status line, before it.
- Cycle on click: `system → light → dark → system` (starts at system).
- Icon shows the current mode: `Sun03Icon` (light), `Moon02Icon` (dark), `ComputerIcon` (system) from `@hugeicons/core-free-icons` (all verified present).
- Accessible name: `aria-label="Theme: <mode>. Switch to <next>"`, `title` same text. Renders `system` on the server and syncs to the stored value after mount (no hydration mismatch; a one-frame icon swap on reload in forced modes is acceptable).

### Dark palette (`globals.css`, `.dark { … }`)

| Token | Dark value | Note |
|---|---|---|
| `--background`, `--card`, `--popover` | `#0d0e11` | Near-black canvas |
| `--foreground`, `--card-foreground`, `--popover-foreground` | `#f1f2f4` | Ink |
| `--primary` / `--primary-foreground` | `#f1f2f4` / `#0d0e11` | Button inverts to light-on-dark |
| `--secondary`, `--muted`, `--accent` (+ foregrounds) | `#16181d` / `#f1f2f4` | Hover fill |
| `--muted-foreground` | `#9aa0ab` | Secondary text |
| `--border` | `#24272d` | Hairlines |
| `--input` | `#3a3f49` | Bottom rules |
| `--ring` | `#8b9bff` | Focus ring |
| `--destructive`, `--exploit` / `--exploit-soft` | `#f2555c` / `#2a1416` | Attack works / error |
| `--fixed` / `--fixed-soft` | `#3fbf85` / `#0f2419` | Fix holds |
| `--route` / `--route-soft` | `#8b9bff` / `#171a2e` | Nexus routing |
| `--code` | `#171a20` | Panes lifted off the canvas |

- Code panes keep their light text (`text-[#f1f2f4]` and `text-[#9aa3b5]` stay valid) and gain a hairline in dark mode (`border border-transparent dark:border-border`) so they still read as distinct panes against the near-black canvas.
- `::selection` and tooltips invert automatically through the tokens.
- Remove the leftover `dark:` classes from `ui/badge.tsx` so nothing in the component layer fights the token block.

### Files touched

- `frontend/src/app/globals.css` — `.dark` token block, `color-scheme` rules.
- `frontend/src/app/layout.tsx` — no-flash script, `suppressHydrationWarning`.
- `frontend/src/components/theme-toggle.tsx` — new.
- `frontend/src/app/page.tsx` — mount the toggle in the header.
- `frontend/src/components/proof-bench.tsx`, `report.tsx`, `page.tsx` — pane hairline in dark.
- `frontend/src/components/ui/badge.tsx` — drop leftover `dark:` classes.

## Non-goals

No new dependencies, no per-component `dark:` styling beyond the pane hairline, no theme for the mockup HTML, no changes to the motion system or copy.

## Builder calls

- Exact `storage`-event sync and the `matchMedia` listener live inside `theme-toggle.tsx`.
- Icon swap before hydration is acceptable; do not block render on localStorage.

## Verification

- `bun run build` and `bun run lint` pass.
- In the browser: toggle cycles system → light → dark → system; the choice survives reload; reloading in dark shows no white flash; system mode follows an OS scheme change; entry screen and a saved run are legible in dark (including proof panes, marker highlight, diff add/del colours, findings, trace panel, report).
- `prefers-reduced-motion` and keyboard focus rings still hold in dark.
