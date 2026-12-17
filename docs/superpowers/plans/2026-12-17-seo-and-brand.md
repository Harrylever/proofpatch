# SEO, share cards and brand assets: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give proofpatch a real mark, app icons, full search metadata, and preview cards for the home page and for each shared `?run=` link.

**Architecture:** One brand module defines the mark's geometry and colours. Every surface reads it: the header, the static SVGs, the icons and the OG images. `page.tsx` becomes a server component that exports `generateMetadata` and renders the existing client page, moved to `home.tsx`. A `/og` route handler draws the share card, run-specific when `?run=` is given, from the worker's `GET /runs/{id}` summary. That fetch has a hard timeout and falls back to the generic card.

**Tech Stack:** Next 16.5 (App Router, `cacheComponents`), `next/og` ImageResponse, bun.

**Spec:** `docs/superpowers/specs/2026-12-17-seo-and-brand-design.md`

## Global Constraints

- Site URL: `NEXT_PUBLIC_SITE_URL`, falling back to the placeholder `https://proofpatch.example.com`.
- Colours only from the palette: ink `#101114`, canvas `#ffffff`, dark canvas `#0d0e11`, dark ink `#f1f2f4`, exploit `#c0262d`, fixed `#1e7a4c`, hairline `#e3e4e8`, muted `#6b6f78`.
- Worker fetches for metadata time out after 1500 ms and never throw.
- bun for every command. No new runtime dependencies (fonts are vendored TTFs, OFL).

## Review Focus

- Worker offline or slow when a crawler hits `?run=`: the page and card still render with generic copy within ~1.5 s.
- `?run=` with an unknown id (404) or an unfinished run (425): generic card, no error.
- Run with no proven finding: the card says "N leads, none proven", never "proven".
- Hostile `run` value (`../`, very long string): it is URL-encoded into the worker request and clipped in the copy.
- The dark theme: the favicon and header mark stay visible on dark backgrounds.

Verification throughout: `bun run lint`, `bun run build`, and `curl` against `bun run start`. The frontend has no unit test runner, and the copy logic is checked with a bun script against fixtures.

---

### Task 1: The mark and brand files

**Files:** Create `frontend/src/lib/brand.ts`, `frontend/src/components/logo.tsx`, `frontend/public/brand/{mark,mark-color,mark-dark,lockup,lockup-dark}.svg`. Modify the header in `frontend/src/app/page.tsx` (soon `home.tsx`). Delete the unused starter SVGs in `public/`.

**Produces:** `BRAND` (colours), `MARK_PATHS` (`{ broken: string; patched: string }` on a 32-unit grid), `<Logo variant="mark" | "lockup" />`.

- [ ] The mark: a 32×32 square cut along the bottom-left to top-right diagonal into two triangles, with a 3-unit gap (the seam). Mono: both halves in `currentColor`. Colour: the upper-left half exploit, the lower-right half fixed.
- [ ] Swap the header square for `<Logo variant="mark" />`, at about 14px.
- [ ] Verify: `bun run lint` is clean, and the header renders in light and dark (screenshot).
- [ ] Commit.

### Task 2: App icons and manifest

**Files:** Create `frontend/src/app/icon.svg` (adapts to dark mode through a `prefers-color-scheme` media query), `apple-icon.tsx` (180×180 ImageResponse, white mark on ink), `manifest.ts`, and `scripts/make-favicon.ts`, which writes a PNG-in-ICO `favicon.ico` (16/32/48). Replace `frontend/src/app/favicon.ico`.

- [ ] Verify: `/icon.svg`, `/apple-icon`, `/manifest.webmanifest` and `/favicon.ico` return 200 with the right content types. `file favicon.ico` reports an icon resource.
- [ ] Commit.

### Task 3: Site metadata, robots, sitemap, JSON-LD

**Files:** Create `frontend/src/lib/site.ts` (`SITE_URL`, `SITE_NAME`, `SITE_TAGLINE`, `SITE_DESCRIPTION`), `frontend/src/app/robots.ts`, `frontend/src/app/sitemap.ts`. Modify `frontend/src/app/layout.tsx`: `metadataBase`, a title template `%s · proofpatch`, keywords, OG and Twitter (`summary_large_image`), the default image `/og`, a `viewport` export with light and dark `themeColor`, and an inline JSON-LD `SoftwareApplication`.

- [ ] Verify: the built `/` HTML has `og:title`, `og:image` (absolute), `twitter:card`, `link rel=canonical` and `application/ld+json`. `/robots.txt` names the sitemap.
- [ ] Commit.

### Task 4: Run-aware metadata and the `/og` card

**Files:** Create `frontend/src/lib/run-meta.ts`, `frontend/src/app/og/route.tsx` and `frontend/src/app/og/fonts/*.ttf`. Move the client page to `frontend/src/app/home.tsx`. Rewrite `frontend/src/app/page.tsx` as a server component.

**Produces:**
- `fetchRunSummary(runId: string): Promise<RunSummary | null>`: fetch with an abort after 1500 ms; null on any failure.
- `describeRun(s: RunSummary): { title: string; description: string; verdict: "fixed" | "proven" | "leads" | "none" }`.

- [ ] Write `scripts/check-run-meta.ts` with fixture summaries: proven and fixed → the title contains the vuln title and "proven and patched"; proven but not fixed → "proven"; leads only → "3 leads, none proven"; a long source is clipped to 60 characters or fewer. Run it with `bun scripts/check-run-meta.ts` and expect failure.
- [ ] Implement `run-meta.ts`. Run the script: all checks pass.
- [ ] `page.tsx`: `generateMetadata({ searchParams })` returns site defaults when `run` is absent. Otherwise it returns `describeRun` copy, `alternates.canonical` `/?run=<id>`, and the image `/og?run=<id>`. Render `<Home />` plus a Suspense-wrapped `connection()` marker, so the hero stays in the static shell.
- [ ] `/og`: 1200×630, canvas white, the mark and wordmark top-left, display headline, mono meta line, a verdict bar in exploit or fixed. Fonts: Geist SemiBold and IBM Plex Mono Medium from `og/fonts`.
- [ ] Verify: `bun run build` passes. With the worker stopped, `curl -s '/?run=x'` returns within 3 s with generic `og:title`, and `/og?run=x` returns a PNG. With the worker up, a gallery run id gives run-specific `og:title` and card.
- [ ] Commit.
