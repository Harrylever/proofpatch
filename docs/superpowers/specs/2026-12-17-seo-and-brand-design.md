# proofpatch frontend: SEO, share cards and brand assets

**Date:** 2026-12-17
**Status:** approved (user: "placeholder for now, go ahead")
**Scope:** `frontend/` only. No backend changes.

## Intent and why

The page is about to be shared with hackathon judges and others. Today it has a bare title, one description, the default Next.js favicon, no share image and no robots or sitemap. Every `?run=` link previews as the same generic page, because the run is read in the browser. The goal: a recognisable mark, a sharp preview card wherever the link is pasted, and correct search metadata.

## Goals

- **Logo:** a before/after mark built from the existing ink square: a square split by one diagonal "patch" seam. Monochrome by default. A full-colour version uses exploit red for the broken half and fixed green for the patched half. The wordmark stays lowercase Geist semibold.
- **Brand files** in `frontend/public/brand/`: mark and lockup SVGs, light and dark versions.
- **App icons:** `icon.svg`, `favicon.ico`, `apple-icon.png`, a web manifest and theme colours.
- **Metadata:** `metadataBase` from `NEXT_PUBLIC_SITE_URL` (placeholder fallback), a title template, description, keywords, canonical, Open Graph and Twitter cards, robots and sitemap, and JSON-LD (`SoftwareApplication`).
- **Share card:** a generated 1200×630 image in the Swiss Instrument style.
- **Per-run cards:** `?run=<id>` gets its own title, description and card, built on the server from the worker's `GET /runs/{id}` summary. If the worker is down or slow, it falls back to the generic card.
- The header uses the new mark in place of the plain square.

## Non-goals

- No copy or layout changes beyond the header mark.
- No new routes for runs (the URL stays `?run=`).
- No analytics.

## Anti-goals

- Page rendering must never wait on, or fail because of, the worker: metadata fetches time out quickly and fall back.
- No colour outside the semantic palette.

## Approaches

1. **Server metadata in `page.tsx` + an `/og` route handler (chosen).** Split the current client page into a client `Home` component, so `page.tsx` becomes a server component exporting `generateMetadata` (reads `searchParams`). The OG image comes from a route handler, `/og?run=`, because the `opengraph-image` file convention cannot read search params.
2. **Static metadata only.** Simpler, but every shared run looks the same. Rejected: shared runs are the demo.
3. **Move runs to `/runs/[id]`.** Cleaner URLs and file-convention OG images, but it changes navigation and breaks existing shared links. Rejected for now.

## Constraints

- Next 16 with `cacheComponents`: metadata that reads `searchParams` defers to request time, so the page needs a dynamic marker (Suspense + `connection()`) while the hero stays in the static shell.
- bun for all commands.
