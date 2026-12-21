# frontend

The proofpatch page: GitHub repo and paste-code tabs, the seven steps as they run, the Nexus routing panel (the model behind every call), the before/after proof with the diff, the report, and earlier runs.

Next.js 16 (App Router), React 19, Tailwind CSS 4, shadcn/ui on Base UI, Hugeicons, IBM Plex. Package manager: **bun**.

```bash
bun install
bun dev            # http://localhost:3000
bun run build      # production build
bun run lint
```

The page talks to the worker (`backend/proofpatch/server.py`) straight from the browser. Start it first:

```bash
cd ../backend && uv run uvicorn proofpatch.server:app --port 8000
```

| Setting | Default | Does |
|---|---|---|
| `NEXT_PUBLIC_WORKER_URL` | `http://127.0.0.1:8000` | Where the worker runs. Read at build time. |
| `NEXT_PUBLIC_SITE_URL` | `https://proofpatch.example.com` (placeholder) | The page's public address. Share cards, canonical links, robots and the sitemap need it absolute. Read at build time. |
| `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` | — (required) | Clerk publishable key for the header sign-in and the `/sign-in` / `/sign-up` routes. `bunx clerk init` writes both keys to `frontend/.env.local`; if you use the Clerk dashboard instead, copy both keys from the dashboard into that file yourself. |
| `CLERK_SECRET_KEY` | — (required) | Clerk secret key; the middleware and the server-rendered header read the session with it. Never commit it. |

The build and lint run without the Clerk keys, but the page needs both at runtime: `ClerkProvider` and `clerkMiddleware()` are mounted for every request, so a deployment without them cannot serve the landing page or shared `?run=` replays either.

The open run lives in the URL (`?run=<id>`), so a refresh or a shared link replays it from the worker's saved events. Runs started from the command line have no event record, so the gallery leaves them out.

## Search and share cards

A shared `?run=<id>` link gets its own title, description and preview card. The server reads the run's summary from the worker, waiting at most 1.5 s. If the worker is offline it falls back to the site-wide copy, so the page never waits on it. The cards are drawn at `/og` (site) and `/og?run=<id>` (one run). Run `bun scripts/check-run-meta.ts` to check the card copy.

## Brand

The mark is the old ink square cut along its diagonal: the flaw as found, and the patch that closes it. Its geometry and colours live in `src/lib/brand.ts`. After changing them, run `bun scripts/brand-assets.tsx` to redraw `public/brand/` (mark and lockup SVGs, light and dark, plus PNG app icons), `src/app/icon.svg`, `apple-icon.png` and `favicon.ico`. Geist and IBM Plex Mono are vendored in `src/assets/fonts/` (SIL OFL) for the cards.
