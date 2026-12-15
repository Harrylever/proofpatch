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

The open run lives in the URL (`?run=<id>`), so a refresh or a shared link replays it from the worker's saved events. Runs started from the command line have no event record, so the gallery leaves them out.
