# Deploying the public try-it link

The public link is the page plus a worker with `PUBLIC_MODE=1` on a server that has Docker.

- **Any public GitHub repo or pasted code:** read and reasoned about (map, triage, a proposed exploit). Never built, never run.
- **The two prepared targets** (the demo app and OWASP NodeGoat, listed in `backend/proofpatch/targets.py`): the full run, live in the sandbox. Exploit, patch, and re-fire the same exploit.

## Why only prepared targets run

A visitor's repo would run its own build steps (`npm install` scripts, its Dockerfile) with internet access on your server. Prepared targets avoid that:

- `scripts/public_prepare.sh` builds each target's image once, on the server, at a pinned commit.
- A public run starts `FROM` that image and only `COPY`s the source in, original or patched. No `RUN` step executes, and the build has no network.
- Patches may only edit source files, never the Dockerfile or `package.json`.
- The running app has no internet (internal Docker network), a read-only filesystem, no capabilities, and memory and process limits.

## What you need

- A Linux VM with Docker. About 2 vCPU, 4 GB RAM and 30 GB of disk is enough, since the worker does one run at a time. Hosts like Vercel or Railway can't start Docker containers, so the worker needs a VM.
- A domain or subdomain pointing at the VM, for HTTPS. The page is served over HTTPS, so browsers block calls to an `http://` worker.
- The page can stay on Vercel, or run on the same VM.

## Steps on the VM

1. Install Docker, git, [uv](https://docs.astral.sh/uv/) and [Caddy](https://caddyserver.com/) (for HTTPS).
2. Clone the repo and install the backend:
   ```bash
   git clone https://github.com/Harrylever/proofpatch.git && cd proofpatch
   cd backend && uv sync && cd ..
   ```
3. Create `.env` with your Fireworks key and the public settings:
   ```bash
   FIREWORKS_API_KEY=...            # never commit this file
   PUBLIC_MODE=1
   FRONTEND_ORIGIN=https://<your page's address>
   RUNS_PER_HOUR=5
   FULL_RUNS_PER_HOUR=2
   FULL_RUNS_PER_DAY=30             # caps Nexus spend across all visitors
   RUN_TIMEOUT_S=1200
   ```
   A spending limit on the Fireworks key itself is a good second guard.
4. Prepare the targets (needs internet, takes a few minutes):
   ```bash
   ./scripts/public_prepare.sh
   ```
   It ends with `vuln-express: builds offline`, `nodegoat: builds offline`, `Ready.` Keep the `proofpatch/cache:*` images.
5. Start the worker. It binds `127.0.0.1`, so only Caddy can reach it:
   ```bash
   cd backend && uv run uvicorn proofpatch.server:app --host 127.0.0.1 --port 8000
   ```
   Run it under systemd or `tmux` so it survives logout. uvicorn reads the visitor's address from Caddy's `X-Forwarded-For`, which the per-visitor limits rely on. Don't expose port 8000 directly.
6. Caddy, in `/etc/caddy/Caddyfile` (it gets the HTTPS certificate itself):
   ```
   worker.example.com {
       reverse_proxy 127.0.0.1:8000
   }
   ```
7. Build the page with the worker's address, on Vercel or anywhere:
   ```bash
   NEXT_PUBLIC_WORKER_URL=https://worker.example.com bun run build
   ```

## Check it

- `https://worker.example.com/health` shows `"public": true`, `"sandbox": true` and both targets under `full_sources`.
- On the page, "Demo app" shows "Find, prove and fix". Any other repo shows "Find and reason".
- The gallery lists only the saved demo runs.

## Adding a target later

Add it to `ALLOWED` in `backend/proofpatch/targets.py` with its URL, folder, the work dir its image uses, and a pinned commit. Add matching build and check lines to `scripts/public_prepare.sh`, then run the script again.
