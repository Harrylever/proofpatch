# Deploying the public try-it link

The public link is the page plus a worker with `PUBLIC_MODE=1` on a server that has Docker.

- **Any public GitHub repo or pasted code:** read and reasoned about (map, triage, a proposed exploit). Never built, never run.
- **The prepared targets** (the demo app, the NestJS app, the FastAPI app, the Flask app and OWASP NodeGoat, listed in `backend/proofpatch/targets.py`): the full run, live in the sandbox. Exploit, patch, and re-fire the same exploit.

## Why only prepared targets run

A visitor's repo would run its own build steps (`npm install` scripts, its Dockerfile) with internet access on your server. Prepared targets avoid that:

- `scripts/public_prepare.sh` builds each target's image once, on the server, at a pinned commit.
- A public run starts `FROM` that image and only `COPY`s the source in, original or patched. No `RUN` step executes, and the build has no network.
- Patches may only edit source files, never the Dockerfile, `package.json`, `requirements.txt` or `pyproject.toml`.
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
   RUNS_PER_HOUR=5                  # all runs, per visitor
   FULL_RUNS_PER_HOUR=2             # sandbox runs, per visitor
   FULL_RUNS_PER_DAY=30             # caps Nexus spend across all visitors
   RUN_TIMEOUT_S=1200
   ```
   A spending limit on the Fireworks key itself is a good second guard.
4. Prepare the targets (needs internet, takes a few minutes):
   ```bash
   ./scripts/public_prepare.sh
   ```
   It ends with `vuln-express: builds offline`, `vuln-nest: builds offline`, `vuln-fastapi: builds offline`, `vuln-flask: builds offline`, `nodegoat: builds offline`, `Ready.` Keep the `proofpatch/cache:*` images.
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
7. Build the page with the worker's address and its own public address (for share cards and the sitemap), on Vercel or anywhere:
   ```bash
   NEXT_PUBLIC_WORKER_URL=https://worker.example.com NEXT_PUBLIC_SITE_URL=https://proofpatch.example.com bun run build
   ```
   The page also needs Clerk's keys (`NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` and `CLERK_SECRET_KEY` from the Clerk dashboard, never committed) in the build and runtime environment: `ClerkProvider` and `clerkMiddleware()` wrap every route, so the landing page and shared replays need them as much as `/sign-in` does. CI's build runs without them; a deployed page does not.

## Alternative: a Railway Sandbox instead of a VM

A normal Railway service can't start Docker containers, but a Railway Sandbox is a small VM with Docker preinstalled. Sandboxes must be enabled for the workspace (Priority Boarding). With the `railway` CLI logged in:

1. Create the sandbox with a public HTTPS domain, and no idle shutdown (Hobby or Pro plan):
   ```bash
   railway sandbox create --project <project-id> --environment production \
     --private-network --domain worker:8000 --idle-timeout-minutes 0 --env-file <file with only the settings above>
   ```
2. Inside it (`railway sandbox ssh`), clone the repo, run `cd backend && uv sync`, then `./scripts/public_prepare.sh`.
3. Start the worker. Railway's proxy, not Caddy, provides HTTPS here. The worker must listen on all interfaces and trust the proxy's `X-Forwarded-For`, or every visitor shares one rate limit:
   ```bash
   cd backend && setsid nohup uv run uvicorn proofpatch.server:app --host 0.0.0.0 --port 8000 \
     --proxy-headers --forwarded-allow-ips "*" > /root/worker.log 2>&1 &
   ```
4. Save a checkpoint (`railway sandbox checkpoint create proofpatch-worker-ready`). A destroyed sandbox is deleted, not paused. Recreate it with `--checkpoint proofpatch-worker-ready` and the same flags, then repeat step 3: a checkpoint keeps the disk, not running processes or variables.

The standard sandbox has 1 GB of RAM, which is enough for NodeGoat and Mongo. To change `FRONTEND_ORIGIN` later, restart the worker with it set on the command line (`FRONTEND_ORIGIN=https://... uv run uvicorn ...`).

### Deploying a merge automatically

`.github/workflows/deploy-worker.yml` runs on pushes to `main` that touch the worker (`backend/`, `scripts/`, `targets/` or the workflow itself) and on demand from the Actions tab, so a docs-only merge does not sit behind a deploy. It first runs the CI tests (`.github/workflows/ci.yml`: backend `pytest`, frontend lint and build) and stops if they fail. It then drains the worker — `POST /runs` answers 503 "the worker is updating; try again in a minute" while `/health` shows it — and waits for a run already in progress to finish, polling `/health` until `busy` is `null` for up to 21 minutes (a run can last 20); if one never clears, the flag is removed so the worker takes runs again, and the job says to re-run the deploy once the link is quiet. The update itself runs `scripts/worker_update.sh` inside the sandbox through `railway sandbox exec`: pulls `origin/main` (cloning the checkout if it is missing), rebuilds the prepared target images with `scripts/public_prepare.sh`, restarts the worker with `scripts/railway_worker.sh`, then checks the worker's `/health` lists all three prepared targets. A failed update is retried up to three times (2 minutes apart), and the final error says to re-run Deploy worker from the Actions tab. `scripts/railway_worker.sh` itself also refuses to stop a worker that reports a run in progress (it waits up to `WAIT_FOR_IDLE_S`, default 1200 s, then gives up), so a manual restart cannot kill a visitor's run either. For automatic deploys the restart wait is 300 s — the workflow already waited for idle before starting, and this only covers a run that begins while the images rebuild — and the sandbox command's timeout is 1800 s, well above that wait plus the prepare and restart time, so an update is never cut off half-done.

`ci.yml` runs on every pull request too, and `main` is protected on GitHub: the `backend`, `frontend` and `template` checks must pass and the branch must be up to date before a pull request can merge. The frontend is a Railway service that deploys on push to `main` on its own; its "Wait for CI" setting (`source.checkSuites`) is on, so Railway holds the frontend deploy until the checks on the commit pass — including the `Deploy worker` run, so the page and the worker go live together.

It needs one repository secret, `RAILWAY_TOKEN`: a Railway token for the proofpatch project and production environment that may run commands in its sandbox. Optional repository variables: `RAILWAY_SANDBOX_ID` (defaults to the worker's sandbox) and `WORKER_URL` (defaults to the worker's public URL), and the run limits `RUNS_PER_HOUR` (default 5), `FULL_RUNS_PER_HOUR` (default 2) and `FULL_RUNS_PER_DAY` (default 30), which the deploy exports into the worker; `/health` shows the limits the worker is actually using under `limits`. Changing a variable takes effect on the next deploy (push or run the Deploy worker workflow). To update the worker by hand inside the sandbox instead, run `bash /root/proofpatch/scripts/worker_update.sh`.

## Throwaway sandboxes for any public repo (REMOTE_SANDBOX=1)

With `REMOTE_SANDBOX=1` on the public worker, a full run on any other public repo builds and runs on a fresh Railway Sandbox created for that run and destroyed when it ends. The repo's own `npm install` and Dockerfile run there, never on the worker. How it works:

- The worker creates a sandbox on the project's private network (`railway sandbox create --private-network`), with a 30-minute idle timeout as a backstop (`REMOTE_SANDBOX_IDLE_MINUTES`).
- `backend/proofpatch/dockbridge.py` is copied in and started with a random per-run token. It exposes the sandbox's Docker on its private address and refuses any connection that does not carry the token.
- The worker's Docker CLI talks to it (`DOCKER_HOST`, `DOCKER_BUILDKIT=0`, and a per-run `DOCKER_CONFIG` with the token header). The rest of the pipeline is unchanged.
- When the stage ends (done, error, or the run time limit), the sandbox is destroyed. A ledger file in `runs/` lists live sandboxes; a restarted worker destroys any it finds.
- Prepared examples still run on the worker itself. Pasted code is never run.

Setup on the worker:

- the `railway` CLI installed and authenticated with a project token for the project's production environment, in `/root/.railway_token` (readable only by root);
- `REMOTE_SANDBOX=1`, `REMOTE_SANDBOX_PROJECT`, `REMOTE_SANDBOX_ENVIRONMENT`;
- the worker itself on the project's private network (the Railway Sandbox is).

`scripts/railway_worker.sh` starts the worker with these when `/root/.railway_token` exists.

**Docker build network policy:** the policy is evaluated in the worker process and sent as `--network` to whichever Docker daemon the worker drives — the throwaway Railway sandbox itself does not need to be created with `SANDBOX_BUILD_NETWORK` and runs only the Docker daemon plus `dockbridge.py`. Local/worker builds default to `deny` (a manifest-only dependency fetch may reach the registry; the app image builds with `--network none`). Because a throwaway remote sandbox exists specifically to build an arbitrary repo's own Dockerfile, the worker defaults to `allow` when `REMOTE_SANDBOX=1` (set `SANDBOX_BUILD_NETWORK=deny` in the worker environment to forbid full network builds even there). The deploy workflow writes the `SANDBOX_BUILD_NETWORK` repository variable (default `allow`, values `allow|deny`) to `/root/.sandbox_build_network`, and `railway_worker.sh` exports it into the worker; for a manual setup write the same file or export the variable before starting uvicorn. The mode used is recorded as `build_network_used` (`dependency_fetch` or `full_build`) in the run's sandbox record.

**The risk to weigh:** strangers' repos run their own build steps with internet access on your Railway account, on a throwaway VM. The caps on sandbox runs per visitor and per day (`FULL_RUNS_PER_HOUR`, `FULL_RUNS_PER_DAY`) and `RUN_TIMEOUT_S` bound the cost. A spending limit on the Railway workspace is a sensible second guard.

## PR Guard (G2)

The `proofpatch-guard` GitHub App (Khalide-Technologies org, App ID 6327833, installable by any account) posts the `proofpatch / re-fire` check and PR comments. Its webhook points at `https://worker.example.com/github/webhook` and subscribes to `pull_request`, `check_run` and `push` (a push to a base branch re-checks the open PRs targeting it). A check downloads the base, head and merge-base trees by their recorded commit SHAs (never `refs/pull/N/head`), merges head into base locally with `git merge-tree --write-tree` (a conflict is inconclusive, nothing is built), and fires every guarded exploit at the base tree and the merged tree.

- **Database:** `guard-db` is a Railway Postgres declared in `.railway/railway.ts` (apply with `railway config apply` from the repo root; `railway config plan` previews). The schema is created by `backend/proofpatch/migrations/001_guard.sql` when the worker starts.
- **Repository secrets:** `GUARD_APP_PRIVATE_KEY` (the App's `.pem` file, whole text) and `GUARD_WEBHOOK_SECRET` (the App's webhook secret). GitHub reserves names starting with `GITHUB_`, so the secrets carry a `GUARD_` prefix; the worker itself reads them from `/root` files as `GITHUB_APP_PRIVATE_KEY_PATH` and `GITHUB_WEBHOOK_SECRET`. **Repository variables:** `GUARD_APP_ID` (defaults to 6327833) and optionally `GUARD_CHECKS_PER_HOUR` / `GUARD_CHECKS_PER_DAY` (defaults 6 and 40), forwarded to the worker by the deploy like the run limits. GitHub reserves names starting with `GITHUB_`, hence the `GUARD_` prefix on GitHub-side names; the worker reads its own `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY_PATH` from `/root` files.
- The deploy workflow reads `DATABASE_URL` from the `guard-db` service with the Railway CLI and writes it, the key, the secret and the App id to `/root` files on the worker sandbox (mode 600), never through GitHub secrets or logs. `scripts/railway_worker.sh` exports them with `GUARD=1` when all four files are present; without them PR Guard stays off and `/health` shows `"guard": false`.
- Checks build and run on throwaway Railway sandboxes (`REMOTE_SANDBOX=1`, as for any other public repo), one check at a time on a lane separate from visitor runs. At `RUN_TIMEOUT_S` (default 1200 s) the check is completed as neutral, and the runner is told to stop at its next step (between sides, app folders or exploits) and clean up; a build already in progress can keep running until it returns, and the lane waits for it to exit before starting the next check. It is not a hard cap on a sandbox's runtime. While draining for a deploy no new check is queued (a PR push gets a neutral "Worker updating" check to re-run), and the drain wait covers a check in progress: `/health` shows `guard_busy` beside `busy`.
- Locally: set `GUARD=1`, `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY_PATH`, `GITHUB_WEBHOOK_SECRET` and `DATABASE_URL` (`.env` holds the first four). `TEST_DATABASE_URL` runs the database tests (`backend/tests/test_db.py`), which are skipped otherwise. Point `TEST_DATABASE_URL` at a dedicated throwaway database, never at your Guard `DATABASE_URL`: the tests delete every row from the Guard tables after each test.

### Opening pull requests from a run (P2)

A marker-proven, fixed run can be opened as a GitHub pull request by a signed-in user whose connected GitHub account has `write`, `maintain` or `admin` permission on the scanned repository. The worker verifies the Clerk session token against Clerk's JWKS, resolves the GitHub account through Clerk's Backend API, and uses the repository's proofpatch-guard installation. It never accepts a GitHub username from the browser.

Setup:

1. In the proofpatch-guard App settings, change **Contents** from read to **read and write** (Pull requests remains read and write), then approve the updated permission on each installation. proofpatch does not merge PRs.
2. Give the worker `CLERK_ISSUER` (the Clerk instance issuer, without a trailing slash) and `CLERK_SECRET_KEY` (the Backend API key). Locally these belong in the git-ignored root `.env` alongside the Guard settings. On the Railway worker, write them to `/root/.clerk_issuer` and `/root/.clerk_secret_key` (mode 600); `scripts/railway_worker.sh` exports both on restart. `/health` reports `"pull_requests": true` only when Clerk and Guard are configured.
3. The signed-in user must have GitHub connected in Clerk. The run page otherwise explains what is missing rather than offering a working-looking button.

`POST /runs/{id}/pull-request` accepts optional `title` and `base` fields and requires `Authorization: Bearer <Clerk session token>`. The default base is the `/tree/<branch>/...` source branch, otherwise the repository's default branch. The worker creates new Git blobs, a tree, commit and `proofpatch/<run_id>` branch; it never force-pushes. If the old lines covered by any patch hunk no longer match, the request fails with 409 instead of opening a different patch. Changes elsewhere in a touched file are preserved and do not prevent PR creation; this is a hunk-context check, not a full-file freshness guarantee. Retrying returns the existing open PR regardless of the requested base. If an earlier attempt created the branch but failed to create the PR, the matching branch is reused; an existing branch with different content is refused rather than overwritten. No sandbox or public-mode limit changes, and no automatic merge.
## Proof receipts

The worker signs a receipt for any run with a marker proof when it has an Ed25519 key. Without one, `/health` shows `"receipts": false`, the download is hidden and the landing keeps "Not live yet".

1. Make the key outside the repository: `openssl genpkey -algorithm ed25519 -out receipt-key.pem`. Keep a safe copy.
2. Commit its **public** half, so `python -m proofpatch verify` works offline: `openssl pkey -in receipt-key.pem -pubout -out backend/proofpatch/receipt_keys/<year>.pem`.
3. Save the whole text of `receipt-key.pem` as the repository secret `RECEIPT_SIGNING_KEY`. The next worker deploy writes it to `/root/receipt_signing_key.pem` (mode 600) and fails its health check if the key cannot be loaded.

To rotate, repeat with a new key and keep the old public key in `receipt_keys/`. If a key leaks, delete its public key there: receipts signed with it stop verifying, and downloading them again signs them with the new key. Locally, set `RECEIPT_SIGNING_KEY_PATH` in `.env`.

## Check it

- `https://worker.example.com/health` shows `"public": true`, `"sandbox": true` and both targets under `full_sources`.
- On the page, "Demo app" shows "Find, prove and fix". Any other repo shows "Find and reason".
- The gallery lists only the saved demo runs.

## Adding a target later

Add it to `ALLOWED` in `backend/proofpatch/targets.py` with its URL, folder, the work dir its image uses, and a pinned commit. Add matching build and check lines to `scripts/public_prepare.sh`, then run the script again.
