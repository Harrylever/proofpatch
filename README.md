# proofpatch

**A security review small teams can afford. Paste a GitHub repo: agents find a real flaw, prove it with an exploit in a Docker sandbox, write a patch, and fire the same exploit again to prove the fix. A full run costs cents.**

Entry for the Fireworks Ultra-fast Buildathon, Indie track, Nexus Auto (open and closed models) option.

> Status: all 7 steps run from the command line and through the web worker (FastAPI, streaming each step over server-sent events). The web page (Next.js) runs a full audit live and replays saved runs. See the [build log](BUILD_LOG.md).

## Why

Small teams ship code with little or no security review. A two-person team about to launch has no security team and no budget for commercial security tools or a penetration test, and a free scanner hands them a wall of warnings they can't tell are real.

proofpatch is a security auditor they can afford. It only reports a flaw it has exploited, and only calls a fix good when the same exploit then fails. Every reasoning step is its own call to Fireworks Nexus Auto, which picks the model for that step, so a full find, prove and fix run costs cents instead of a subscription.

## What a run costs

Model spend for the saved runs in `gallery/`, summed from the per-call `usage.cost` that Nexus returns (recorded in each run's `routing.jsonl`). Docker and hosting are not included.

| Run | Result | Model calls | Cost (US$) |
|---|---|---|---|
| Demo Express app | SQL injection on `POST /login` proven and fixed | 4 | 0.0075 |
| NestJS app | SQL injection on `POST /login` proven and fixed | 5 | 0.0046 |
| Fastify app | SQL injection on `POST /login` proven and fixed | 4 | 0.0048 |
| Hono app | SQL injection on `POST /login` proven and fixed | 4 | 0.0061 |
| FastAPI app | SQL injection on `POST /login` proven and fixed | 4 | 0.0052 |
| Flask app | SQL injection on `POST /login` proven and fixed | 4 | 0.0051 |
| Next.js app | shell injection on `GET /api/ping` proven and fixed | 6 | 0.0053 |
| Remix app | shell injection on `GET /api/ping` proven and fixed | 4 | 0.0039 |
| SvelteKit app | shell injection on `GET /api/ping` proven and fixed | 4 | 0.0050 |
| Nuxt app | shell injection on `GET /api/ping` proven and fixed | 4 | 0.0050 |
| Go net/http app | SQL injection on `POST /login` proven and fixed | 6 | 0.0099 |
| Go Gin app | SQL injection on `POST /login` proven and fixed | 4 | 0.0047 |
| Django app | SQL injection on `GET /api/users/search/` proven and fixed | 6 | 0.0264 |
| Laravel app | shell injection on `POST /api/ping` proven and fixed | 5 | 0.0060 |
| OWASP NodeGoat | `eval` injection on `POST /contributions` proven and fixed | 15 | 0.065 |
| OWASP NodeGoat, every finding tried | 2 of 2 in-scope flaws proven (`eval` and MongoDB `$where`), `eval` fixed; 5 paths tried, 4 exploits confirmed | 28 | 0.15 |

A small app is audited, exploited and patched for under one US cent. The full NodeGoat benchmark run costs about 15 cents.

## The demo flow

1. Paste the URL of a small vulnerable Express app (or paste code in the "Paste code" tab).
2. Steps stream live beside a routing trace naming the model Nexus Auto picked for every call.
3. **Map** lists routes and risky calls with file and line.
4. **Triage** ranks the paths; the top finding moves on.
5. **Exploit** writes a proof-of-concept request and runs it in a Docker sandbox; evidence is shown.
6. **Patch** shows a small diff, rebuilds the sandbox, re-fires the same request. It now fails.
7. **Report** explains what was wrong, how it was proven, what changed.

## Architecture

| Step | Does | Who |
|---|---|---|
| 1 Ingest | Shallow clone, skip `node_modules`, cap files | Plain code |
| 2 Map | Tree-sitter finds routes, user input, risky calls (SQL, MongoDB, file paths, shell, eval), following named handlers and data-access methods across files. A light taint pass checks whether request input actually reaches each call (through assignments, destructuring and aliases, and across a data-access hop) | Plain code |
| 2b Scan | Static suites: dependency CVEs from lockfiles (npm, bun, pnpm, pip, Packagist) matched to OSV advisories (bundled snapshot plus live OSV lookup), with import reachability shown. No model calls, no repo code run | Plain code |
| 3 Triage | Scores each input-to-risky-call path | Fireworks Nexus Auto |
| 4 Exploit | Writes a proof-of-concept request | Fireworks Nexus Auto |
| 5 Verify | Runs target in Docker, fires request, judges logs | Plain code + small model |
| 6 Patch | Minimal diff, rebuild, re-fire | Fireworks Nexus Auto |
| 7 Report | Plain-language summary | Fireworks Nexus Auto |

Dependency CVEs are confirmed by advisory match against OSV with reachability shown, not exploited: a vulnerable pinned version is reported as a confirmed finding, and proofpatch does not run the vulnerable code to prove it. Advisory data comes from a bundled snapshot (`backend/proofpatch/advisories/osv_snapshot.json`, refreshed with `scripts/refresh_advisories.py <repo>`) plus a live OSV lookup for packages the snapshot does not cover; `OSV_OFFLINE=1` turns the live lookup off (the backend tests set it). The report and CLI always print what the scan covered ("1,091 packages from package-lock.json; 0 without advisory data (not checked); snapshot 2026-12-21") and list skipped lockfiles with the reason, so a package that could not be looked up is never shown as clean.

Each model step is its own call to `model="auto"`; the app logs the response's `model` field per step and shows it in the trace panel. Stack: Next.js UI with Tailwind and shadcn/ui, Python FastAPI worker, server-sent events, one JSON file per run in `runs/`. No database.

**Where proof happens.** Only runs on a machine with Docker (the author's laptop, and the demo video) reach the sandbox. Pasted code is saved as a one-file repo and goes through map, triage and exploit reasoning; a snippet is not a runnable app, so its findings show as "found, not yet proven". A public try-it link, if deployed, runs the same reasoning-only flow on a server with no Docker, never strangers' code, and shows a gallery of saved laptop runs that carry full sandbox proof.

## Setup

Requirements: Docker (running), Node 22+, Python 3.11+, [uv](https://docs.astral.sh/uv/), git.

```bash
git clone <this repo> && cd proofpatch
make check                 # verifies the toolchain
cp .env.example .env       # then add your Fireworks API key (never commit it)
make setup                 # python deps
make images                # pre-pull and pre-build Docker images (do this on good internet)
make smoke                 # runs the demo target under sandbox rules, fires a normal and an injected login
make nexus                 # one prompt to model="auto", prints which model answered
```

### Audit and prove from the command line

```bash
cd backend
uv run python -m proofpatch audit ../targets/vuln-express --patch     # demo app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-nest --patch        # NestJS app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-fastify --patch     # Fastify app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-hono --patch        # Hono app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-go-nethttp --patch  # Go net/http app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-go-gin --patch      # Go Gin app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-fastapi --patch     # FastAPI app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-flask --patch       # Flask app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-next --patch        # Next.js app: shell injection on GET /api/ping
uv run python -m proofpatch audit ../targets/vuln-remix --patch       # Remix app: shell injection on GET /api/ping
uv run python -m proofpatch audit ../targets/vuln-sveltekit --patch   # SvelteKit app: shell injection on GET /api/ping
uv run python -m proofpatch audit ../targets/vuln-nuxt --patch        # Nuxt app: shell injection on GET /api/ping
uv run python -m proofpatch audit ../targets/vuln-django --patch      # Django app: SQL injection on GET /api/users/search
uv run python -m proofpatch audit ../targets/vuln-laravel --patch     # Laravel app: SQL injection on GET /api/users/search
uv run python -m proofpatch audit ../targets/vuln-chain --patch       # Chain app: open redirect + SSRF proven as one attack chain
uv run python -m proofpatch audit ../workdir/nodegoat --patch         # NodeGoat (after make nodegoat-prepare)
uv run python -m proofpatch audit ../workdir/nodegoat --all --patch --events --label https://github.com/OWASP/NodeGoat
#   ^ the NodeGoat count: tries every exploitable finding, scores the run against NodeGoat's documented flaws,
#     and writes events.jsonl so the run can be copied into gallery/ and replayed on the page
# --exploit stops after the proof; --patch also fixes it and fires the same exploit again.
# Every run writes runs/<time>/result.json, routing.jsonl (model per call) and report.md.
```

`--exploit` copies the repo into the run folder, builds it into a throwaway image, starts it (plus Mongo if the app uses it) on a fresh internal network, and tries the top exploitable findings (`--top`, default 3) until one is proven. Everything is removed afterwards.

**What counts as proof.** The exploit plan names a *marker*: text that can appear in a response only if the payload ran, such as `pp1337` from `res.end('pp'+(7*191))`, or `admin` built by SQL from `char(97,100,109,105,110)`. A marker that appears anywhere in the request is rejected, so an app that echoes input cannot fake a proof. If no marker shows up, a small model judges the responses and logs; such results are labelled `judged`, never `marker`. A failed attempt is retried once with its evidence as feedback.

**What counts as fixed.** The model returns the fix as exact search-and-replace edits (applied all-or-nothing, only inside the repo copy; the diff shown is generated from them) plus a *normal-use check*: an ordinary request to the same route and a marker for success, such as a real login. The check must pass on the original app first, or it is rejected. The patched copy is rebuilt in a fresh sandbox and the saved exploit is fired again, request for request. Fixed means both: the exploit's marker is gone, and the normal-use check still passes, so deleting the route does not count. Patching runs only for marker proofs; a `judged` proof has no marker to re-fire against.

Limit: the re-fire replays the one exploit that worked. A fix that only blocks that payload would pass, so the prompt asks for the standard root-cause fix (parameterized queries, `parseInt` instead of `eval`), and the diff is always shown.

**The report.** Code fills in every fact: location, CWE and OWASP ASVS 5.0 tags, the proof requests, the evidence, the diff, and the before/after results. One Nexus call writes only the plain-language prose (what was wrong, how it was proven, what changed); if its reply is unusable, prose built from the same facts is used. Tags come from a fixed lookup by flaw class (`backend/proofpatch/standards.py`), checked against the OWASP ASVS repository at tag v5.0.0, never from a model:

| Flaw class | CWE | ASVS 5.0 |
|---|---|---|
| SQL injection | CWE-89 | v5.0.0-1.2.4 |
| NoSQL injection | CWE-943 | v5.0.0-1.2.4 |
| Server-side code injection (eval) | CWE-95 | v5.0.0-1.3.2 |
| OS command injection | CWE-78 | v5.0.0-1.2.5 |
| Path traversal | CWE-22 | v5.0.0-5.3.2 |
| Route only registered outside production | CWE-489 | v5.0.0-13.4.2 |

Findings that were found but not proven are listed as leads, marked "found, not yet proven"; paths judged unlikely carry no tag.

### Agent mode (CLI and MCP)

Prove a repo from macOS, Linux (x64 or arm64) or Windows (x64) with Node, without Docker or a Fireworks key: the CLI and MCP server are a Rust binary, published to npm, that talks to the public worker. `npx proofpatch prove <repo>` prints the verdict and exits 0 only when the flaw was proven and the fix held; `npx proofpatch mcp` exposes `prove`, `get_run`, `verify_receipt` and `health` as MCP tools for coding agents. See the [Agent mode docs](https://proofpatch.up.railway.app/docs#agent).

### The web worker

```bash
cd backend && uv run uvicorn proofpatch.server:app --port 8000     # binds 127.0.0.1
```

| Endpoint | Does |
|---|---|
| `POST /runs` | `{"source": "<public GitHub URL or local folder>"}` or `{"code": "<pasted code>"}`, optional `"mode": "full" \| "reason"`. Returns `run_id`. |
| `GET /runs/{id}/events` | Server-sent events: `run`, `step` (ingest, map, triage, exploit, verify, patch, report; start, done, skipped or error), `model` (one per Nexus call, with the model that served it), `attempt`, then `done` or `error`. Replays from the start, or from `Last-Event-ID`; finished runs replay from `events.jsonl`. |
| `GET /runs/{id}` | The run's result and report. |
| `GET /runs/{id}/receipt` | The signed receipt (zip) of a run proven by a marker; 409 for any other run, 503 without a signing key. |
| `GET /receipts/key` | The public key receipts are signed with (PEM). |
| `GET /runs` | Saved runs, newest first (the gallery). |
| `GET /health` | Whether the sandbox (Docker) is available, public mode, and whether a run is active (its id only on your own worker, never on the public one). |
| `POST /github/webhook` | GitHub App webhooks for PR Guard (`pull_request`, `check_run` re-run, `installation*`). Signature checked first; 503 unless PR Guard is configured. |
| `GET /guard/status?repo=<owner>/<name>` | Whether the proofpatch-guard App is installed on a repo and how many exploits are guarded there. |
| `POST /runs/{id}/pull-request` | Open the run's marker-proven, fixed patch as a PR. Requires a Clerk bearer token, connected GitHub account with repo write access, the App installation and worker P2 configuration. Optional `title` and `base`; stale hunk context is refused while unrelated changes in the same file are preserved, and retries return the existing PR. |

### Proof receipts

A run proven by a marker can be downloaded as a signed zip: `receipt.json` (flaw, verdict, commit, model calls, file hashes), `exploit.har` (requests and responses before and after the patch), `patch.diff` and `receipt.sig` (Ed25519). Check one offline:

```bash
cd backend
uv run python -m proofpatch verify <receipt.zip> --key <public key from GET /receipts/key>
```

The signature shows that proofpatch issued the record and nobody changed it; it does not re-run the exploit. The worker needs a signing key first: see [docs/DEPLOY.md](docs/DEPLOY.md#proof-receipts).

### PR Guard

Install the [proofpatch-guard](https://github.com/apps/proofpatch-guard) GitHub App on a repository (any account can). From then on every exploit the configured worker proves there by marker is guarded automatically when its run finishes (a run from the command line does not enroll exploits; run the repo again through the worker), and each pull request gets a `proofpatch / re-fire` check that fires every guarded exploit at the PR's base branch and at the tree a merge of the PR into that base would produce (so a branch that predates a fix already on the base is not reported as bringing the flaw back; a merge conflict is inconclusive) in a throwaway Railway sandbox:

- **came back** (blocked on the base, works on the branch): the check fails and a PR comment shows both responses and the run the exploit came from; mark `proofpatch / re-fire` as a required check to block the merge.
- **fixed by this PR** (works on the base, blocked on the branch): the check passes.
- **still open on the base** (works on both): neutral — not this PR's fault.
- **still failing** (blocked on both): the check passes.
- a side that could not be built or probed is **inconclusive**: neutral, with the reason.

It fails only on regressions. Re-running the check from GitHub runs it again. A push to a PR's base branch re-checks the open PRs targeting it at the new base commit, and the refreshed conclusion replaces the older check run on that head; closing a PR drops its queued checks. A repo with the App installed but no guarded exploits gets a neutral "No guarded exploits yet" check and no sandbox. Checks are capped at `GUARD_CHECKS_PER_HOUR` (default 6) per installation and `GUARD_CHECKS_PER_DAY` (default 40) in total; `/health` shows the active values under `limits`. State (installs, guarded exploits, check results) lives in Postgres on Railway (`guard-db`, declared in `.railway/railway.ts`); a check re-fires the saved requests with no model calls.

### The web page

```bash
cd frontend && bun install && bun dev                              # http://localhost:3000
```

Start the worker first. The page reads it from `NEXT_PUBLIC_WORKER_URL` (default `http://127.0.0.1:8000`). See [frontend/README.md](frontend/README.md).

### Saved demo runs

`gallery/` holds seventeen full runs: the demo app (SQL injection on `POST /login`), the NestJS app (SQL injection on `POST /login`, traced through controller → service → repository), the Fastify app (SQL injection on `POST /login` through `request.body`; run `20261221-160105-1885`), the Hono app (SQL injection on `POST /login` through `await c.req.json()`; run `20261221-160139-b38f`), the FastAPI app (SQL injection on `POST /login` through a Pydantic JSON body; run `20261218-183533-11c6`), the Flask app (SQL injection on `POST /login` through a JSON body; run `20261218-183608-1400`), the Next.js app (shell injection on `GET /api/ping`; run `20261220-200536-c576`), the Remix app (shell injection on `GET /api/ping` through `new URL(request.url).searchParams`; run `20261221-161929-7001`), the SvelteKit app (shell injection on `GET /api/ping` through `event.url.searchParams`; run `20261221-161722-d826`), the Nuxt app (shell injection on `GET /api/ping` through `getQuery(event)`; run `20261221-162405-4771`), the Go net/http app (SQL injection on `POST /login` through `json.NewDecoder(r.Body)`; run `20261221-164748-854d`), the Go Gin app (SQL injection on `POST /login` through `c.ShouldBindJSON`; run `20261221-165034-3356`), the Django app (SQL injection on `GET /api/users/search/`; run `20261220-200656-493b`), the Laravel app (shell injection on `POST /api/ping`; run `20261220-200940-7374`), the chain app (an open redirect on `GET /go` and an SSRF on `GET /preview` proven as one attack chain; run `20261222-223752-e379`), OWASP NodeGoat (server-side JS injection via `eval` on `POST /contributions`), and the NodeGoat count (every exploitable finding tried: 5 paths tried, 4 exploits confirmed by marker — `eval` on `POST /contributions`, `$where` and `find` on `GET /allocations/:userId`, `findOne` on `POST /signup` — with the eval patched and re-attacked; against NodeGoat's documented benchmark, 2 of 2 in-scope flaws proven). The demo, NestJS, Fastify, Hono, FastAPI, Flask and chain runs were recorded on a laptop with Docker, the Next.js, Django and Laravel runs on the public worker's sandbox. Every framework run was proven and fixed. Each folder keeps only what a replay needs (`events.jsonl`, `result.json`, `report.md`, `routing.jsonl`), so the public link can replay every step, model call, proof and diff without running anything. The gallery lists these first; the public worker lists only these, never other visitors' runs.

One run at a time. GitHub URLs may point at a folder: `https://github.com/<owner>/<repo>/tree/<branch>/<folder>`. Pasted code always runs in `reason` mode: map, triage and a proposed proof for the top lead, never executed, so its findings stay "found, not yet proven".

`PUBLIC_MODE=1` is for the public try-it link (setup: [docs/DEPLOY.md](docs/DEPLOY.md)). Only public `https://github.com/` URLs or pasted code are accepted, and each visitor gets `RUNS_PER_HOUR` runs (default 5).

- **Full sandbox runs only for prepared targets:** the demo app, the NestJS app, the Fastify app, the Hono app, the Next.js app, the Remix app, the SvelteKit app, the Nuxt app, the Go net/http app, the Go Gin app, the FastAPI app, the Flask app, the Django app, the Laravel app and OWASP NodeGoat, listed in `backend/proofpatch/targets.py`. `scripts/public_prepare.sh` builds each target's image once on the server at a pinned commit. A public run starts from that image and only copies the source in, original or patched, with no network and no step of the repo's Dockerfile.
- **Any other public repo, with `REMOTE_SANDBOX=1`:** proven on a throwaway Railway sandbox created for the run and destroyed when it ends. The repo's own build steps run there, never on the worker. Without it, other repos are `reason` mode, like all pasted code: no visitor's code is ever built or run.
- **Limits on runs:** `RUNS_PER_HOUR` per visitor (default 5) for every run, plus `FULL_RUNS_PER_HOUR` per visitor (default 2) and `FULL_RUNS_PER_DAY` across all visitors (default 30) on sandbox runs to cap Nexus spend. On the Railway worker these three are repository variables applied by the deploy, and `/health` reports the active values under `limits`. Every run stops after `RUN_TIMEOUT_S` (default 1200).
- **Patches touch source only:** they may only edit source files, never the Dockerfile or `package.json`.

`FRONTEND_ORIGIN` sets the allowed page origin (default `http://localhost:3000`). From the command line, `--mode reason` reasons only, and `-` reads pasted code from stdin.

### OWASP NodeGoat (benchmark target)

```bash
make nodegoat-prepare      # clone NodeGoat at a pinned commit, pull mongo:4.4, build the image (needs internet)
make nodegoat-up           # Mongo + NodeGoat on an internal Docker network, seeded with NodeGoat's own data
make nodegoat-smoke        # logs in as user1 from a probe container on that network
make nodegoat-down
```

NodeGoat is not vendored: it is cloned into the git-ignored `workdir/`. It runs with no internet access and nothing published to the host; requests come from a probe container on the same internal network.

## Sandbox rules

Targets run on an internal Docker network with no internet access and no ports published to the host (requests come from a probe container on that network), with a 256 MB memory limit, a read-only filesystem, all capabilities dropped, and a 60-second timeout. Images are built ahead of time so a demo run needs only the Nexus calls online.

## Limits

- JavaScript and TypeScript: Express, Fastify (route objects, plugins with `prefix`, request input from `request.body`/`query`/`params`/`headers`), Hono (`app.get`/`post`/`on`, sub-apps mounted with `app.route`, input from `c.req.query`/`param`/`json`/`text`/`parseBody`/`header`), NestJS, Next.js (App Router `app/**/route.ts` handlers and Pages Router `pages/api/**` routes; input from `request.nextUrl`, `request.json()`/`formData()`, `req.body`/`req.query` and dynamic route params; Server Actions (`"use server"` modules and function-level directives) are mapped with their arguments as attacker-controlled input and stay "found, not yet proven" (Next.js invokes them with a build-generated `Next-Action` id, so there is no URL to fire at); `middleware.ts` is recorded as a guard on the routes its `matcher` covers, scoped to its app directory), Remix (`app/routes/**` flat routes: `loader` is GET, `action` is POST; input from `new URL(request.url).searchParams`, `request.json()`/`formData()`/`text()` and `params`), SvelteKit (`src/routes/**/+server.ts` exporting `GET`/`POST`/...; input from `event.url.searchParams`, `event.request.json()`/`formData()`/`text()` and `event.params`), and Nuxt (`server/api/**`, `server/routes/**` with `.get`/`.post`/... method suffixes and `defineEventHandler`; input from `getQuery`, `readBody`, `getRouterParam`, `getHeader` and the other Nitro helpers). Python: FastAPI, Flask and Django (URLconf `path`/`re_path`/`include`, function and class-based views with `as_view()` method maps, DRF `router.register` viewsets; input from `request.GET`/`POST`/`body`/`headers`/`data`/`query_params` and path converters, with `<int:>`/`<uuid:>` treated as safe). Go: net/http (`http.HandleFunc`, `ServeMux.HandleFunc`), Gin (`r.GET`, `r.Group`), Echo (`e.GET`, `e.Group`), Fiber (`app.Get`, `app.Group`), Chi (`r.Get`, `r.Route`) and gorilla/mux (`HandleFunc(...).Methods`, `PathPrefix(...).Subrouter`); input from `r.FormValue`, `r.URL.Query().Get`, `r.Header.Get`, `r.PathValue`, `json.NewDecoder(r.Body).Decode`, Gin/Echo/Fiber context accessors (`c.Query`, `c.Param`, `c.ShouldBindJSON`, `c.BodyParser`) and `mux.Vars`; sinks: `database/sql` and GORM queries (`sql`), `os/exec` (`shell`), file functions (`path`), `http.Get`/clients (`ssrf`), `http.Redirect` (`open_redirect`) and raw response writes/`template.HTML` (`xss`); the sandbox builds the app from `go.mod` with `golang:1.22-bookworm` (`go mod download` offline-cached, `CGO_ENABLED=0`). PHP: Laravel (`Route::get`/`post`/..., `resource`/`apiResource`, `prefix`/`middleware` groups, controller actions resolved through `use` imports and the `app/Http/Controllers` convention; input from `$request->input`/`query`/`all`/`json`/..., `request()`, superglobals and route parameters; sinks: `DB::raw`/`select`/`statement`, `->whereRaw`/`selectRaw`/..., `exec`/`shell_exec`/`system`, `eval`/`unserialize`, `Blade::render`, file functions; middleware names are recorded as guards). All are mapped, triaged, proven in the sandbox and fixed. A repo whose mapped candidates are all one language runs in that language's sandbox: its own Dockerfile, or a generated image — `python:3.12-slim` that installs `requirements.txt` (or `pyproject.toml`) and starts `uvicorn`/`flask` (Django runs `manage.py migrate` then `runserver` with a wrapper settings module that points SQLite at `/tmp` and allows the sandbox host), or `php:8.3-cli` with Composer (`artisan migrate` then `artisan serve`, writable `storage/` and `bootstrap/cache` tmpfs mounts); the app may sit in a subfolder (for example `backend/app/main.py`). A mixed-language repo runs one app (JavaScript if it has any findings, else Python, PHP, then Go) and leaves the other languages' findings "found, not yet proven". FastAPI/Flask apps need a module-level `app = FastAPI(...)` or `app = Flask(...)` instance to start in the sandbox (routes inside app factories are mapped, but a factory-only app is not started); Django needs `manage.py`; Laravel needs `artisan`. Other Python and PHP frameworks are not supported yet. Pasted code is treated as JavaScript.
- Up to **200 files** per repo (`MAX_FILES`); larger repos are truncated.
- At most 15 candidate paths per run go to Nexus for triage (`MAX_TRIAGE`), most dangerous first.
- Route discovery is by origin, not name (`express()`, `express.Router()`, aliases, imports, exports, mounts with full URL paths, `.route()` chains, `http(s).createServer`, environment checks, and helper functions that receive an app or router as a parameter). NestJS routes are discovered too (`@Controller` classes with `@Get`/`@Post`/... methods from `@nestjs/common`, joined with `setGlobalPrefix`). `@Body`/`@Param`/`@Query`/`@Headers`/`@Req`/`@Ip`/`@Session`/`@UploadedFile` parameters (including destructured ones) are user input; `Parse*Pipe` (incl. `ParseUUIDPipe`) and class/method `@UsePipes` coercions are treated as safe; class-validator `@IsInt`/`@IsNumber`/`@IsBoolean`/`@IsEnum`/`@IsUUID` DTO fields are trusted only when a `ValidationPipe` is active (global `useGlobalPipes`, class/method `@UsePipes`, or on the parameter), and string validators stay tainted (`@IsString`, and also `@IsEmail`/`@Matches`, whose patterns can still allow a quote). `@UseGuards(...)` is recorded on the finding and shown to triage. `this.service.method()` and `this.method()` calls are followed up to 3 hops, through constructor injection, `@Inject` tokens and interface types resolved via `@Module` providers (expanded under NestJS validation, DI and ORM provenance below). Modules resolve across `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx` and `index` files. Pattern tests: `backend/tests/route_repo/`.
- The map follows calls up to 3 hops to attribute a sink (NestJS `this.service.method()`/`this.method()`, Express `require()` and `new Class(db)`); calls between functions are followed further for return-value propagation, up to `MAX_CALL_DEPTH` (8), and reaching a bound marks the path partial. Taint is a heuristic, and triage still reads the code. Within a function it is statement-ordered and keyed by scope-qualified symbols (not bare names): a safe reassignment kills taint, a tainted reassignment replaces it, an unresolved call return is recorded as **unknown** (never as safe), `if`/`else` and conditional expressions merge states conservatively, and nested function bodies are analysed independently instead of being attributed to the enclosing handler. Python follows the same semantics (function/comprehension scopes, `global`/`nonlocal`, tuple unpacking, subscripts). SQL sinks are gated by receiver provenance (`db.query`/`cursor.execute`/sqlalchemy `text()` are sinks; `element.query()`/`response.text()` are not), and numeric `+`/`%` no longer counts as string building. Each finding carries structured provenance steps and split confidence dimensions (discovery, flow, sink, mitigation) as additive, schema-versioned fields (`schema_version` `1.2` for current mapper records; introduced in `1.1`); triage receives them as facts, not as a verdict. Loops are solved with a bounded fixed point (the body is re-analysed with the joined state until the abstract state stops changing, at most `MAX_LOOP_ITERATIONS` = 8 passes) and each function has a transfer-operation budget (`ANALYSIS_BUDGET` = 50 000); `if`/`else`, conditional expressions, `switch`/`match`, `try`/`catch`/`finally` and `break`/`continue` merge states conservatively, and code after an unconditional `return`/`throw`/`raise` is treated as unreachable. When a loop does not converge or the budget is exhausted the function is marked **partially analysed** (`analysis_partial` / `partial_reasons` on the path and sink, `metrics.budgets.analysis_partial` and `partial_functions` in the run record, shown in the report and the triage prompt) — never silently treated as safe or converged. Calls between functions are followed in both languages with the same semantics: arguments are evaluated at the call site and bound positionally, by keyword, from defaults, rest/`*args`/`**kwargs` and destructuring; return values carry taint back to the caller; imported functions (ESM default/named/namespace, CommonJS, re-exports and barrel files) and Python `from … import`/module functions, `self.method` and simple `obj.method` class calls resolve; analysis is context-sensitive per argument signature (two routes calling one service do not leak taint into each other) and cycle-safe. Call-chain bounds are `MAX_HOPS` (3 for sink attribution), `MAX_CALL_DEPTH` (8), `MAX_CONTEXTS_PER_FUNCTION` (20) and `MAX_CALL_EDGES` (20 000); reaching any of them marks the affected path/run partial and records a reason. Route discovery and the mapper share one JS/TS module resolver (`jsresolver.py`), which reports ambiguous candidates instead of guessing; the Python resolver is independent. Python framework coverage: FastAPI `Annotated[..., Depends(...)]` / `Security(...)`, direct `Depends`/`Security`, nested dependencies, callable dependency classes (their `self.<field>` values are tracked), and route/app/router/`include_router` dependencies are resolved and recorded as dependency facts (`request_derived`, `authenticated_principal`, `authorization_decision`, `database_session`, `service_object`, `unknown_dependency_result`, or `unresolved`); a dependency is never treated as a sanitizer, authentication never suppresses an injection finding, and an unresolved dependency keeps the value `unknown`. Framework symbols are resolved by import provenance, not spelling: Flask `request` import/assignment/module/re-export aliases are recognised and a lookalike named `request` is not input; FastAPI `Request`/`Depends`/constructor aliases resolve. Flask routes cover decorators, `add_url_rule`, `Blueprint.add_url_rule`, `MethodView.as_view`, nested blueprints, app factories, multiple methods and converters; FastAPI covers decorators, `add_api_route`, WebSockets, nested routers and app factories, with dynamic route paths marked low-confidence/unresolved. Python taint covers dict/list construction and unpacking, `**kwargs`, tuple unpacking, attribute/subscript writes, comprehensions, f-strings/`%`/`.format()` (formatting is propagation, not proof), `await`, closures, `global`/`nonlocal`, `os.path.join`/`pathlib` and uploaded filenames. Shell semantics distinguish `shell=True` (and `os.system`/`popen`) from argument vectors or string commands with shell disabled, which are not shell injection. Known gaps: Python `__init__.py` re-export chains are not resolved (namespace-package imports such as `from ns import svc` without an `__init__.py` are); Pydantic model fields are tainted as a whole (validation is not treated as sanitization); option/argument injection for list-form subprocess calls is not mapped; Flask `view_functions` string endpoints without a `view_func` are not resolved.
- NestJS validation, DI and ORM provenance: `useGlobalPipes(new ValidationPipe(...))` is tied to the app instance and its module graph, so it only protects controllers reachable from that app (a pipe on a second app or in a test/e2e bootstrap does not count); controller/method/parameter `@UsePipes` and pipes stay route-specific, and a custom pipe is unresolved rather than assumed safe. `ValidationPipe` options (`transform`, `whitelist`, `forbidNonWhitelisted`) do not make `@IsString` fields safe; `@IsInt`/`@IsNumber`/`@IsBoolean`/`@IsEnum`/`@IsUUID` fields are trusted only under an active pipe, and TypeScript types alone never sanitize. The provider graph supports `useClass`, `useExisting`, `useValue`, `useFactory` (sync and async, `inject` arrays), string/symbol/class tokens, `@Optional`, `@Global()` modules, imported/exported/re-exported modules, `forwardRef`, dynamic-module imports and bare class providers; a provider that is not exported to the controller's module is not guessed, a dynamic factory is recorded as unresolved, and a provider constructing a DB client (`DataSource`, `PrismaClient`, `Pool`, `Database`, `Knex`, `Sequelize`, ...) is a sink rather than a service hop. ORM receiver provenance recognises TypeORM (`query`, `createQueryBuilder().where/andWhere/...` with a non-literal SQL fragment; literal SQL with bound parameters is not flagged), Prisma (`$queryRawUnsafe`, `$executeRawUnsafe`, `Prisma.raw`; `$queryRaw` tagged templates are parameterised), Knex raw builders (`raw`, `whereRaw`, `orderByRaw`, ...), Sequelize (`query`, `literal`), Mongoose models and direct clients. Route mapping resolves ESM, barrel/re-export, namespace and CommonJS handlers, records routes whose handler cannot be resolved (`unresolved_handlers`) instead of dropping them, follows decorated methods inherited from controller base classes (class guards included), and applies `setGlobalPrefix` with URI `@Version(...)`/`defaultVersion` paths. Known gaps: header/media-type versioning does not change the path (as in Nest), Express middleware registration order is not modelled, and dynamic route registration is reported as `<dynamic>` without handler analysis.
- Shared IR, evidence states and patch verification: every result carries `schema_version` `1.2` and an additive `ir` document with deterministic content-derived IDs for Repository, Application, Route, Function, Source, Sink, DataflowEdge, SecurityControl and FindingCandidate records (location, extraction rule/adapter, confidence and unresolved reasons on every fact). Findings have a stable `fingerprint` (route, files, sink kind/call, via and source expressions; line numbers excluded) and an explicit `evidence_state` (`candidate → strong_candidate → attempted → proven / inconclusive → fix_attempted → exploit_blocked → regression_passed → fix_verified`); a model judgement never upgrades a finding to `proven`. Exploit runs use a harness-generated per-run arithmetic nonce: when the model makes the server compute the challenge result as the marker, the proof is recorded as `nonce_bound`/`proof_binding: nonce`; code-execution families (`eval`, `shell`) require a nonce-bound marker (a model-chosen string is rejected), while data-injection families keep the fresh-instance baseline re-check for legacy markers and are labelled `marker_baseline`. Patch verification is a bundle: original payload replay, expanded family-specific payload variants (5 SQL, 4 NoSQL, 4 eval, 4 shell, 5 path encodings; fallback mutation for opaque values) fired on the patched app, normal-use regression on the original and patched app, related-route reachability checks for routes sharing the proven handler or sink file, and diff review (source-only, non-empty, route still usable). Outcomes are explicit (`root_cause_verified`, `blocked_original_payload`, `functional_regression_failed`, `patch_build_failed`, `verification_inconclusive`, `exploit_still_reproduces`) and `root_cause_verified` is claimed only when the original payload and all variants are blocked, normal use still passes, related routes still answer and the route is usable; reports state what was tested and what was not (an empty `not_tested` when related routes were checked). Old saved runs are migrated on read (`migrate_result`), existing keys preserved. Sandbox probes run read-only, non-root (`--user 1000:1000`) with a hard timeout; the app has a read-only root, a 64 MB `/tmp` tmpfs, `--internal` network, dropped capabilities, no-new-privileges, pid/memory limits with swap disabled (`--memory-swap` equal to `--memory`), size-limited service tmpfs (Mongo data 256 MB), and no host mounts/socket. Docker builds follow a deny-by-default network policy: prepared targets and the final app image build with `--network none`; a simple/generated Dockerfile is split into a manifest-only dependency-fetch stage and an offline app build. The fetch stage runs with Docker's default build network (its purpose is to download packages; the worker does not restrict which hosts it can reach), copies only manifests (a `requirements/` directory only if it holds nothing but requirement files), accepts only plain package-manager install commands (no shell substitutions, pipes, redirects, local-path or editable pip installs), and strips the root `package.json`'s lifecycle scripts before installing, so no repository code runs with network; dependency install scripts (e.g. native modules fetching prebuilt binaries) still run. The app stage (`FROM <deps image>`, the source copy, the root package's lifecycle hooks, any build step) runs with `--network none`. `CMD`/`ENTRYPOINT`/`EXPOSE` declared before the split are kept, and generated Dockerfiles live outside the source tree so a patched copy builds the same way. Dockerfiles that cannot be split (multi-stage, install after `COPY . .`, or a generated `pyproject.toml` install) are tried offline first and refused unless `SANDBOX_BUILD_NETWORK=allow` is set explicitly for a full network build. The policy is read by the worker (which sends `--network` to the Docker daemon), not by the build containers: local/worker builds default to deny, while a throwaway remote sandbox (`REMOTE_SANDBOX=1`) defaults to allow because it exists to build an arbitrary repo's own Dockerfile (set `SANDBOX_BUILD_NETWORK=deny` on the worker to forbid that; the deploy workflow writes the repository variable to `/root/.sandbox_build_network`). Adversarial vectors (mounted secrets, Docker socket, outbound/metadata network, process flood, disk fill, hang, marker spoofing, cross-run files) are listed in `backend/tests/adversarial/manifest.json` and checked by `test_task11_sandbox.py`. Sandbox/probe failures are recorded separately from exploit failures (`failure_kind`/`error_kind`).
- Vulnerability families beyond injection (Task 12): SSRF (`fetch`, Axios, got, needle, undici, Node `http(s)`; `requests`, `httpx` incl. `Client`/`AsyncClient` sessions, `urllib`, `aiohttp`), open redirect (Express `res.redirect`, Flask/Werkzeug `redirect`, FastAPI/Starlette `RedirectResponse`), raw-HTML XSS (`res.send`/`write`/`end` of non-object values, `Markup`, `HTMLResponse`), server-side template injection (EJS/Pug/Handlebars/Nunjucks/lodash template compile of request input, `render_template_string`, Jinja `Template`/`from_string`), unsafe deserialization (`node-serialize`, `pickle`/`dill`/`marshal`, `jsonpickle`, `yaml.load` without a safe loader) and prototype pollution (lodash `merge`/`set`/`defaultsDeep`, `object-path`, `dot-prop`, `deepmerge`). Each is tagged with its CWE/ASVS entry and a plain-language explanation, and is reported only when the argument is dynamic, tainted or unknown: a fixed URL, a local redirect, a JSON response, a literal template with request data, `JSON.parse`, `SafeLoader` or a merge of a constant object is not a finding. Proofs never need outbound network: SSRF plans may target only a hardened canary container on the sandbox's internal network (any other destination is rejected unfired; reflected or blind via the canary's access log), an open redirect is proven only by a 3xx `Location` to `redirect.proofpatch.invalid/<token>`, and XSS only by a raw token-bearing tag in an HTML response. SSTI and deserialization require the harness nonce like eval/shell. Patch verification swaps the proof value for five bypass variants per family (host case, trailing dot, userinfo, `//`, `/\`, tag/case/attribute breakout, template delimiters). Prototype pollution has no generic oracle and uses the marker + fresh-baseline path; deserialization and prototype pollution have no payload variants, so their fixes can reach `blocked_original_payload` but not `root_cause_verified`. Template-output XSS (an engine with autoescape off) is not mapped.
- Regression checks: `backend/tests/fixtures/safe_manifest.json` holds labelled safe / vulnerable / ambiguous fixtures for both mappers; `benchmarks.py` scores them (`score_manifest`) and carries manifests for the four targets (`TARGETS`, `score_static`). Every run records §14.1 metrics in `result.json` → `metrics` (phase wall-clock, mapper nodes/handlers/hops, model calls/retries/tokens, sandbox build/up time, budget exhaustion) and shows them in the report. `scripts/perf_baseline.py --check` runs in CI and fails when mapping time or candidate counts regress beyond the recorded tolerance on the targets (and NodeGoat/immich when checked out under `workdir/`).
- TypeScript `paths` aliases other than baseUrl-style folder imports (`src/...`), Express middleware/auth context are not mapped yet (NestJS guards are; they are recorded, not evaluated). NestJS `RouterModule` prefixes and global guards (`APP_GUARD`, `useGlobalGuards`) are not mapped yet either; URI versioning, `@InjectRepository`, TypeORM query-builder fragments and Prisma raw-query APIs are (see above).
- Public repos only. When P2 is configured, a signed-in GitHub collaborator with write access can open the proven, fixed patch as a pull request through the App; setup is in [docs/DEPLOY.md](docs/DEPLOY.md). proofpatch does not merge it.
- Pasted code is never run. On the public link the prepared targets run on the worker's sandbox and any other public repo runs on a throwaway Railway sandbox (`REMOTE_SANDBOX=1`), or is reasoned about only when that is off: its findings are then "found, not yet proven". The public link also has the same file cap, a few runs an hour per visitor, a daily cap on sandbox runs, and keeps the Nexus key on the server.

## Repo layout

```
backend/    FastAPI worker + pipeline (Python)
frontend/   Next.js UI (Tailwind, shadcn/ui)
targets/    Deliberately vulnerable demo apps (never deploy)
scripts/    Setup and smoke-check scripts
runs/       Per-run JSON output (git-ignored)
docs/       Notes
```

## Build log

The day-by-day log of what was built and how it was tested is in [BUILD_LOG.md](BUILD_LOG.md).

## Prior work and AI disclosure

- **Prior work:** ideas (pipeline design, using Tree-sitter for code mapping, Docker-based exploit checking) carry over from the author's earlier AIZEN capstone. **No code was copied**; everything here was written fresh after the buildathon began.
- **AI assistance:** the code was written with Claude Code running through Fireworks Nexus, on the Nexus Auto (open and closed models) option.

## Credits

Libraries: FastAPI, Uvicorn, sse-starlette, httpx, docker (Python SDK), tree-sitter, tree-sitter-javascript, tree-sitter-typescript, tree-sitter-python, tree-sitter-php, tree-sitter-go, python-dotenv, pydantic, Next.js, React, Tailwind CSS, shadcn/ui, Satori and resvg (brand files and share cards), Express, better-sqlite3. Fonts: Geist and IBM Plex Mono (SIL OFL).
Models: served via Fireworks Nexus Auto. The saved runs' traces show it routing to `deepseek-v4p1-flash` (ultrafast builds), `glm-5p3` and `glm-5p3-flash`.
Infrastructure: Docker, Node.js, Python, uv, MongoDB.
Benchmark target: [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) (Apache-2.0), cloned at run time, not included in this repo.

## License

MIT
