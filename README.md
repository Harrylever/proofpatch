# proofpatch

**Paste a GitHub repo. Agents read the code, find a real exploit path, prove it in a Docker sandbox, write a patch, and prove the patch works by firing the same exploit again.**

Entry for the Fireworks Ultra-fast Buildathon, Indie track, open-weight-only model option.

> Status: all 7 steps run from the command line and through the web worker (FastAPI, streaming each step over server-sent events). The web page (Next.js) runs a full audit live and replays saved runs. See the [build log](BUILD_LOG.md).

## Why

Small teams ship with no security review, and scanners bury them in warnings nobody can tell are real. proofpatch only reports what it has exploited, and only calls a fix good if the same exploit then fails.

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
| 3 Triage | Scores each input-to-risky-call path | Fireworks Nexus Auto |
| 4 Exploit | Writes a proof-of-concept request | Fireworks Nexus Auto |
| 5 Verify | Runs target in Docker, fires request, judges logs | Plain code + small model |
| 6 Patch | Minimal diff, rebuild, re-fire | Fireworks Nexus Auto |
| 7 Report | Plain-language summary | Fireworks Nexus Auto |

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
uv run python -m proofpatch audit ../targets/vuln-fastapi --patch     # FastAPI app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-flask --patch       # Flask app: SQL injection on POST /login
uv run python -m proofpatch audit ../targets/vuln-next --patch        # Next.js app: shell injection on GET /api/ping
uv run python -m proofpatch audit ../targets/vuln-django --patch      # Django app: SQL injection on GET /api/users/search
uv run python -m proofpatch audit ../targets/vuln-laravel --patch     # Laravel app: SQL injection on GET /api/users/search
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

### The web worker

```bash
cd backend && uv run uvicorn proofpatch.server:app --port 8000     # binds 127.0.0.1
```

| Endpoint | Does |
|---|---|
| `POST /runs` | `{"source": "<public GitHub URL or local folder>"}` or `{"code": "<pasted code>"}`, optional `"mode": "full" \| "reason"`. Returns `run_id`. |
| `GET /runs/{id}/events` | Server-sent events: `run`, `step` (ingest, map, triage, exploit, verify, patch, report; start, done, skipped or error), `model` (one per Nexus call, with the model that served it), `attempt`, then `done` or `error`. Replays from the start, or from `Last-Event-ID`; finished runs replay from `events.jsonl`. |
| `GET /runs/{id}` | The run's result and report. |
| `GET /runs` | Saved runs, newest first (the gallery). |
| `GET /health` | Whether the sandbox (Docker) is available, public mode, and the active run. |

### The web page

```bash
cd frontend && bun install && bun dev                              # http://localhost:3000
```

Start the worker first. The page reads it from `NEXT_PUBLIC_WORKER_URL` (default `http://127.0.0.1:8000`). See [frontend/README.md](frontend/README.md).

### Saved demo runs

`gallery/` holds six full runs recorded on a laptop with Docker: the demo app (SQL injection on `POST /login`), the NestJS app (SQL injection on `POST /login`, traced through controller → service → repository), the FastAPI app (SQL injection on `POST /login` through a Pydantic JSON body; run `20261218-183533-11c6`), the Flask app (SQL injection on `POST /login` through a JSON body; run `20261218-183608-1400`), OWASP NodeGoat (server-side JS injection via `eval` on `POST /contributions`), and the NodeGoat count (every exploitable finding tried: 2 of 2 in-scope flaws proven by marker — `eval` on `POST /contributions` and `$where` on `GET /allocations/:userId` — with the eval fixed). All were proven and fixed. Each folder keeps only what a replay needs (`events.jsonl`, `result.json`, `report.md`, `routing.jsonl`), so the public link can replay every step, model call, proof and diff without running anything. The gallery lists these first; the public worker lists only these, never other visitors' runs.

One run at a time. GitHub URLs may point at a folder: `https://github.com/<owner>/<repo>/tree/<branch>/<folder>`. Pasted code always runs in `reason` mode: map, triage and a proposed proof for the top lead, never executed, so its findings stay "found, not yet proven".

`PUBLIC_MODE=1` is for the public try-it link (setup: [docs/DEPLOY.md](docs/DEPLOY.md)). Only public `https://github.com/` URLs or pasted code are accepted, and each visitor gets `RUNS_PER_HOUR` runs (default 5).

- **Full sandbox runs only for prepared targets:** the demo app, the NestJS app, the Next.js app, the FastAPI app, the Flask app, the Django app, the Laravel app and OWASP NodeGoat, listed in `backend/proofpatch/targets.py`. `scripts/public_prepare.sh` builds each target's image once on the server at a pinned commit. A public run starts from that image and only copies the source in, original or patched, with no network and no step of the repo's Dockerfile.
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

- JavaScript and TypeScript: Express, NestJS and Next.js (App Router `app/**/route.ts` handlers and Pages Router `pages/api/**` routes; input from `request.nextUrl`, `request.json()`/`formData()`, `req.body`/`req.query` and dynamic route params; Server Actions (`"use server"` modules and function-level directives) are mapped with their arguments as attacker-controlled input and stay "found, not yet proven" (Next.js invokes them with a build-generated `Next-Action` id, so there is no URL to fire at); `middleware.ts` is recorded as a guard on the routes its `matcher` covers, scoped to its app directory). Python: FastAPI, Flask and Django (URLconf `path`/`re_path`/`include`, function and class-based views with `as_view()` method maps, DRF `router.register` viewsets; input from `request.GET`/`POST`/`body`/`headers`/`data`/`query_params` and path converters, with `<int:>`/`<uuid:>` treated as safe). PHP: Laravel (`Route::get`/`post`/..., `resource`/`apiResource`, `prefix`/`middleware` groups, controller actions resolved through `use` imports and the `app/Http/Controllers` convention; input from `$request->input`/`query`/`all`/`json`/..., `request()`, superglobals and route parameters; sinks: `DB::raw`/`select`/`statement`, `->whereRaw`/`selectRaw`/..., `exec`/`shell_exec`/`system`, `eval`/`unserialize`, `Blade::render`, file functions; middleware names are recorded as guards). All are mapped, triaged, proven in the sandbox and fixed. A repo whose mapped candidates are all one language runs in that language's sandbox: its own Dockerfile, or a generated image — `python:3.12-slim` that installs `requirements.txt` (or `pyproject.toml`) and starts `uvicorn`/`flask` (Django runs `manage.py migrate` then `runserver` with a wrapper settings module that points SQLite at `/tmp` and allows the sandbox host), or `php:8.3-cli` with Composer (`artisan migrate` then `artisan serve`, writable `storage/` and `bootstrap/cache` tmpfs mounts); the app may sit in a subfolder (for example `backend/app/main.py`). A mixed-language repo runs the JavaScript app and leaves the other languages' findings "found, not yet proven". FastAPI/Flask apps need a module-level `app = FastAPI(...)` or `app = Flask(...)` instance (no app factories); Django needs `manage.py`; Laravel needs `artisan`. Other Python and PHP frameworks are not supported yet. Pasted code is treated as JavaScript.
- Up to **200 files** per repo (`MAX_FILES`); larger repos are truncated.
- At most 15 candidate paths per run go to Nexus for triage (`MAX_TRIAGE`), most dangerous first.
- Route discovery is by origin, not name (`express()`, `express.Router()`, aliases, imports, exports, mounts with full URL paths, `.route()` chains, `http(s).createServer`, environment checks, and helper functions that receive an app or router as a parameter). NestJS routes are discovered too (`@Controller` classes with `@Get`/`@Post`/... methods from `@nestjs/common`, joined with `setGlobalPrefix`). `@Body`/`@Param`/`@Query`/`@Headers`/`@Req`/`@Ip`/`@Session`/`@UploadedFile` parameters (including destructured ones) are user input; `Parse*Pipe` (incl. `ParseUUIDPipe`) and class/method `@UsePipes` coercions are treated as safe; class-validator `@IsInt`/`@IsNumber`/`@IsBoolean`/`@IsEnum`/`@IsUUID` DTO fields are trusted only when a `ValidationPipe` is active (global `useGlobalPipes`, class/method `@UsePipes`, or on the parameter), and string validators stay tainted (`@IsString`, and also `@IsEmail`/`@Matches`, whose patterns can still allow a quote). `@UseGuards(...)` is recorded on the finding and shown to triage. `this.service.method()` and `this.method()` calls are followed up to 3 hops, through constructor injection, `@Inject` tokens and interface types resolved via `@Module` providers. Modules resolve across `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx` and `index` files. Pattern tests: `backend/tests/route_repo/`.
- The map follows calls up to 3 hops into data-access methods (NestJS `this.service.method()`/`this.method()`, Express `require()` and `new Class(db)`); deeper flows are not traced. Taint is traced within a function and carried across hops (including known-safe DTO fields); it is a heuristic, and triage still reads the code.
- TypeScript `paths` aliases other than baseUrl-style folder imports (`src/...`), Express middleware/auth context, SSRF and open-redirect sinks are not mapped yet (NestJS guards are; they are recorded, not evaluated). NestJS URI versioning (`@Version`, `enableVersioning`), `RouterModule` prefixes, global guards (`APP_GUARD`, `useGlobalGuards`), `@InjectRepository` and the usual TypeORM `createQueryBuilder().where(...)` and Prisma `$queryRawUnsafe` sinks are not mapped yet either.
- Public repos only; the patch is shown as a diff, not opened as a pull request.
- Pasted code is never run, and on the public link neither is any repo except the prepared targets: their findings are "found, not yet proven". The public link also has the same file cap, a few runs an hour per visitor, a daily cap on sandbox runs, and keeps the Nexus key on the server.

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
- **AI assistance:** the code was written with an AI coding agent (Claude Code). <!-- TODO: before submitting, state exactly which agent and that it ran through Fireworks Nexus, as the waiver asks. -->

## Credits

Libraries: FastAPI, Uvicorn, sse-starlette, httpx, docker (Python SDK), tree-sitter, tree-sitter-javascript, tree-sitter-typescript, tree-sitter-python, tree-sitter-php, python-dotenv, pydantic, Next.js, React, Tailwind CSS, shadcn/ui, Satori and resvg (brand files and share cards), Express, better-sqlite3. Fonts: Geist and IBM Plex Mono (SIL OFL).
Models: served via Fireworks Nexus Auto (the actual model names seen in traces will be listed here after kickoff).
Infrastructure: Docker, Node.js, Python, uv, MongoDB.
Benchmark target: [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) (Apache-2.0), cloned at run time, not included in this repo.

## License

MIT
