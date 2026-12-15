# proofpatch

**Paste a GitHub repo. Agents read the code, find a real exploit path, prove it in a Docker sandbox, write a patch, and prove the patch works by firing the same exploit again.**

Entry for the Fireworks Ultra-fast Buildathon, Indie track, open-weight-only model option.

> Status: setup only. Pipeline code starts at kickoff (see [Build log](#build-log)).

## Why

Small teams ship with no security review, and scanners bury them in warnings nobody can tell are real. proofpatch only reports what it has exploited, and only calls a fix good if the same exploit then fails.

## The demo flow

1. Paste the URL of a small vulnerable Express app.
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
| 2 Map | Tree-sitter finds routes, user input, risky calls (SQL, MongoDB, file paths, shell, eval), following named handlers across files | Plain code |
| 3 Triage | Scores each input-to-risky-call path | Fireworks Nexus Auto |
| 4 Exploit | Writes a proof-of-concept request | Fireworks Nexus Auto |
| 5 Verify | Runs target in Docker, fires request, judges logs | Plain code + small model |
| 6 Patch | Minimal diff, rebuild, re-fire | Fireworks Nexus Auto |
| 7 Report | Plain-language summary | Fireworks Nexus Auto |

Each model step is its own call to `model="auto"`; the app logs the response's `model` field per step and shows it in the trace panel. Stack: Next.js UI, Python FastAPI worker, server-sent events, one JSON file per run in `runs/`. No database.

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

- JavaScript / Express only (Python next).
- Up to **200 files** per repo (`MAX_FILES`); larger repos are truncated.
- At most 15 candidate paths per run go to Nexus for triage (`MAX_TRIAGE`), most dangerous first.
- Route discovery is by origin, not name (`express()`, `express.Router()`, aliases, imports, exports, mounts with full URL paths, `.route()` chains, `http(s).createServer`, environment checks). Routes in functions that receive a router as a parameter are found at low confidence until tier 2 lands. Pattern tests: `backend/tests/route_repo/`.
- The map follows `require()` and `new Class(db)` one hop into data-access methods; deeper flows are not traced.
- Public repos only; the patch is shown as a diff, not opened as a pull request.

## Repo layout

```
backend/    FastAPI worker + pipeline (Python)
frontend/   Next.js UI
targets/    Deliberately vulnerable demo apps (never deploy)
scripts/    Setup and smoke-check scripts
runs/       Per-run JSON output (git-ignored)
docs/       Notes
```

## Build log

- 2026-12-14: repo created, toolchain and demo target set up.
- 2026-12-16: NodeGoat + Mongo run under the sandbox rules (`make nodegoat-up`).
- 2026-12-15: phase 1 CLI (ingest, map, triage, routing log): `cd backend && uv run python -m proofpatch audit <path-or-url>`. Offline tests: `cd backend && uv run pytest`.

## Prior work and AI disclosure

- **Prior work:** ideas (pipeline design, using Tree-sitter for code mapping, Docker-based exploit checking) carry over from the author's earlier AIZEN capstone. **No code was copied**; everything here was written fresh after the buildathon began.
- **AI assistance:** the code was written with an AI coding agent (Claude Code). <!-- TODO: before submitting, state exactly which agent and that it ran through Fireworks Nexus, as the waiver asks. -->

## Credits

Libraries: FastAPI, Uvicorn, sse-starlette, httpx, docker (Python SDK), tree-sitter, tree-sitter-javascript, python-dotenv, pydantic, Next.js, React, Express, better-sqlite3.
Models: served via Fireworks Nexus Auto (the actual model names seen in traces will be listed here after kickoff).
Infrastructure: Docker, Node.js, Python, uv, MongoDB.
Benchmark target: [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) (Apache-2.0), cloned at run time, not included in this repo.

## License

MIT
