# Agent mode: a Rust CLI and MCP server on npm (G7)

**Date:** 2026-12-22 · **Branch:** `feat/agent-mode` · **Parity:** G7 (no issue yet — open one first)

## Intent and why

The landing card "Agent mode" says: "An MCP server and CLI, so a coding agent can prove a route
before it opens a pull request." Today the only CLI is Python (`python -m proofpatch audit <path>`),
which needs a checkout of this repo, Docker and a Fireworks key — nothing a coding agent on someone
else's machine can run with `npx`.

G7 wraps the **public worker** (which already does the whole proof: map, triage, exploit, verify,
patch, report, over HTTP) in a single static Rust binary, published to npm so `npx proofpatch prove
<repo>` works anywhere Node is installed, plus an MCP server (`proofpatch mcp`) so Claude Code,
Cursor and other MCP clients can call it as a tool.

The issue's done-when (PARITY): **an npm-runnable CLI and an MCP server wrap it.** The landing card
"Agent mode" turns "Live today" in the same PR, but the PR is only merged after the package is
actually published on npm and `npx proofpatch prove …` has been smoke-tested from the registry
against the public worker.

## Goals

- A Rust crate in `cli/` producing the `proofpatch` binary with subcommands:
  - `proofpatch prove <source>` — submit a run to the worker, stream its steps, print the verdict,
    exit 0 (proven and fixed), 1 (finished, not proven and fixed) or 2 (error).
  - `proofpatch verify <receipt.zip>` — check a proof receipt offline (Ed25519 signature, schema,
    file set, SHA-256 per file), at parity with the Python `receipt.verify`.
  - `proofpatch receipt <run_id>` — download a run's signed receipt zip.
  - `proofpatch mcp` — a stdio MCP server exposing `prove`, `get_run`, `verify_receipt`, `health`.
- npm distribution so `npx proofpatch …` works with no install step: a `proofpatch` wrapper package
  whose `bin` is a small Node shim that execs the right platform binary from `optionalDependencies`
  (`@proofpatch/cli-<os>-<arch>` packages), the esbuild/biome pattern.
- A docs page section ("Agent mode"), the landing card flipped live with a truthful snippet, a
  `cli` CI job, README/PARITY/BUILD_LOG updates.

## Non-goals / anti-goals

- **No engine in the package.** The Rust binary never runs Docker, never clones, never calls Nexus.
  The worker is the engine; the CLI is a client. No local audit mode.
- **No new worker endpoints, no auth, no limits changes.** The CLI is an anonymous public-worker
  client and is subject to the same per-visitor and daily caps as the web page. It stores and sends
  no secrets.
- **No route filter.** The pipeline proves a repo's top findings, not a route you name. The landing
  snippet changes from `npx proofpatch prove POST /login` to `npx proofpatch prove <repo>`, and the
  card body says "prove a repo before it opens a pull request".
- **No PR opening from the CLI.** `POST /runs/{id}/pull-request` needs a signed-in collaborator's
  Clerk session; that stays on the web run page (P2).
- **No auto-publish from this branch.** Publishing needs the user's npm account (see Open items).
  Until the package is on the registry, the card stays "Not live yet" and the PR stays open.
- No telemetry, no analytics, no background daemon.

## Constraints

- **Worker API is the contract** (`backend/proofpatch/server.py`):
  - `POST /runs` with `{"source": "<public GitHub URL or local folder>"}` or `{"code": "<pasted code>"}`,
    optional `"mode": "full" | "reason"` → `202 {"run_id", "mode", "events"}`. Errors are FastAPI
    `{"detail": <string or object>}`: 400 bad source, 409 `{"message", "run_id"}` when a run is in
    progress (the detail is an object — the CLI must format both shapes), 429 limits, 503 draining.
  - `GET /runs/{run_id}/events` — SSE: `event:` is `run`, `step`, `model`, `attempt`, `done` or
    `error`; `data:` is JSON with `t`; `id:` is the event index; sse-starlette sends `: ping` comment
    lines every 15 s. Terminal events: `done`, `error`. Finished runs replay from `events.jsonl`.
  - `GET /runs/{run_id}` → `200 {"run_id", "summary", "result", "report_markdown"}`; `425` while
    unfinished; `404` unknown.
  - `GET /runs/{run_id}/receipt` → zip bytes; `409` when the run is not eligible; `503` when the
    worker has no signing key. `GET /receipts/key` → the Ed25519 public key (PEM).
  - `GET /health` → `{ok, public, sandbox, full_sources, remote_sandbox, busy, draining, receipts,
    guard, pull_requests, limits}`.
  - `summary` carries `proven` (finding card or null), `proof`, `fixed`, `chain` (`{title, proven,
    fixed, outcome}` or null), `unsupported`, `error`, `mode`, `findings`, `leads`, `stack`,
    `suite_findings`. The patch diff lives in `result.exploit.patch` (last attempt's `diff`) or, for
    a proven chain, `result.exploit.chain.patch`.
- **Receipt format is fixed by `backend/proofpatch/receipt.py`:** a zip with at most 8 entries
  (no duplicate names, each ≤ 20 MB uncompressed) holding `receipt.json`, `receipt.sig` and the
  files listed in `receipt.json.files`. `receipt.sig` is JSON `{alg: "Ed25519", key_id, signed:
  "receipt.json", signature: base64}`. The signature is over `b"proofpatch-receipt-v1\n" +
  <exact receipt.json bytes>`. `key_id` is the first 16 hex chars of SHA-256 over the raw 32-byte
  Ed25519 public key. `schema` is `"proofpatch.receipt/1"`.
- **Default worker** is the public worker `https://worker-0619237deb5d8e22.up.railway.app`; override
  with `--worker <url>` or `PROOFPATCH_WORKER`. Replay links use `PROOFPATCH_SITE` (default
  `https://proofpatch.up.railway.app`) + `/?run=<run_id>`.
- **Rust:** local toolchain 1.96, host `x86_64-apple-darwin`. Other targets build in CI. Frontend
  stays on bun; backend stays on uv. The crate is a separate toolchain (`cargo`) — document it in
  AGENTS.md commands and the Makefile (`make cli`, `make cli-test`).
- **CI** (`ci.yml`) gains a `cli` job on `ubuntu-latest`: `cargo fmt --check`, `cargo clippy
  -- -D warnings`, `cargo test`. The existing `backend`, `frontend` and PR-template jobs are
  unchanged.

## Approaches considered

### A. Thin Rust client against the worker + official `rmcp` SDK, distributed on npm via wrapper + platform packages (chosen)

A `cli/` crate with `clap` for commands, `reqwest` (rustls) + `eventsource-stream` for the SSE
stream, `rmcp` (the official Rust MCP SDK, stdio transport) for `proofpatch mcp`, and
`ed25519-dalek`/`sha2`/`zip` for `verify`. npm ships the binary with the esbuild/biome pattern: a
tiny `proofpatch` package whose `bin` shim execs `@proofpatch/cli-<os>-<arch>` from
`optionalDependencies`.

**Why:** one static binary with fast startup and no runtime; `rmcp` keeps the MCP handshake and
tool schemas correct; the worker already owns the engine, limits and sandbox, so the CLI is a thin,
testable client; the wrapper + optionalDependencies pattern makes `npx proofpatch` resolve a
lockfile-verifiable binary with no postinstall download.

**Trade-off:** five platform packages to build and publish per release (handled by a release
workflow); needs the worker reachable; no local Docker mode.

### B. Wrap the Python CLI locally in an npm package

The npm package shells out to `uv run python -m proofpatch audit`. **Rejected:** the agent's machine
needs Python, uv, Docker, a checkout and a Fireworks key — it does not fit `npx`, and it duplicates
the sandbox rules on a machine we don't control.

### C. Same client, hand-rolled MCP JSON-RPC instead of `rmcp`

**Rejected:** one less dependency, but protocol drift risk in `initialize` negotiation, tool
schemas and error shapes; `rmcp` is the official SDK and is maintained against the spec.

### Distribution alternatives

- **Postinstall download from GitHub Releases** — rejected: postinstall network fetches are often
  blocked, not lockfile-verifiable, and need a public release + checksum plumbing anyway.
- **optionalDependencies platform packages (chosen)** — npm installs only the matching
  `os`/`cpu` package; the shim resolves and execs it; nothing runs at install time.

## Design

### 1. Crate layout

```
cli/
  Cargo.toml            # package proofpatch-cli, [[bin]] name = "proofpatch", version 0.1.0
  src/main.rs           # clap: prove | verify | receipt | mcp; global --worker, --json where relevant
  src/worker.rs         # Worker client: submit, SSE stream, get_run, receipt, key, health, errors
  src/verdict.rs        # summary + result -> Verdict struct; text and JSON rendering
  src/prove.rs          # prove command: submit -> stream -> poll fallback -> verdict -> exit code
  src/verify.rs         # receipt verification
  src/receipt_cmd.rs    # receipt download
  src/mcp.rs            # rmcp stdio server and the four tools
  tests/                # integration tests against a mock worker; receipt fixtures
  npm/
    wrapper/            # package "proofpatch": package.json, bin/proofpatch.js
    build.mjs           # assemble dist/ packages from a built binary + Cargo.toml version
  README.md             # short usage (or fold into the docs page text)
```

Dependencies (pinned at implementation): `clap` (derive), `tokio`, `reqwest` (`json`, `stream`,
`rustls-tls`, no native-tls), `eventsource-stream`, `rmcp` (server, macros, stdio transport),
`serde`/`serde_json`, `ed25519-dalek` (with `pkcs8` for PEM public keys), `sha2`, `base64`, `zip`
(deflate), `anyhow`, `url`. Dev-dependencies: `wiremock` (or a tiny axum mock) for the mock worker.

`Worker` is a small struct (`base_url`, `reqwest::Client`) with typed methods returning
`Result<T, CliError>`; `CliError` distinguishes worker HTTP errors (status + detail message),
network errors, and invalid input. Error `detail` is parsed as a JSON string or object
(`message` + `run_id`) and rendered as one line.

### 2. `proofpatch prove`

```
proofpatch prove <source> [--mode full|reason] [--timeout <s>] [--json] [--quiet]
```

- `source` is passed to `POST /runs` unchanged (the worker is authoritative: public mode accepts
  public GitHub URLs or pasted code via `--code`; a local worker accepts folders). A `--code
  <string>` (or `--code-file`) flag sends `{"code": …}` instead, for pasted snippets; `--mode` is
  ignored for code (the worker forces reason mode). Exactly one of `source` / `--code` is required.
- Default `--mode full` (the worker downgrades to reason when it can't run the repo).
- Default `--timeout 1200` (matches the worker's `RUN_TIMEOUT_S`).
- Submit; on 400/409/429/503 print the worker's message to stderr and exit 2.
- Stream `GET /runs/{id}/events`:
  - Text mode: one line per step transition on **stderr** (`map · done — 14 routes, 3 risky paths`
    style, using the step event's fields where present), model calls only with `--verbose`, then the
    verdict block on **stdout**. `--quiet` prints only the verdict. `--json` prints only the JSON
    verdict on stdout and nothing else.
  - If the stream ends without a terminal event (dropped connection), poll `GET /runs/{id}` every
    2 s: `425` means keep waiting, `200` means finished. Same loop enforces `--timeout`; on timeout
    print the run id and replay URL and exit 2.
- On `error` or a finished run, `GET /runs/{id}` → `summary` + `result`; build the verdict.

**Verdict** (one struct, rendered as text or JSON):

```json
{
  "run_id": "20261222-181500-a1b2",
  "replay_url": "https://proofpatch.up.railway.app/?run=20261222-181500-a1b2",
  "source": "https://github.com/…",
  "mode": "full",
  "status": "proven_and_fixed | proven_not_fixed | not_proven | reason_only | unsupported | error",
  "proven": { "title": "SQL injection", "route": "POST /login", "where": "src/server.js:42",
              "cwe": "CWE-89", "proof": "marker" },
  "chain": { "title": "Open redirect → SSRF", "proven": true, "fixed": true },
  "fixed": true,
  "findings": 3,
  "leads": 1,
  "patch_diff": "--- a/src/server.js\n…",
  "report_summary": "…",
  "error": null
}
```

Status rules, in order: `unsupported` when `summary.unsupported` is set; `error` when
`summary.error` is set or the stream's terminal event is `error`; `proven_and_fixed` when
(`summary.proven` and `summary.fixed`) or (`summary.chain.proven` and `summary.chain.fixed`);
`proven_not_fixed` when proven but not fixed; `reason_only` when `summary.mode == "reason"` and
nothing was proven; `not_proven` otherwise. `patch_diff` is the fixed diff (`result.exploit.patch`
last attempt's `diff`, or `result.exploit.chain.patch` for a proven chain), else null.

Text rendering, e.g.:

```
PROVEN AND FIXED — SQL injection on POST /login (CWE-89)
  src/server.js:42 · proven by marker · normal use still passes
  replay: https://proofpatch.up.railway.app/?run=20261222-181500-a1b2
```

or `NOT PROVEN — no exploitable finding was proven on this run` with the replay link. A proven chain
prints `PROVEN AND FIXED — Open redirect → SSRF (attack chain)`.

Exit codes: `0` only for `proven_and_fixed`; `1` for every other finished status (`proven_not_fixed`,
`not_proven`, `reason_only`, `unsupported`, `error`); `2` for usage errors, worker HTTP errors,
network failures and timeouts.

### 3. `proofpatch verify`

```
proofpatch verify <receipt.zip> [--key <public.pem>]
```

- Read the zip with a size guard: at most 8 entries, no duplicate names, each declared uncompressed
  size ≤ 20 MB (and read with a cap so a lying header cannot blow memory).
- Require `receipt.json` and `receipt.sig`; parse the signature object (`alg == "Ed25519"`,
  `signed == "receipt.json"`, base64 signature, `key_id`).
- Keys: `--key <pem>` (Ed25519 SubjectPublicKeyInfo PEM via `ed25519-dalek`'s `pkcs8` support) or,
  by default, `GET {worker}/receipts/key` — the key proofpatch publishes. A key whose `key_id` does
  not match the signature's is not trusted: "signed with a key that is not trusted here".
- Verify the signature over `b"proofpatch-receipt-v1\n" + receipt.json bytes`; then `schema ==
  "proofpatch.receipt/1"`, the remaining file set equals `receipt.files`, and every file's SHA-256
  matches.
- Success: print the receipt's finding title, route, `proven_at`, fixed/outcome and key id, exit 0.
  Any failed check: one clear message (mirroring the Python `ReceiptError` wording), exit 1.
  Network/usage errors: exit 2.

### 4. `proofpatch receipt`

```
proofpatch receipt <run_id> [-o <file>]
```

`GET /runs/{run_id}/receipt` → write the zip to `-o` or `receipt-<run_id>.zip` in the current
directory, print the path. 409 ("not eligible for a receipt") and 503 ("worker has no signing key")
print the detail and exit 2.

### 5. `proofpatch mcp` — stdio MCP server

```
proofpatch mcp [--worker <url>]
```

Uses `rmcp`'s stdio transport; server name `proofpatch`, version from the crate. Tools:

| Tool | Arguments | Does |
|---|---|---|
| `prove` | `source` (public GitHub URL) **or** `code` (snippet), exactly one; optional `mode` (`full`/`reason`), `wait_s` (default 120, max 1800) | Starts the run and waits up to `wait_s` for it to finish. Returns the same JSON verdict as `prove --json` as text and structured content, or `{"status": "running", "run_id", "replay_url"}` when it is still going, so an agent calls `get_run` again instead of holding one tool call open for the whole run (many MCP clients time tool calls out). |
| `get_run` | `run_id` | Returns the JSON verdict of a finished run, or `{"status": "running", "run_id", "replay_url"}` on 425, for re-checking a long run. |
| `verify_receipt` | `path` (local receipt zip), optional `key` (PEM path) | Runs the same verification as `proofpatch verify`; returns valid + the receipt summary, or the failure message. |
| `health` | none | Returns the worker's `/health` (public, sandbox, receipts, busy, limits) so an agent can see the caps. |

- `get_run`, `verify_receipt` and `health` are marked read-only; `prove` is not (it consumes a
  worker run and the rate limit).
- Worker failures are returned as tool errors (`isError: true`) with the worker's message — never a
  panic and never a dropped stdio session.
- Worker URL: `--worker` > `PROOFPATCH_WORKER` > the public worker.
- Setup documented for Claude Code (`claude mcp add proofpatch -- npx -y proofpatch mcp`) and a
  generic JSON `mcpServers` entry for Cursor and other clients.

### 6. npm distribution

- **Wrapper package `proofpatch`** (`cli/npm/wrapper`): `package.json` with `bin: {"proofpatch":
  "bin/proofpatch.js"}`, `optionalDependencies` naming the five platform packages at the exact
  version, `files: ["bin"]`. `bin/proofpatch.js` is a dependency-free Node (≥18) script: maps
  `process.platform`/`process.arch` to `@proofpatch/cli-<os>-<arch>`, resolves the binary path via
  `require.resolve("<pkg>/package.json")`, spawns it with the forwarded args and inherited stdio,
  and exits with its code (forwarding signals). If the platform package is missing it prints the
  supported platforms and exits 1. A `PROOFPATCH_CLI_BIN` env override lets the shim be tested
  before publishing.
- **Platform packages** `@proofpatch/cli-darwin-arm64`, `-darwin-x64`, `-linux-x64`,
  `-linux-arm64`, `-win32-x64`: each carries `package.json` (`os`, `cpu`, `files: ["proofpatch"]`
  or `proofpatch.exe`) and the binary at its root.
- **`cli/npm/build.mjs`** (bun/node) assembles `cli/npm/dist/proofpatch/` and
  `cli/npm/dist/@proofpatch/cli-<platform>/` from a built binary and the version in
  `cli/Cargo.toml`, writing both `package.json` files.
- **Local verification before publish:** build the host binary, run `build.mjs`, `npm pack` the
  wrapper and the host platform package, install both tarballs into a temp directory and run
  `npx proofpatch --version` and `npx proofpatch prove <prepared target URL>` (falling back to the
  `PROOFPATCH_CLI_BIN` shim test if npm cannot satisfy the optional dependency from tarballs).
- **Release workflow** `.github/workflows/publish-cli.yml` (manual `workflow_dispatch`, optional
  `dry_run`): a matrix builds and tests the binary on native runners for the five targets (macos-14
  → darwin-arm64, macos-13 → darwin-x64, ubuntu-latest → linux-x64, ubuntu-24.04-arm → linux-arm64,
  windows-latest → win32-x64), assembles the packages, then a publish job runs `npm publish` for
  each package with `NODE_AUTH_TOKEN` from the `NPM_TOKEN` repository secret. Publishing is a
  separately approved step and needs the user's npm account (see Open items).

### 7. Docs, landing, parity

- **Landing** (`frontend/src/components/landing.tsx`): the "Agent mode" card gets `live: true`, body
  "An MCP server and CLI, so a coding agent can prove a repo before it opens a pull request.", and
  snippet `npx proofpatch prove <repo>`. This edit lands in the same PR, which is merged only after
  the npm publish and the registry smoke test.
- **Docs** (`frontend/src/components/docs.tsx`): a new "Agent mode" section (after "Open a pull
  request" / before "Removing"): install and run, the four CLI commands, MCP setup for Claude Code
  and a generic `mcpServers` snippet, exit codes, receipt verification, and a note that CLI runs are
  anonymous public-worker runs under the same limits as the web page.
- **README**: a short Agent mode section pointing at the docs page.
- **PARITY.md**: G7 → `have` with what shipped and the publish/smoke evidence; progress log entry.
- **BUILD_LOG.md**: one line under today's date.
- **AGENTS.md / Makefile**: `make cli` (build release), `make cli-test` (cargo test), plus the CI
  commands.

### 8. Testing

- **Mock worker integration tests** (`wiremock`): prove success (SSE `run` → `step` ×N → `done`,
  then `GET /runs/{id}` → exit 0 and verdict JSON), reason-only exit 1, `unsupported` exit 1,
  worker `error` event exit 1, 429 and 409 (object detail) exit 2 with the message, SSE stream that
  ends early falling back to polling, timeout exit 2, `receipt` download and 409/503.
- **Verify tests:** a valid bundle built with a test Ed25519 key; tampered `receipt.json`, tampered
  `patch.diff`, missing file, extra file, duplicate entry, wrong key, wrong schema, oversize entry
  — each rejected with the matching message. Plus a committed fixture produced by the Python
  `receipt.build` (test key + its PEM) to pin cross-language compatibility; a Python test or comment
  records how the fixture was generated.
- **MCP tests:** spawn the binary in `mcp` mode and speak JSON-RPC over stdio: `initialize`,
  `tools/list` shows the four tools with schemas, `tools/call` `health` against the mock worker,
  and a `prove` call returning a verdict.
- **Frontend:** `bun run lint && bun run build` after the landing/docs edits.
- **Live smoke (before flipping the card):** `npx proofpatch prove
  https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express` against the public
  worker → proven and fixed, exit 0; `proofpatch verify` on that run's receipt with the worker's
  published key; `proofpatch mcp` added to Claude Code and `prove` called as a tool.

## Open items (user decisions)

1. **npm publishing.** Publishing `proofpatch` + five `@proofpatch/cli-*` packages needs an npm
   account. Recommended: the user creates/logs in to npm, adds an `NPM_TOKEN` repository secret, and
   triggers the `publish-cli` workflow (or runs `npm publish` locally after `npm login`). The card
   flip and PR merge wait for that. **Call:** build the release workflow and do the first publish
   from it.
2. **Scope of the first publish.** Publish all five platform packages (CI builds them) or only the
   host platform (darwin-x64 here) first. **Call:** all five in one release workflow run; if a
   runner is unavailable, ship the host platform and add the rest.
