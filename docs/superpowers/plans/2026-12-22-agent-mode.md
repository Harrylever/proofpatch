# Agent Mode Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship Agent mode (G7): a Rust `proofpatch` binary (`prove`, `verify`, `receipt`, `mcp`) published to npm so `npx proofpatch prove <repo>` and an MCP server let a coding agent prove a repo on the public worker, and flip the landing "Agent mode" card live.

**Architecture:** A new `cli/` Cargo crate (`lib` `proofpatch_cli` + `bin` `proofpatch`) is a thin HTTP/SSE client of the existing worker API (`backend/proofpatch/server.py`) — no engine, no backend changes. `rmcp` serves the stdio MCP tools. npm ships a dependency-free Node shim (`proofpatch`) that execs a per-platform binary package (`@proofpatch/cli-<os>-<arch>`) listed in `optionalDependencies`. Docs, landing card, PARITY and BUILD_LOG are updated last; the card flips live in the same PR, which merges only after publish and a live smoke test.

**Tech Stack:** Rust 2024 edition (clap 4, tokio 1, reqwest 0.13 rustls, eventsource-stream 0.2, rmcp 3, serde/serde_json, ed25519-dalek 3 with pkcs8, sha2 0.11, base64 0.23, zip 9, anyhow, wiremock 0.6 for tests); Node ≥18 shim + `cli/npm/build.mjs`; GitHub Actions; Next.js docs/landing edits with bun.

**Spec:** `docs/superpowers/specs/2026-12-22-agent-mode-design.md`

## Global Constraints

- **Work in the worktree** `../proofpatch-agent-mode`, branch `feat/agent-mode`. Never touch PR #67's branch (`feat/attack-chains`) or push/merge to `main` without a human yes.
- **No backend or worker changes.** `backend/`, `targets/`, `scripts/public_prepare.sh` stay untouched. No new worker endpoints, no auth, no limit changes.
- **No secrets committed.** Worker URL is public. Never commit `.env`, tokens, or `runs/`.
- Default worker `https://worker-0619237deb5d8e22.up.railway.app`; default site `https://proofpatch.up.railway.app`; both overridable (`--worker`, `PROOFPATCH_WORKER`, `PROOFPATCH_SITE`), trailing `/` trimmed.
- Binary name `proofpatch`, lib name `proofpatch_cli`, crate version `0.1.0`.
- Exit codes for `prove`: `0` only for `proven_and_fixed`; `1` for any other finished status (`proven_not_fixed`, `not_proven`, `reason_only`, `unsupported`, `error`); `2` for usage errors, worker HTTP errors, network failures, timeouts.
- Receipt constants: schema `"proofpatch.receipt/1"`; signed bytes `b"proofpatch-receipt-v1\n" + <exact receipt.json bytes>`; `receipt.sig` JSON `{alg: "Ed25519", key_id, signed: "receipt.json", signature: base64}`; `key_id` = first 16 lowercase hex chars of SHA-256 over the raw 32-byte Ed25519 public key; zip ≤ 8 entries, no duplicate names, each ≤ 20,000,000 bytes uncompressed.
- `verify` error wording mirrors `backend/proofpatch/receipt.py` (e.g. "signed with a key that is not trusted here", "the signature does not match: receipt.json was changed or not issued by proofpatch").
- Frontend uses **bun** only (`bun run lint`, `bun run build`); backend uses **uv**; the crate uses **cargo**. CI runs `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` in a new `cli` job.
- PR title Conventional Commits ≤72 chars, lowercase, no trailing period; PR body keeps every template section; append a line under today's date in `BUILD_LOG.md`; update the G7 row and progress log in `docs/PARITY.md`.
- Commit messages end with `Co-Authored-By: Claude Code <noreply@anthropic.com>`.

## Review Focus

1. **Worker error bodies where `detail` is an object** (409 busy: `{"detail":{"message":...,"run_id":...}}`) vs a string — naive parsing drops the message. Test in Task 1.
2. **SSE stream that ends without a terminal event** (dropped connection, or only ping comments) — must fall back to polling `GET /runs/{id}` and still reach a verdict. Test in Task 3.
3. **Hostile or malformed receipt zips** (duplicate entries, declared size > 20 MB, missing `receipt.json`/`receipt.sig`, extra or missing files, wrong key, wrong schema, bad base64) — clean exit 1 with a message, never a panic or OOM. Tests in Task 4.
4. **MCP bad arguments and worker failures** (`source` and `code` both set or both absent, empty string, worker 429/500) — returned as tool errors (`isError`), never a panic or a dropped stdio session. Tests in Task 5.
5. **Timeouts and long runs** (`prove --timeout` exceeded; MCP `prove` still running at `wait_s`) — CLI exits 2 naming the `run_id` and replay URL; MCP returns `{"status":"running","run_id",...}` so `get_run` can finish it. Tests in Tasks 3 and 5.
6. **npm shim edge cases** — unsupported platform (missing platform package) prints the supported platforms and exits 1; child exit code and arguments are forwarded verbatim. Test in Task 6.

---

### Task 1: Crate scaffold and worker client

**Files:**
- Create: `cli/Cargo.toml`, `cli/src/lib.rs`, `cli/src/worker.rs`, `cli/tests/worker.rs`
- Create: `cli/.gitignore` (`/target`)

**Interfaces:**
- Consumes: worker HTTP API (`POST /runs`, `GET /runs/{id}`, `GET /runs/{id}/receipt`, `GET /receipts/key`, `GET /health`).
- Produces (used by Tasks 2–5):
  - `pub const DEFAULT_WORKER: &str`, `pub const DEFAULT_SITE: &str` in `worker.rs`
  - `pub fn resolve_worker(flag: Option<&str>) -> String` (flag > `PROOFPATCH_WORKER` > `DEFAULT_WORKER`, trim trailing `/`)
  - `pub fn resolve_site() -> String` (`PROOFPATCH_SITE` > `DEFAULT_SITE`, trim trailing `/`)
  - `pub enum CliError { Worker { status: u16, message: String }, Network(String), Usage(String), Receipt(String) }` implementing `Display` + `std::error::Error`
  - `pub struct Worker { base: String, client: reqwest::Client }`
  - `impl Worker`:
    - `pub fn new(base: impl Into<String>) -> Self`
    - `pub async fn submit(&self, source: Option<&str>, code: Option<&str>, mode: &str) -> Result<Submitted, CliError>`
    - `pub async fn get_run(&self, run_id: &str) -> Result<Option<RunResponse>, CliError>` (`None` on 425)
    - `pub async fn receipt(&self, run_id: &str) -> Result<Vec<u8>, CliError>`
    - `pub async fn public_key_pem(&self) -> Result<String, CliError>`
    - `pub async fn health(&self) -> Result<serde_json::Value, CliError>`
    - `pub fn base(&self) -> &str`
    - `pub fn events_url(&self, run_id: &str) -> String` → `"{base}/runs/{run_id}/events"`
    - `pub fn replay_url(&self, site: &str, run_id: &str) -> String` → `"{site}/?run={run_id}"` (free fn `pub fn replay_url(site: &str, run_id: &str) -> String`)
  - `#[derive(Serialize)] pub struct RunRequest` is internal; `pub struct Submitted { pub run_id: String, pub mode: String }`; `#[derive(Deserialize)] pub struct RunResponse { pub run_id: String, pub summary: serde_json::Value, pub result: serde_json::Value, pub report_markdown: Option<String> }`
  - `pub fn detail_message(body: &str, status: u16) -> String` — extracts `detail` string, or `detail.message` (+ ` (run <run_id>)` when present), else `HTTP <status>`.

- [ ] **Step 1: Scaffold the crate**

`cli/Cargo.toml`: package `proofpatch-cli`, version `0.1.0`, edition `2024`, `[lib] name = "proofpatch_cli" path = "src/lib.rs"`, `[[bin]] name = "proofpatch" path = "src/main.rs"`. Dependencies: `anyhow`, `base64`, `clap = { version = "4", features = ["derive"] }`, `ed25519-dalek = { version = "3", features = ["pkcs8"] }`, `eventsource-stream = "0.2"`, `reqwest = { version = "0.13", default-features = false, features = ["json", "stream", "rustls-tls"] }`, `rmcp = { version = "3", features = ["server", "macros", "transport-io"] }`, `serde = { version = "1", features = ["derive"] }`, `serde_json = "1"`, `sha2 = "0.11"`, `tokio = { version = "1", features = ["rt-multi-thread", "macros", "io-std", "io-util", "time", "signal"] }`, `zip = { version = "9", default-features = false, features = ["deflate"] }`. Dev: `wiremock = "0.6"`. Pin exact patch versions after `cargo build` succeeds; the listed APIs are the ones to use (if a major's API differs, adapt the body, keep the signatures).
`cli/src/lib.rs`: `pub mod worker;` (more modules added in later tasks). `cli/src/main.rs`: temporary `fn main() {}` so the bin compiles.

- [ ] **Step 2: Write the failing worker tests** (`cli/tests/worker.rs`, using `wiremock::MockServer`)

Cover:
- `submit` posts `{"source": "...", "mode": "full"}` to `/runs`, returns `Submitted { run_id: "20261222-181500-a1b2", mode: "full" }` from `{"run_id": ..., "mode": ..., "events": ...}`.
- `submit` on 429 `{"detail":"limit is 5 runs an hour; try again later"}` → `CliError::Worker { status: 429, message: "limit is 5 runs an hour; try again later" }`.
- `submit` on 409 `{"detail":{"message":"a run is already in progress","run_id":"20261222-180000-0001"}}` → message contains `a run is already in progress` and the run id.
- `get_run` on 425 → `Ok(None)`; on 200 → parsed `RunResponse` with `summary` and `result` values; on 404 → `CliError::Worker { status: 404, .. }`.
- `receipt` on 200 returns the raw bytes; on 409 `{"detail":"this run has no receipt: ..."}` → `CliError::Worker`.
- `public_key_pem` returns the PEM text; `health` returns the JSON object.
- `resolve_worker(Some("http://x/")) == "http://x"`; `resolve_worker(None)` falls back to env then `DEFAULT_WORKER`.

- [ ] **Step 3: Run tests to verify they fail**

Run: `cd cli && cargo test --test worker`
Expected: compile failure (worker module missing).

- [ ] **Step 4: Implement `cli/src/worker.rs`**

`Worker::new` builds a `reqwest::Client` with a 30 s request timeout for JSON calls (no total timeout for the SSE stream, which Task 3 opens with its own client). A private `async fn send(&self, req: RequestBuilder) -> Result<Response, CliError>` maps transport errors to `CliError::Network`; non-2xx responses are read as text and mapped to `CliError::Worker { status, message: detail_message(&body, status) }` (except `get_run`'s 425 → `Ok(None)`). `detail_message` parses JSON: string detail → itself; object detail → `message` plus `" (run <run_id>)"` when `run_id` is a non-empty string; otherwise `format!("HTTP {status}")`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd cli && cargo test --test worker && cargo clippy --all-targets -- -D warnings`
Expected: PASS, no warnings.

- [ ] **Step 6: Commit**

```bash
git add cli/Cargo.toml cli/Cargo.lock cli/.gitignore cli/src/lib.rs cli/src/main.rs cli/src/worker.rs cli/tests/worker.rs
git commit -m "feat(cli): add rust crate and worker http client"
```

---

### Task 2: Verdict model and rendering

**Files:**
- Create: `cli/src/verdict.rs`, `cli/tests/verdict.rs`
- Modify: `cli/src/lib.rs` (add `pub mod verdict;`)

**Interfaces:**
- Consumes: `worker::RunResponse`, `worker::replay_url`.
- Produces (used by Tasks 3 and 5):
  - `#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)] pub struct Verdict` with exact JSON fields: `run_id: String`, `replay_url: String`, `source: String`, `mode: String`, `status: Status`, `proven: Option<Proven>`, `chain: Option<Chain>`, `fixed: bool`, `findings: usize`, `leads: usize`, `patch_diff: Option<String>`, `report_summary: Option<String>`, `error: Option<String>` (use `skip_serializing_if = "Option::is_none"` for the three options? No — spec JSON shows `"error": null`; keep nulls).
  - `#[derive(...)] #[serde(rename_all = "snake_case")] pub enum Status { ProvenAndFixed, ProvenNotFixed, NotProven, ReasonOnly, Unsupported, Error }`
  - `pub struct Proven { title: String, route: String, where_: String (serde rename "where"), cwe: Option<String>, proof: Option<String> }`
  - `pub struct Chain { title: String, proven: bool, fixed: bool }`
  - `pub fn build(run_id: &str, site: &str, resp: &RunResponse) -> Verdict`
  - `pub fn render_text(v: &Verdict) -> String`
  - `pub fn exit_code(v: &Verdict) -> i32`

- [ ] **Step 1: Write the failing tests** (`cli/tests/verdict.rs`)

Use `serde_json::json!` summaries shaped like `server.summarize()`:
- marker proof + fixed → `ProvenAndFixed`, `proven.title == "SQL injection"`, `route == "POST /login"`, `where == "src/server.js:42"`, `cwe == "CWE-89"`, `patch_diff` = `result.exploit.patch.attempts.last().diff`, `exit_code == 0`.
- chain confirmed + chain patch fixed, `proven: null` → `ProvenAndFixed`, `chain == Some(Chain { proven: true, fixed: true, .. })`, `patch_diff` from `result.exploit.chain.patch`, exit 0.
- proven, `fixed: false` → `ProvenNotFixed`, exit 1.
- `mode: "reason"`, nothing proven → `ReasonOnly`, exit 1.
- `unsupported: {...}` → `Unsupported`, exit 1 (wins even if `error` also set).
- `error: "boom"` → `Error`, `error == Some("boom")`, exit 1.
- finished full run, no proof → `NotProven`, exit 1.
- `render_text` for `ProvenAndFixed` contains `PROVEN AND FIXED`, the title, `POST /login`, `(CWE-89)`, `proven by marker`, and `replay: <url>`; for `NotProven` contains `NOT PROVEN` and the replay URL.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd cli && cargo test --test verdict`
Expected: compile failure.

- [ ] **Step 3: Implement `cli/src/verdict.rs`**

Status precedence exactly as the spec: `unsupported` → `Unsupported`; `error` → `Error`; (`proven` present and `fixed`) or (`chain.proven` and `chain.fixed`) → `ProvenAndFixed`; proven (single or chain) but not fixed → `ProvenNotFixed`; `mode == "reason"` → `ReasonOnly`; else `NotProven`. `proven` card fields come from `summary.proven` (`tags.title` falling back to `vuln_type`, `route`, `where`, `tags.cwe.id`); `proof` from `summary.proof`. `patch_diff`: for a fixed single proof take the last element of `result.exploit.patch.attempts` whose `diff` is a non-empty string; for a fixed chain take `result.exploit.chain.patch.diff` (or the last attempt's `diff` if the record has `attempts`). `report_summary` = `summary.summary`; `source` = `summary.source` (fallback `""`); `mode` = `summary.mode` (default `"full"`). `render_text` prints the verdict block shown in the spec.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd cli && cargo test --test verdict`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cli/src/lib.rs cli/src/verdict.rs cli/tests/verdict.rs
git commit -m "feat(cli): add run verdict model and text rendering"
```

---

### Task 3: `prove` command and CLI entry point

**Files:**
- Create: `cli/src/prove.rs`, `cli/tests/prove.rs`
- Modify: `cli/src/lib.rs` (add `pub mod prove;`), `cli/src/main.rs`

**Interfaces:**
- Consumes: `worker::{Worker, resolve_worker, resolve_site, replay_url, CliError}`, `verdict::{build, render_text, exit_code, Verdict}`.
- Produces (used by Task 5's `mcp.rs` for the shared wait loop):
  - `pub struct ProveOptions { pub source: Option<String>, pub code: Option<String>, pub mode: String, pub timeout_s: u64, pub json: bool, pub quiet: bool, pub verbose: bool, pub worker: String, pub site: String }`
  - `pub async fn run(opts: ProveOptions, out: &mut dyn std::io::Write, err: &mut dyn std::io::Write) -> i32` — never calls `process::exit`; returns the exit code.
  - `pub async fn stream_steps(worker: &Worker, run_id: &str, timeout_s: u64, on_step: &mut (dyn FnMut(&str, &serde_json::Value) + Send)) -> Result<StreamEnd, CliError>` where `pub enum StreamEnd { Done, Error(String), Timeout }`; streams SSE, invokes `on_step(event_name, data)` for each event, falls back to polling `get_run` every 2 s on early stream end or transport error, and enforces the deadline.
  - `pub async fn wait_for_verdict(worker: &Worker, site: &str, run_id: &str, wait_s: u64) -> Result<WaitOutcome, CliError>` with `pub enum WaitOutcome { Finished(Verdict), Running }` — used by MCP `prove`/`get_run` (Task 5).
- CLI (`main.rs`, clap derive): global `--worker <url>`; subcommands `prove <source>` (flags `--code <text>`, `--mode full|reason` default `full`, `--timeout <s>` default `1200`, `--json`, `--quiet`, `--verbose`), `verify <bundle> [--key <pem>]`, `receipt <run_id> [-o <file>]`, `mcp` (added in Tasks 4–5; declare the enum variants in Task 4/5 as their modules land).

- [ ] **Step 1: Write the failing tests** (`cli/tests/prove.rs`, mock worker via `wiremock`)

- Success: mock `POST /runs` → 202; mock `GET /runs/{id}/events` → SSE body (`event: run`, two `step` events, `event: done` with summary); mock `GET /runs/{id}` → 200 with a marker-proven fixed summary/result. `run(opts, &mut out, &mut err)` returns `0`; with `json: true`, `out` parses as a `Verdict` with `status == ProvenAndFixed`; with text mode, `out` contains `PROVEN AND FIXED`, `err` contains the step lines.
- Early stream close: SSE body has only `step` events (no `done`); `GET /runs/{id}` returns 425 on the first call, then 200 with the finished run → returns `0` via polling fallback.
- Worker `error` event: SSE ends with `event: error` + `{"message":"Boom: failed"}`; `GET /runs/{id}` returns 404 or a result with `exploit.error` → returns `1`; `out` says NOT PROVEN/error and includes the message or replay link.
- 429 on submit → returns `2`, `err` contains the worker's detail message.
- Neither source nor `--code`, or both → returns `2` with a usage message on `err`, no HTTP call.
- Timeout: SSE hangs (a delayed mock response longer than `timeout_s: 1`) → returns `2`, `err` contains the `run_id` and the replay URL.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd cli && cargo test --test prove`
Expected: compile failure.

- [ ] **Step 3: Implement `cli/src/prove.rs` and `cli/src/main.rs`**

`prove::run`: validate inputs (`source` xor `code`, non-empty) → `Worker::new` → `submit` → map `CliError::Worker`/`Network` to a one-line `err` message and `2` → `stream_steps` with a closure printing `"  {step} {status}"` (+ ` — {reason|error}` when present) to `err` unless `json`/`quiet`; on `Timeout` print the run id and replay URL and return `2` → `worker.get_run(run_id)` (poll if still `None`) → `verdict::build` → `--json`: `serde_json::to_string_pretty` + newline to `out`; otherwise `render_text` to `out` → `exit_code`. `stream_steps` opens the SSE with `reqwest` + `eventsource_stream::Eventsource`; `event` names: `done` → `StreamEnd::Done`, `error` → `StreamEnd::Error(data["message"])`, others → `on_step`; if the stream ends without a terminal event or errors, poll `get_run` every 2 s (425 → `None`) until `Some` → `Done`; the whole loop races `tokio::time::sleep_until(deadline)` → `StreamEnd::Timeout`. `wait_for_verdict` reuses the same polling/SSE helpers but returns `Running` when `wait_s` elapses before the run finishes.

`main.rs`: `#[tokio::main] async fn main()` parses with clap, resolves worker/site, dispatches, and `std::process::exit(code)`. Unknown subcommands are clap usage errors (exit 2).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd cli && cargo test --test prove && cargo test --test verdict && cargo test --test worker`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cli/src/lib.rs cli/src/prove.rs cli/src/main.rs cli/tests/prove.rs
git commit -m "feat(cli): add prove command with streaming steps and verdict"
```

---

### Task 4: `verify` and `receipt` commands

**Files:**
- Create: `cli/src/verify.rs`, `cli/src/receipt_cmd.rs`, `cli/tests/verify.rs`
- Create: `cli/tests/fixtures/py_receipt.zip`, `cli/tests/fixtures/py_receipt_key.pem`, `cli/tests/fixtures/make_fixture.py`
- Modify: `cli/src/lib.rs` (`pub mod verify; pub mod receipt_cmd;`), `cli/src/main.rs` (add `verify`, `receipt` subcommands)

**Interfaces:**
- Consumes: `worker::{Worker, CliError}`.
- Produces:
  - `pub struct Verified { pub key_id: String, pub receipt: serde_json::Value }`
  - `pub fn verify_bundle(bundle: &[u8], keys_pem: &[String]) -> Result<Verified, CliError>` (returns `CliError::Receipt(msg)` for every failed check)
  - `pub fn verify_command(bundle_path: &Path, key_path: Option<&Path>, worker: &Worker, out: &mut dyn Write, err: &mut dyn Write) -> i32` (async variant `pub async fn run_verify(...) -> i32` because the default key is fetched over HTTP)
  - `pub async fn run_receipt(worker: &Worker, run_id: &str, output: Option<&Path>, out: &mut dyn Write, err: &mut dyn Write) -> i32`

- [ ] **Step 1: Generate the cross-language fixture**

Create `cli/tests/fixtures/make_fixture.py` (run once with `cd backend && uv run python ../cli/tests/fixtures/make_fixture.py`): builds a minimal run dir (events.jsonl with a run + exploit/verify/patch events sufficient for `receipt.build`, a routing.jsonl, a `result.json` shaped like a marker-proven fixed run) with a fixed Ed25519 test key, calls `receipt.build(run_id, run_dir, key)`, and writes `py_receipt.zip` and the public PEM `py_receipt_key.pem` next to the script. Commit the script and both files. The fixture is test data only (a throwaway key; never trusted by the worker).

- [ ] **Step 2: Write the failing tests** (`cli/tests/verify.rs`)

- Valid bundle built in-test with `ed25519_dalek::SigningKey` (zip with `receipt.json`, `receipt.sig`, `patch.diff`, `exploit.har`, file hashes matching, signature over `b"proofpatch-receipt-v1\n" + doc`) → `verify_bundle` returns `Ok` with the receipt; `key_id` matches.
- The committed Python fixture verifies with `py_receipt_key.pem` → `Ok` (pins cross-language compatibility).
- Tampered `receipt.json` → `Err(Receipt(...))` containing `the signature does not match`.
- Tampered `patch.diff` (hash mismatch) → `Err` containing `patch.diff was changed after signing`.
- Missing `receipt.sig` → `Err` containing `not a proofpatch receipt`; extra file → `Err` containing `files were added to or removed`; duplicate entry name → `Err`; wrong key (different key, same key_id mismatch) → `Err` containing `signed with a key that is not trusted here`; wrong schema → `Err` containing `this receipt version is not supported`; entry whose declared uncompressed size is 20_000_001 → `Err` mentioning too large (create with `zip` raw/stored entry metadata or a zip64 header; if hard to forge, assert a 20 MB+ zero-filled entry is rejected without allocating beyond the cap).
- `run_verify` with `--key` against the fixture writes the finding title/route and returns 0; with a tampered file returns 1; with a missing file path returns 2.
- `run_receipt` against a mock worker: 200 → writes the zip to `-o` and prints the path (returns 0); 409 → prints detail, returns 2; 503 → returns 2.

- [ ] **Step 3: Run tests to verify they fail**

Run: `cd cli && cargo test --test verify`
Expected: compile failure.

- [ ] **Step 4: Implement `cli/src/verify.rs` and `cli/src/receipt_cmd.rs`**

`verify_bundle`: open the zip from a `Cursor<&[u8]>`; reject `len > 8`, duplicate names, any entry `size() > 20_000_000`; read each entry through a limited reader capped at 20_000_000 + 1 bytes (reject if it exceeds). Take `receipt.json` and `receipt.sig` out; parse the sig JSON (`alg == "Ed25519"`, `signed == "receipt.json"`, base64 `signature`, `key_id`); parse each PEM via `ed25519_dalek::pkcs8::DecodePublicKey::from_public_key_pem`, compute `key_id` as `hex(sha256(raw 32 bytes))[..16]`, pick the matching key or return "signed with a key that is not trusted here"; verify signature over `CONTEXT + doc` with `ed25519_dalek::Verifier::verify`; parse the doc, require `schema == "proofpatch.receipt/1"`, require the remaining file-name set equals `receipt.files` keys (message lists the symmetric difference), and compare each file's SHA-256 hex. `run_verify` reads the bundle file (missing/unreadable → exit 2), loads keys (`--key` PEM or `worker.public_key_pem()`), prints on success: `VALID — <finding.title> on <finding.route>` plus `proven_at`, `fixed`/`outcome`, `key <key_id>`; on `CliError::Receipt` prints `INVALID — <msg>` to `err` and returns 1; other errors return 2. `run_receipt`: fetch bytes, choose output path (`-o` or `receipt-<run_id>.zip`), write, print path; worker errors → `err` + 2.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd cli && cargo test --test verify`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add cli/src/lib.rs cli/src/verify.rs cli/src/receipt_cmd.rs cli/src/main.rs cli/tests/verify.rs cli/tests/fixtures
git commit -m "feat(cli): add offline receipt verification and receipt download"
```

---

### Task 5: `mcp` command — stdio MCP server

**Files:**
- Create: `cli/src/mcp.rs`, `cli/tests/mcp.rs`
- Modify: `cli/src/lib.rs` (`pub mod mcp;`), `cli/src/main.rs` (add `mcp` subcommand, `--worker`)

**Interfaces:**
- Consumes: `worker::{Worker, resolve_worker, resolve_site}`, `prove::{wait_for_verdict, WaitOutcome, stream_steps, StreamEnd}`, `verdict::{build, render_text, Verdict}`, `verify::verify_bundle`.
- Produces:
  - `pub struct ProofpatchServer { worker: Worker, site: String }` (Clone)
  - `pub async fn serve(worker: Worker, site: String) -> anyhow::Result<()>` — builds the `rmcp` service and `serve(stdio())`, waits for exit.
  - Tool handlers (methods on `ProofpatchServer`, `#[tool_router(server_handler)]`):
    - `prove(Parameters<ProveParams>)` with `struct ProveParams { source: Option<String>, code: Option<String>, mode: Option<String>, wait_s: Option<u64> }` → `Result<CallToolResult, ErrorData>`
    - `get_run(Parameters<GetRunParams>)` with `struct GetRunParams { run_id: String }`
    - `verify_receipt(Parameters<VerifyParams>)` with `struct VerifyParams { path: String, key: Option<String> }`
    - `health()`

- [ ] **Step 1: Write the failing tests** (`cli/tests/mcp.rs`)

Spawn the built binary (`env!("CARGO_BIN_EXE_proofpatch")`) with `mcp --worker <mock>` and speak newline-delimited JSON-RPC on stdin/stdout:
- `initialize` (protocolVersion from the response or `"2025-06-18"`, clientInfo, capabilities `{}`) → response has `serverInfo.name == "proofpatch"`; then send `notifications/initialized`.
- `tools/list` → four tools named `prove`, `get_run`, `verify_receipt`, `health`; `health` has `annotations.readOnlyHint == true` and `prove` does not.
- `tools/call` `health` against the mock worker → `isError` not true and the content mentions `"sandbox"`.
- `tools/call` `prove` with both `source` and `code` → `isError == true` with a message naming the problem; with neither → same.
- `tools/call` `prove` against a mock worker whose run finishes within `wait_s` → content text parses as a `Verdict` with `status == "proven_and_fixed"` and `structuredContent` carries the same object.
- `tools/call` `prove` with `wait_s: 1` and a mock run that never finishes → content parses as `{"status":"running","run_id":...}`; then `tools/call` `get_run` after the mock returns 200 → finished verdict.
- `tools/call` `verify_receipt` on the fixture with its key → valid; on a tampered copy → `isError == true`.
- `tools/call` `prove` when the mock returns 429 → `isError == true` with the worker detail; the server still answers a following `tools/list` (session alive).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd cli && cargo test --test mcp`
Expected: compile failure.

- [ ] **Step 3: Implement `cli/src/mcp.rs`**

`#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]` for the param structs; `#[tool(description = "...", annotations(title = "...", read_only_hint = true))]` on the three read-only tools. Each tool returns `Ok(CallToolResult)` built from JSON: helper `fn json_result(v: &serde_json::Value) -> CallToolResult` = `CallToolResult::success(vec![ContentBlock::text(pretty)])` with `structured_content = Some(v.clone())`; tool-level failures = `CallToolResult::error(vec![ContentBlock::text(msg)])`. `prove`: validate xor source/code and non-empty → `submit` → if `mode` given pass it, default `full` → `wait_for_verdict(worker, site, run_id, wait_s.unwrap_or(120).clamp(1, 1800))` → `Finished(v)` → `serde_json::to_value(&v)`; `Running` → `json!({"status":"running","run_id":run_id,"replay_url":replay_url(site, run_id)})`. `get_run`: `get_run` → `None` → running JSON; `Some(resp)` → `Verdict` JSON. `verify_receipt`: read file → keys from `key` PEM or worker `/receipts/key` → `verify_bundle` → `{"valid":true,"receipt":...}` or tool error with the message. `health`: worker `/health` JSON. `serve`: `let service = server.serve(stdio()).await?; service.waiting().await?; Ok(())` (per rmcp 3 README; `#[tool_router(server_handler)]` with `#[tool_handler(name = "proofpatch", version = env!("CARGO_PKG_VERSION"), instructions = "...")]` if custom metadata is needed).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd cli && cargo test --test mcp`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cli/src/lib.rs cli/src/mcp.rs cli/src/main.rs cli/tests/mcp.rs
git commit -m "feat(cli): add mcp stdio server with prove, get_run, verify_receipt and health"
```

---

### Task 6: npm wrapper, platform packages and build script

**Files:**
- Create: `cli/npm/wrapper/package.json`, `cli/npm/wrapper/bin/proofpatch.js`, `cli/npm/build.mjs`, `cli/tests/npm-shim.mjs` (plain Node test using `node:test`)

**Interfaces:**
- Consumes: a built `proofpatch` binary and the version string in `cli/Cargo.toml`.
- Produces: `cli/npm/dist/proofpatch/` and `cli/npm/dist/@proofpatch/cli-<platform>/` ready for `npm pack`/`npm publish`.

- [ ] **Step 1: Write the failing shim test** (`cli/tests/npm-shim.mjs`, run with `node --test cli/tests/npm-shim.mjs`)

- Spawn `node cli/npm/wrapper/bin/proofpatch.js --version` with `PROOFPATCH_CLI_BIN` pointing at a tiny executable shell script that prints its args and exits 7 → stdout shows `--version`, exit code is 7.
- With `PROOFPATCH_CLI_BIN` unset and no matching platform package installed → exit 1, stderr lists the supported platforms (`darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64`, `win32-x64`).
- The wrapper `package.json` has `name == "proofpatch"`, `bin.proofpatch == "bin/proofpatch.js"`, and `optionalDependencies` with exactly the five `@proofpatch/cli-*` names at the same version as `version`.

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test cli/tests/npm-shim.mjs`
Expected: FAIL (files missing).

- [ ] **Step 3: Implement the wrapper and build script**

`wrapper/bin/proofpatch.js`: CommonJS, `#!/usr/bin/env node`; if `process.env.PROOFPATCH_CLI_BIN` is set use it; else map `process.platform`/`process.arch` to `@proofpatch/cli-<platform>` and resolve the package's `package.json` with `require.resolve` (binary `proofpatch.exe` on win32, else `proofpatch`), catching `MODULE_NOT_FOUND` to print the supported list and exit 1; `spawnSync(bin, process.argv.slice(2), { stdio: "inherit" })`; forward termination signals to the child; exit with `result.status ?? (result.signal ? 1 : 1)`. `wrapper/package.json`: `"name": "proofpatch"`, `"version": "0.1.0"`, `"bin": {"proofpatch": "bin/proofpatch.js"}`, `"files": ["bin"]`, `"engines": {"node": ">=18"}`, `"optionalDependencies"` with the five packages at `"0.1.0"`, `"license": "MIT"`, `"repository"` pointing at `github.com/Harrylever/proofpatch`.

`cli/npm/build.mjs`: reads the version from `cli/Cargo.toml` (`^version = "..."`), takes `--binary <path>` and `--platform <darwin-arm64|...>` (default: host), clears and recreates `cli/npm/dist/proofpatch/` (copying wrapper files and rewriting `version` + optionalDependencies) and `cli/npm/dist/@proofpatch/cli-<platform>/` with `package.json` (`name`, `version`, `os`, `cpu`, `files: ["proofpatch"]`, `license`, `repository`) and the binary copied as `proofpatch` (`proofpatch.exe` on win32) with mode 0755.

- [ ] **Step 4: Run the shim test and a local pack/install smoke**

Run: `node --test cli/tests/npm-shim.mjs`
Expected: PASS.
Run: `cd cli && cargo build --release && node npm/build.mjs --binary target/release/proofpatch --platform darwin-x64` (use the host triple from `rustc -vV | grep host`).
Then `npm pack` the wrapper and the host platform package in `cli/npm/dist/...`, `npm install ./proofpatch-0.1.0.tgz ./proofpatch-cli-<platform>-0.1.0.tgz` into a temp directory, and run `npx proofpatch --version` and `npx proofpatch --help`. If npm cannot satisfy the optional dependency from tarballs, verify the shim with `PROOFPATCH_CLI_BIN=$PWD/cli/target/release/proofpatch node cli/npm/wrapper/bin/proofpatch.js --version` and note it for the post-publish smoke.

- [ ] **Step 5: Commit**

```bash
git add cli/npm cli/tests/npm-shim.mjs
git commit -m "feat(cli): add npm wrapper, platform packages and build script"
```

---

### Task 7: CI job, publish workflow, Makefile and AGENTS.md

**Files:**
- Modify: `.github/workflows/ci.yml`, `Makefile`, `AGENTS.md`
- Create: `.github/workflows/publish-cli.yml`

**Interfaces:**
- Consumes: Tasks 1–6 (`cli/` crate, `cli/npm/build.mjs`, `cli/tests/npm-shim.mjs`).
- Produces: CI `cli` job; manual `publish-cli` workflow; `make cli`, `make cli-test`.

- [ ] **Step 1: Add the `cli` CI job**

In `ci.yml`, add a `cli` job on `ubuntu-latest`: checkout; `dtolnay/rust-toolchain@stable` with components `rustfmt, clippy`; `cargo fmt --manifest-path cli/Cargo.toml --check`; `cargo clippy --manifest-path cli/Cargo.toml --all-targets -- -D warnings`; `cargo test --manifest-path cli/Cargo.toml`; `node --test cli/tests/npm-shim.mjs`.

- [ ] **Step 2: Add the publish workflow**

`.github/workflows/publish-cli.yml`: `on: workflow_dispatch` with inputs `dry_run` (boolean, default true) and `version` (string, optional — must match `cli/Cargo.toml` version). `permissions: contents: read, id-token: write`. Jobs:
- `build` matrix: `{runner: macos-14, platform: darwin-arm64}`, `{macos-13, darwin-x64}`, `{ubuntu-latest, linux-x64}`, `{ubuntu-24.04-arm, linux-arm64}`, `{windows-latest, win32-x64}`. Steps: checkout, `dtolnay/rust-toolchain@stable`, `cargo test --manifest-path cli/Cargo.toml`, `cargo build --release --manifest-path cli/Cargo.toml`, `node cli/npm/build.mjs --binary <target path> --platform <platform>`, upload the platform package folder as an artifact.
- `publish` needs `build`, `runs-on: ubuntu-latest`, steps: download artifacts, checkout, setup-node with `registry-url: https://registry.npmjs.org`, then for each of the five platform packages and finally the wrapper run `npm publish --access public --provenance` (with `--dry-run` when `inputs.dry_run`), env `NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}`. If `secrets.NPM_TOKEN` is empty, fail early with a clear message.

- [ ] **Step 3: Makefile and AGENTS.md**

`Makefile`: `cli: ; cd cli && cargo build --release`; `cli-test: ; cd cli && cargo test && node tests/npm-shim.mjs`. `AGENTS.md` Commands: add `CLI: (cd cli && cargo test)`, `MCP server: cd cli && cargo run -- mcp`, and a line that the npm packages are assembled with `node cli/npm/build.mjs`.

- [ ] **Step 4: Verify locally**

Run: `make cli-test` and `cd cli && cargo fmt --check && cargo clippy --all-targets -- -D warnings`; check the workflow YAML parses with `python3 -c "import yaml,sys; yaml.safe_load(open('.github/workflows/publish-cli.yml'))"` (or `uv run python` with pyyaml if available).
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add .github/workflows/ci.yml .github/workflows/publish-cli.yml Makefile AGENTS.md
git commit -m "ci(cli): test the rust cli and add the npm publish workflow"
```

---

### Task 8: Docs page, landing card, README, PARITY, BUILD_LOG, GitHub issue

**Files:**
- Modify: `frontend/src/components/landing.tsx`, `frontend/src/components/docs.tsx`, `README.md`, `docs/PARITY.md`, `BUILD_LOG.md`
- Create (GitHub): issue `G7: Agent mode — npm CLI and MCP server` on `Harrylever/proofpatch`

**Interfaces:**
- Consumes: the CLI/MCP commands and flags from Tasks 3–5; the npm package name from Task 6.

- [ ] **Step 1: Landing card**

In `PLATFORM` (`landing.tsx`), the "Agent mode" entry becomes `body: "An MCP server and CLI, so a coding agent can prove a repo before it opens a pull request."`, `snippet: "npx proofpatch prove <repo>"`, `live: true`. Do this edit now but **do not merge to `main`** until Task 9's publish and smoke test pass.

- [ ] **Step 2: Docs section**

In `docs.tsx`: add `{ id: "agent", label: "Agent mode" }` to the nav list after `pull-requests`, and a `<Section id="agent" title="Agent mode">` before `sandbox` covering: `npx proofpatch prove <github-url>` (flags `--mode reason`, `--json`, `--timeout`, `--worker` / `PROOFPATCH_WORKER`, `--code`), exit codes 0/1/2, `proofpatch verify <receipt.zip> [--key key.pem]`, `proofpatch receipt <run_id>`, MCP setup (`claude mcp add proofpatch -- npx -y proofpatch mcp`) and a generic `mcpServers` JSON block, the four tools (`prove`, `get_run`, `verify_receipt`, `health`), and a paragraph that CLI and MCP runs are anonymous public-worker runs under the same limits as the web page (prepared targets, throwaway sandboxes when enabled, per-visitor and daily caps). Use the existing `P`, `H3`, `CodeBlock`, `Table`, `C` components.

- [ ] **Step 3: README, PARITY, BUILD_LOG**

- `README.md`: add `### Agent mode (CLI and MCP)` after `### Audit and prove from the command line` with `npx proofpatch prove <repo>`, `npx proofpatch mcp`, and a pointer to `/docs#agent`.
- `docs/PARITY.md`: G7 row → `have` with what shipped (`cli/` Rust crate, npm wrapper + five platform packages, MCP tools, docs/landing) and the evidence line (tests + live smoke, filled in Task 9); add a progress-log line for `feat/agent-mode`.
- `BUILD_LOG.md`: append a line under `## Tue 22 Dec 2026` (create the heading if the branch is behind on date: use today's date) describing the CLI, MCP server, npm packages and docs/landing change with test counts.
- Open the GitHub issue once, before the PR: `gh issue create --repo Harrylever/proofpatch --title "G7: Agent mode — npm CLI and MCP server" --body "**Parity ID:** G7 · **Artboard:** Main.dc.html · **Size:** M · Tracked in \`docs/PARITY.md\`.

An npm-runnable CLI (\`npx proofpatch prove <repo>\`) and a stdio MCP server (\`npx proofpatch mcp\`) wrapping the public worker, so a coding agent can prove a repo before it opens a pull request.

**Done when:** an npm-runnable CLI and an MCP server wrap the worker."` — put the issue number in the G7 PARITY row.

- [ ] **Step 4: Verify frontend**

Run: `cd frontend && bun run lint && bun run build`
Expected: both pass. (In the worktree, run `bun install --frozen-lockfile` first if `node_modules` is absent.)

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/landing.tsx frontend/src/components/docs.tsx README.md docs/PARITY.md BUILD_LOG.md
git commit -m "docs(agent): document agent mode and mark the landing card live"
```

---

### Task 9: Publish, live smoke test, PR

**Files:** none (release and verification steps).

**Interfaces:** consumes the merged work of Tasks 1–8.

- [ ] **Step 1: Push the branch and open the PR** (title `feat(cli): add rust agent-mode cli and mcp server`, body with every template section, noting the card flip is pending publish).
- [ ] **Step 2: Publish (user-gated).** Needs the user's npm account: either the user adds an `NPM_TOKEN` repository secret and triggers `publish-cli` (dry run first, then real), or the user runs `npm login` on this machine and publishes the five platform packages + wrapper from `cli/npm/dist/`. Do not attempt to publish without the user's go-ahead.
- [ ] **Step 3: Live smoke from the registry.** `npx -y proofpatch prove https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express` → exit 0, `PROVEN AND FIXED`, replay link loads; `npx -y proofpatch verify <that run's receipt zip>` → VALID; `claude mcp add proofpatch -- npx -y proofpatch mcp` and a `prove` tool call in Claude Code returns a verdict.
- [ ] **Step 4: Record evidence** in PARITY (G7 row + progress log) and BUILD_LOG, commit, and ask the user before merging to `main` (which deploys the live site with the flipped card).

## Self-Review

- **Spec coverage:** crate layout (Tasks 1–5), `prove` behavior/verdict/exit codes (Tasks 2–3), `verify`/`receipt` (Task 4), MCP tools/annotations/timeout (Task 5), npm wrapper/platform packages/build script (Task 6), CI + release workflow + Makefile/AGENTS (Task 7), landing/docs/README/PARITY/BUILD_LOG/issue (Task 8), publish + smoke + PR (Task 9). Non-goals (no backend changes, no route filter, no PR opening from CLI) are in Global Constraints.
- **Review Focus coverage:** each of the six lines has a named test in Tasks 1, 3, 4, 5, 6.
- **Type consistency:** `Worker` methods and `CliError` variants used in Tasks 2–5 match Task 1; `Verdict`/`Status` fields used in Tasks 3 and 5 match Task 2; `wait_for_verdict`/`WaitOutcome` defined in Task 3 are consumed in Task 5; `verify_bundle` defined in Task 4 is consumed in Task 5.
