# Attack chains: prove two flaws end to end (G6 / #59)

**Date:** 2026-12-22 · **Branch:** `feat/attack-chains` · **Parity:** G6 (issue #59)

## Intent and why

Two medium flaws can make one critical. Today proofpatch proves one finding at a time, so a repo
with an open redirect and an SSRF is reported as "redirect (low) found, not proven; SSRF found,
not proven" — or proves only the redirect — and misses that together they reach an internal
service. G6 makes the pipeline attempt and prove a two-flaw chain in the sandbox, fix one link,
and re-fire the chain to show it is broken. The landing card "Attack chains" (currently "Not live
yet") turns "Live today" in a separately approved follow-up, once the target is prepared on the
worker and a public run reproduces it.

The issue's done-when: **the pipeline can attempt and prove a two-flaw chain in the sandbox.**

## Goals

- A new chain stage runs in full mode when triage finds both an open redirect and an SSRF in the
  same repo and sandbox language.
- Nexus writes one HTTP plan that uses the first flaw to reach the second (the plan decides the
  order); the harness enforces a strict chain rule and proves the chain only with a structural,
  harness-owned oracle — never a model judgement.
- When the chain is proven, the patch stage fixes the root cause of one link, rebuilds, and the
  same chain plan must no longer reach the canary while normal use on both routes still passes.
- The chain appears in `result.json`, the Markdown report, the run page and the agent fix prompt
  as its own result: "Open redirect → SSRF, proven end to end".
- A new deliberately vulnerable demo target `targets/vuln-chain` demonstrates it: neither flaw
  alone reaches the canary, the chain does. Its prepared-target entry lands here; preparing it on
  the worker happens in the follow-up.

## Non-goals / anti-goals

- No chains of three or more flaws, and no arbitrary pairs: v1 composes exactly one open redirect
  and one SSRF. Other pairs stay out.
- No new sandbox capabilities or network: the only allowed destination is the existing canary
  service (`http://canary:8080/<token>`), exactly as for single-finding SSRF.
- No weakening of public-mode limits: chain runs happen only in full mode (local/remote sandbox)
  on a prepared target or a signed-in run, as today; reason mode and pasted code are unchanged.
- No judged or model-confirmed chain proofs. If the oracle does not pass, the chain is not proven
  and the run falls back to today's single-finding flow.
- Chain runs do not open pull requests, issue receipts or register with PR Guard in v1 (those
  stay bound to a single-finding marker proof).
- Do not mark either individual finding `fix_verified` when the chain is fixed: one link was
  fixed, not both findings' root causes.

## Constraints

- `exploit.prove()` and `families.py` already own harness tokens and structural oracles for
  `open_redirect` (`Location` must be `https://redirect.proofpatch.invalid/<token>`) and `ssrf`
  (only `http://canary:8080/<token>`). The chain rule extends the same harness-owned token model;
  it must not let a plan name any other host.
- `run_exploits()` stops at the first proven finding and patches it; `_annotate_evidence`,
  `verification_summary`, `build_report`, `home.tsx` and `run-view.tsx` read
  `exploit.proven` / `exploit.patch`. A chain result is additive (`exploit.chain`) and leaves
  `exploit.proven` null, so existing receipt/PR/guard eligibility stays safely false.
- Patches touch source files only (`patch._safe`), and edit application reuses the exact
  search-and-replace + re-indent logic of `patch.py`.
- The mapper must find both sinks in `targets/vuln-chain` with tainted input, otherwise the chain
  never starts. The builder verifies this with the real mapper in a test.

## Approaches considered

### A. Harness-enforced chain stage with a model-written plan (chosen)

A new `chain` stage runs before single-finding proofs. It pairs triaged exploitable findings of
kind `open_redirect` and `ssrf`, asks Nexus for one request plan that chains them, validates it
against a strict harness rule, fires it, and proves it only when the canary log shows the run's
token *and* either a 3xx `Location` or a response body carries the canary marker. A chain patch
then fixes one link and re-fires the same plan against the rebuilt app.

**Why:** it stays inside the existing sandbox and canary model, the proof is deterministic and
harness-owned (no model verdict can prove a chain), and the demo target can make the chain
strictly stronger than either single flaw. It is also the only approach that meets the issue's
done-when without inventing a new oracle per pair.

### B. Model-proposed chains from any two findings with marker proof

Reuse the marker proof for a two-request plan and let the model choose any pair.

**Rejected:** blind chains (canary-only, nothing reflected in a response) cannot be proven with a
marker, and a model-chosen marker is weaker evidence than a structural oracle. It also widens the
surface to arbitrary pairs with no clear rule.

### C. Static chain detection only

Flag "these two could compose" in triage and let the existing single-finding proof prove whichever
link is provable.

**Rejected:** it does not prove a chain end to end; the issue's done-when fails.

## Design

### Chain candidates and stage order

- After triage, `run_exploits()` computes the sandbox language as today and collects **all**
  exploitable findings for that language (`parsed`, `exploitable`, `provable`) — the whole list,
  not the `top`-sliced `targets` list. If `all_findings` (benchmark counting) or the run is not
  full mode, no chain stage runs.
- A chain candidate is a pair (one `open_redirect` finding, one `ssrf` finding) in that set. If
  no such pair exists, the chain stage is skipped silently with zero model calls. If several
  exist, try the highest-ranked pair first (triage order already sorts by exploitability and
  score); v1 attempts at most one pair.
- A chain outranks single findings. The chain stage runs **before** single-finding proofs,
  inside the same sandbox that is already up; the canary service is added whenever a chain pair
  exists (not only when the SSRF finding is inside the `top` slice), and the exploit step's
  `trying` payload lists the chain pair first.
- If the chain is proven, the pipeline does not try single-finding proofs and patches the chain
  instead — the run headlines the chain even when a higher-scoring single finding exists. If the
  chain is not proven, its attempt record is kept under `exploit.chain` (`proven: false`,
  attempts, failure kind) and the pipeline continues with the existing single-finding flow
  unchanged (top-`top` slice, canary as today).

### Chain proof oracle (`families.py`)

New constants and helpers beside the existing families:

- `CHAIN_PAIR = ("open_redirect", "ssrf")` and a helper `chain_candidate(findings)` returning the
  pair or `None`.
- A per-run harness token, as for other families. The canary URL is
  `http://canary:8080/<token>` (reuse `attack_value("ssrf", token)`), the canary marker
  `pp-canary-<token>` (reuse `harness_marker("ssrf", token)`).
- `check_chain_plan(plan_steps, redirect_finding, ssrf_finding, token)` returns `''` or the
  problem; a non-empty problem means the plan is **never fired** (same treatment as
  `check_plan`):
  1. the plan contains the exact canary URL (raw or URL-encoded forms), and no other absolute URL
     host besides `canary` and `target` (the same decode-and-scan rule as the SSRF rule);
  2. the redirect finding's route path (template with `:param`/`{param}`/`<param>` segments
     matched as one segment) appears in some step's path or body, and the SSRF finding's route
     path appears in some step's path or body — both flaws are actually in the chain;
  3. every step is a normal plan step (method, path starting with `/`) as `parse_plan` enforces.
- `chain_hits(responses, marker, canary_log)` returns evidence only when **both** hold:
  1. the canary log contains the token path (`/<token>`), i.e. the server actually made the
     request; and
  2. a response is a 3xx whose `Location` carries the canary URL **or** a response body contains
     `pp-canary-<token>` (the end effect came back through the chain).
  Returns a small evidence dict (`canary_logged`, `redirect_status`, `location`, `body_excerpt`)
  or `None`. No baseline check and no judge fallback: the token is random per run.

### Chain planning and proof (`chain.py`)

A new module `backend/proofpatch/chain.py`:

- `SYSTEM` prompt for a `chain` step (Nexus Auto, `max_tokens` like exploit, medium effort): you
  are proving that two flaws compose in a sandbox you own; reply with ONLY
  `{"steps": [...], "explanation": string under 40 words}` in the same step format as the exploit
  plan. The prompt gives both findings (kind, route, sink call and file:line, triage note, code
  context from `exploit.build_context` for each path — bounded like `exploit._prompt`), the app
  routes/setup/seed, the exact canary URL, and the chain rule in plain words: send the canary URL
  only as the destination the first flaw will pass to the second (never as a direct URL the app
  fetches on its own, if the app rejects it); the only host the server may end up requesting is
  the canary. It tells the model that redirects are not followed by the harness, and that a
  server-side fetch may or may not follow redirects.
- `prove_chain(redirect_finding, ssrf_finding, sb, nexus, root, files, attempts=2, emit=...)`
  mirrors `exploit.prove`: plan, parse, validate with `check_chain_plan`, fire, check
  `chain_hits`; on a rejected/unusable/unproven attempt retry once with the responses/logs as
  feedback. Records `{kind: "chain", finding_ids: [redirect_id, ssrf_id], hops: [{id, kind,
  label, route, where}, ...], confirmed, proof: "chain_canary" | None, plan, explanation,
  attempts, evidence, failure_kind}`. Emits `attempt` events with `stage: "chain"` (plan) and
  `stage: "chain_verify"` (confirmed/evidence) carrying the chain record id.
- The existing `exploit.system(lang)` stack notes are reused where relevant; if the app's
  language is not JavaScript, the chain stage still applies the same oracle and prompts with the
  language note.

### Patching the chain

`patch_chain(chain, original, nexus, src, files, work, attempts=2, emit=...)` in `chain.py`:

- Builds a context from both findings' `exploit.build_context` (bounded) and a `patch`-style
  prompt: "Two proven flaws chain: <redirect route> (open redirect) → <ssrf route> (SSRF). This
  plan reached the internal canary: <steps>. Fix the root cause of one link with the smallest
  safe change (for example allowlist redirect destinations, or stop the fetch following a
  redirect off-site / re-validate the final URL); do not block just the canary host or one
  payload; keep both routes working for normal use; source files only." Reply shape matches
  `patch.parse_patch` (`edits`, `explanation`, `check`), reusing `patch.parse_patch`,
  `patch.apply_edits`, `patch.unified_diff`, `patch._safe` and the source-only rule.
- Normal-use check must pass on the ORIGINAL app first, and its steps must request **both**
  findings' routes (reuse `patch._affected_route_steps` for each path; otherwise reject with
  feedback). This prevents "fixed" from meaning "one route deleted".
- Each attempt patches a fresh copy in `work/patched`, builds it with `Sandbox(patched,
  original.spec)` and fires the same chain plan once:
  - chain blocked when every step answered (`refire.probe_complete`) and `chain_hits` returns
    `None` on the patched app (fresh sandbox, so the canary log has no earlier hit);
  - normal-use check passes on the patched app, with the marker arriving from a request to one of
    the two routes (`_affected_route_steps` / `_answer_ok` as in `patch.py`);
  - `fixed = chain_blocked and still_works`. Record the same shape as `patch_and_reprove`
    (`fixed`, `exploit_blocked`, `outcome` from `verification.classify_outcome`, `diff`,
    `explanation`, `attempts`, `regression.normal_use_passed`, `diff_review.route_usable`,
    `not_tested: ["payload variants for the chain", "related routes/handlers sharing the root
    cause"]`). Because no chain payload variants are generated in v1, the outcome is at most
    `blocked_original_payload`, never `root_cause_verified` — recorded honestly.
- Emits `attempt` events with `stage: "chain_patch"` and `stage: "chain_reprove"`.

### Pipeline integration (`pipeline.py`)

- `run_exploits()` gains the chain stage described above. Result additions:
  `out["chain"] = {...}` (the chain record with `proven`/`confirmed`, `patch`, `evidence`) and
  `out["chains"] = [chain]` (list, one entry in v1). `out["proven"]` and `out["patch"]` stay for
  single-finding proofs and stay empty on a chain-proven run.
- Step events: the existing `exploit` / `verify` / `patch` steps carry `chain` info in their
  start/done payloads (`step="exploit", status="done", chain_proven=...`), and the step names do
  not change, so the step rail and SSE consumer keep working. New attempt stages are additive.
- `_annotate_evidence(result, exploit_out)`: when a chain is confirmed, both findings in the pair
  get `execution_status = "proven"`, `proof_binding = "chain"`, `chain = <chain id>` and
  `evidence_state = "proven"` (from `finding_state` with `proven=True`, `patch=None`); their
  `fix_status` stays `not_attempted` — the chain record holds the fix outcome. All other findings
  keep today's behaviour.
- `result["verification"]`: `verification_summary(chain_patch)` when the chain was patched, else
  unchanged. `result["ir"]` / `build_ir` receive the exploit dict as today; a chain proven run
  has `proven` empty, so the IR records no single-finding proof — acceptable for v1 (builder may
  surface the chain id in the IR if trivial).
- `build_report()`: when `exploit.chain` exists, add a "## Attack chain" section to the Markdown
  (title "Open redirect → SSRF", both hops with route/location, the plan steps, the canary
  evidence, and the fix: diff, explanation, normal use, outcome, or why it was not fixed), and
  when the chain is proven build the agent fix prompt for the chain fix (both findings and the
  plan) so "Copy AI fix prompt" works for chain runs. If the chain was attempted but not proven,
  the report says so in one line ("a chain of open redirect and SSRF was attempted and not
  proven"). Report JSON facts carry `chain` alongside `proven`/`findings`.
- `cli.py` / worker summaries: include a one-line chain summary in the CLI output and `done`
  event (`chain: {title, proven, fixed}`) — additive fields, old saved runs report none.

### Run page and landing

- `frontend/src/lib/api.ts`: extend `RunResult`/`Attempt` types with the additive `chain` record
  and the new attempt stages; keep old saved runs valid (all optional).
- `run-view.tsx`: a "Attack chain" card beside the Attack path section when `exploit.chain` is
  present — two hops (label, route, location) joined by an arrow, proof status ("Proven end to
  end — canary reached" or "Not proven"), and the fix status ("Chain broken — one link fixed" or
  "Not fixed"). The two findings' finding rows show a "proven (chain)" tag from
  `execution_status`/`proof_binding`. Reuse existing typography and card classes; no new
  component library.
- `landing.tsx`: the "Attack chains" platform card stays "Not live yet" in this PR; the follow-up
  flips it to `live: true` once the demo target is prepared and a public chain run is saved. Its
  body/snippet stay as written. The chain demo entry in `run-form.tsx` quick targets also lands
  in the follow-up. `useRun.ts` handles the new attempt stages by ignoring or logging them (they
  are not required for the live step state).
- Docs: `docs/PARITY.md` G6 row → `partial` with the done-when note (pipeline + local run done,
  public run pending), progress log entry; append a `BUILD_LOG.md` line; the follow-up sets G6 to
  `have` and closes issue #59. If `docs.tsx` lists proof families, add one sentence about chains.

### Demo target `targets/vuln-chain`

Express app, `node:22-slim`, same Dockerfile shape as `vuln-express` (copy `package.json`,
`npm install --omit=dev`, copy `server.js`, `USER node`, port 3000):

- `GET /health` → `{ ok: true }`.
- `GET /go?url=...` → `res.redirect(req.query.url)` — open redirect (CWE-601).
- `GET /preview?url=...` → rejects anything not starting with `/` (400); otherwise fetches
  `http://127.0.0.1:3000${url}` with Node's `fetch` (follows redirects) and returns the body as
  text — SSRF (CWE-918) that alone cannot leave the site.
- The chain: `GET /preview?url=/go?url=http://canary:8080/<token>` → the server fetches `/go`,
  which 302s to the canary, the fetch follows it, the canary logs `/<token>` and returns
  `pp-canary-<token>` as the preview body.
- README states it is deliberately vulnerable and what the two flaws are. The prepared-target
  registration (`targets.py` entry `key="vuln-chain"`, `scripts/public_prepare.sh` build + offline
  check, and the deploy health-check list) lands in the **follow-up**, not this PR: merging a
  `backend/**` change to `main` runs `public_prepare.sh` and would expose the target on the live
  worker before the follow-up is approved., label "Chain app", path `targets/vuln-chain`,
  workdir `/app`, owner `node:node`) and to `scripts/public_prepare.sh` (build cache image +
  offline check), so the public worker can run it like the other demo apps.
- **If the real mapper does not flag `targets/vuln-chain` as written, reshape the demo target
  only.** Never widen mapper or triage detection rules for a demo; the mapper's existing
  open-redirect and SSRF rules must stay as they are for every repo.

### Configuration, docs and tracking

- No new environment variables or keys. `CLERK_*`, sandbox limits and public caps are unchanged.
- **This PR stops at offline evidence + a local full run.** The merge gate is the offline test
  suite, frontend lint/build, and a local full run on `targets/vuln-chain` through the CLI or
  local worker that proves the chain, fixes one link and re-fires it blocked, saved under
  `gallery/` (not committed if `gallery/` runs are local artifacts — follow existing practice for
  gallery saves). In this PR: `docs/PARITY.md` G6 moves to `partial` (pipeline and local run
  done; public run pending), a `BUILD_LOG.md` line is added, and the landing "Attack chains" card
  stays "Not live yet".
- **Follow-up after merge, approved separately by the human:** register and prepare `vuln-chain`
  (`targets.py`, `public_prepare.sh`, deploy health check), run it publicly and save that run, flip the
  landing "Attack chains" card to `live: true`, add the chain demo to `run-form.tsx` quick
  targets, set `docs/PARITY.md` G6 to `have`, and close issue #59. These touch `main` / the live
  worker, so they are not part of this branch's work.

## Verification

- New `backend/tests/test_chain.py` (offline, fakes like `test_exploit.py`/`test_refire.py`):
  - the real mapper finds both an `open_redirect` and an `ssrf` finding in `targets/vuln-chain`
    with tainted input, so pairing triggers;
  - candidate pairing picks one redirect + one SSRF, skips when either is missing, skips
    `all_findings` and reason mode;
  - `check_chain_plan` rejects: missing canary URL, any other absolute host, a plan that does not
    touch one of the two routes, malformed steps; accepts a valid encoded chain plan;
  - `chain_hits` requires both the canary log hit and (3xx Location or body marker); either alone
    is not proof;
  - `prove_chain` proves with a fake sandbox/canary, retries with feedback, never fires a
    rejected plan, never upgrades to judged;
  - `patch_chain` applies edits, rejects a normal-use check that misses one route, blocks the
    chain on the patched fake sandbox, reports `fixed` only when blocked + normal use passed,
    keeps `root_cause_verified` false, and classifies failures (build failure, still reaches
    canary, normal use broken, probe incomplete);
  - pipeline integration: a chain-proven run marks both findings `proven` with
    `proof_binding == "chain"`, sets `exploit.chain`, leaves `exploit.proven` null, and a
    chain-not-proven run falls through to the existing single-finding proof unchanged;
  - report markdown/agent prompt contain the chain section; `_annotate_evidence` leaves other
    findings untouched.
- Existing suites: `(cd backend && uv run pytest)` stays green (801+ tests);
  `(cd frontend && bun run lint && bun run build)` passes.
- Live: a local full run on `targets/vuln-chain` through the CLI or local worker proves the
  chain, fixes one link, and re-fires the chain blocked; saved as a gallery run. This is this
  PR's done-when evidence. The follow-up (separate human approval) runs `public_prepare.sh` on
  the worker and reproduces it publicly.

## Builder decisions

The builder may choose module-internal helper names, the exact chain record field names beyond
those named above, the prompt wording, the run-page card layout, and whether chain payload
variants are added later. The following are fixed: the chain stage runs before single proofs only
in full mode and only for one `open_redirect` + `ssrf` pair; the oracle requires the canary log
plus a response signal; no other host may ever appear in a fired chain plan; one link is fixed
and the chain must be blocked while both routes pass normal use; `exploit.proven` stays null and
individual findings are never marked `fix_verified` by a chain patch; reason mode, pasted code,
receipts, PR opening and PR Guard are untouched.
