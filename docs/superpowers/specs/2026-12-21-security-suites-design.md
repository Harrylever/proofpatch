# Security suites: authorization, sessions, CSRF, dependency CVEs, config — design

Date: 2026-12-21
Status: approach chosen (suites layer, one finding contract), pending design approval

## Intent and why

proofpatch's flaw families are all one shape: request input reaches a risky call. Five
OWASP categories cannot be expressed that way — broken access control, session
management, CSRF, vulnerable components, security misconfiguration — so today they are
excluded everywhere: not mapped, not proven, and listed as out-of-scope in every
benchmark manifest (NodeGoat's tutorial names them all).

This adds the five families with the tool's honesty kept intact:

- where the flaw can be **demonstrated** in the sandbox, the harness proves it with a
  harness-owned oracle (no model verdict): user A reading user B's object, a state
  change accepted without a CSRF token, a session cookie that survives login or logout;
- where an exploit is the wrong kind of proof (a vulnerable dependency version), the
  finding is **confirmed deterministically** — an advisory match against the pinned
  version, with reachability shown — and labelled `confirmed`, never `proven`;
- where a patch can be applied in source and re-checked with the same oracle, the
  existing patch loop verifies it; where it cannot (a dependency bump), the report
  recommends and never patches.

## Goals

- **One finding contract** across all families (new `type` field: `route-path` for the
  existing input-to-sink findings, `route-check` for authorization/CSRF/session,
  `app-check` for configuration, `package-advisory` for dependency CVEs), reusing the
  existing evidence states and adding a `confirmed` state for deterministic
  non-exploit oracles.
- **Authorization (route-check)**: detect object-level access flaws — routes that take
  an object or owner parameter (`GET /allocations/:userId`, `/api/users/:id/files/:fid`),
  are behind authentication, and fetch by the parameter without an ownership check
  tying the object to the authenticated principal. Prove with **two identities**: as
  user A, request an object owned by B and read B's nonce; controls are that the
  unauthenticated request is refused and A's own object still works.
- **CSRF (route-check)**: detect cookie-authenticated state-changing routes without
  CSRF protection (no framework CSRF middleware, no token check in the handler). Prove
  by firing the state-changing request with the session cookie but no token, Origin or
  Referer, then confirming the state changed with a harness nonce — **accounting for
  `SameSite`**: no `SameSite`/`SameSite=None` means a cross-site POST carries the
  cookie and the flaw is proven; `Lax` blocks cross-site POST, so the proof then
  requires a state-changing top-level GET route; `Strict` is reported as mitigated.
- **Sessions (route-check)**: missing `HttpOnly`/`SameSite` on the session cookie
  (`Secure` is reported as advisory-only since the sandbox network is plain HTTP),
  session-id rotation across login (fixation), and invalidation on logout. All runtime
  oracles read from the probe's cookie jar; deterministic.
- **Dependency CVEs (package-advisory)**: resolve every locked dependency
  (direct and transitive) from the repo's lockfiles, query OSV for the pinned
  versions, and report matches as `confirmed (advisory match)`. Show **reachability** —
  whether the package is imported in scanned source and, when the advisory names the
  vulnerable API, whether it is used — but never gate the match on it.
- **Config (app-check)**: static checks (Django `DEBUG`, Laravel `APP_DEBUG`,
  Flask `app.run(debug=…)`, Next.js dev mode, permissive CORS in source) and runtime
  checks on probe responses (missing security headers, CORS reflection with
  credentials, verbose errors with stack traces). Runtime observation confirms; static
  alone in `reason` mode stays `candidate`.
- Patches where the fix is a **source edit**: ownership check (authz), framework CSRF
  middleware enabled in config source, cookie flags / rotation, debug off, CORS
  allowlist narrowed. Each verified by re-running the same oracle.
- New deliberately-vulnerable targets per family (with two seeded identities where the
  proof needs them), labelled fixtures, and benchmark manifests that make the five
  families in-scope — NodeGoat's manifest gains the flaws its tutorial documents that
  this design now covers.

## Non-goals

- Browser-based proof. No headless browser; CSRF is proven at the request level with
  `SameSite` semantics accounted for.
- Authentication strength (password storage, rate limiting, MFA). Session
  *management* is in; authentication *mechanisms* stay out.
- Authorization beyond object-level checks on parameterized routes (no function-level
  access-control reasoning, no policy engines) — function-level flaws stay out of
  scope, still listed with a reason.
- SBOM generation, license scanning, or transitive reachability beyond lockfile
  resolution.
- Transport-layer checks (TLS, HSTS over plain HTTP, header order).

## Anti-goals

- A model inventing a dependency finding, a config claim, or an authorization verdict.
  Advisory matches and oracle observations are the only sources of truth.
- Reporting a dep CVE no advisory lists, or a config flaw not pinned to a source
  location or a runtime observation.
- Calling a deterministic check `proven`. `proven` stays reserved for exploit-style
  demonstration; `confirmed` is the deterministic label and the report says which.
- Weakening the sandbox or its limits to make an oracle easier. Two-identity proofs
  use identities declared in prepared-target config only — the harness never
  registers accounts or otherwise mutates a target.
- Auto-applying a dependency bump as a "patch" (manifest/lockfile edits are not
  source; the sandbox could not install a new version offline anyway).

## Constraints

- Sandbox rules unchanged: no internet, nothing published, existing limits. The dep
  scan needs no sandbox; it runs on the clone (the worker itself has internet, the
  same way ingest cloning does).
- The public worker keeps its limits: prepared targets run in full (with their
  declared identities), any other repo is reasoned about only; the dep scan is static
  and safe there.
- Schema bump to `1.3`, additive; old saved runs migrate on read as they did for 1.1
  and 1.2.
- Deterministic families cost zero model calls for their verdict; triage ranks
  route-check candidates but never confirms them.
- OSV queries are cached (advisory snapshots per ecosystem/package@version) so runs
  are reproducible and tests are offline.

## Approaches considered

1. **Side scanners** — a deterministic pass appending a separate `checks` list to
   `result.json`, path pipeline untouched. Rejected: a second findings model means
   five special cases in report, UI replay, evidence and eval scoring.
2. **Force everything into path/sink kinds** — give config and dependency findings a
   route and sink kind so triage/exploit/report work unchanged. Rejected: a missing
   header or a vulnerable version is not a path from request input to a sink; the
   model would be forced to pretend it is.
3. **Suites layer with one finding contract (chosen)** — a `suites/` package, one
   module per family, each with static detection, a harness-owned oracle and an
   optional patch, all emitting the same finding shape into the same list, with the
   same evidence states. One schema bump, one report/UI change, one eval scoreboard
   per family.

## Design

### 1. Finding contract (`dataflow.SCHEMA_VERSION` → 1.3)

Every finding gains:

```json
{
  "type": "route-path | route-check | app-check | package-advisory",
  "family": "sql | nosql | … | authz | csrf | session | config | dep_cve",
  "subject": {"route": "GET /allocations/:userId", "method": "GET", "file": "...", "line": 12,
               |  {"app": "apps/api"}
               |  {"package": "ejs", "version": "2.7.4", "ecosystem": "npm",
                  "advisories": [{"id": "GHSA-...", "cwe": ["CWE-79"], "fixed": "3.1.0",
                                  "source": "https://osv.dev/…"}]}},
  "evidence_state": "candidate | strong_candidate | attempted | proven | confirmed | inconclusive
                     | fix_attempted | exploit_blocked | regression_passed | fix_verified | fixed",
  "oracle": {"kind": "marker | nonce | canary | identity-pair | state-change
                     | cookie-rotation | header-set | advisory-match", "result": "..."},
  "reachability": {"imported": true, "used_at": "src/x.js:44"}   // dep_cve only; shown, never gating
}
```

- The evidence state machine gains one parallel branch: `attempted --oracle_confirmed-->
  confirmed`, and `confirmed --patch_attempt--> fix_attempted --> … --> fixed`. Model
  judgements still never reach `proven` or `confirmed`.
- Existing path findings are `type: "route-path"` and keep their shape; the `type`
  field is additive.

### 2. The suites package

```
backend/proofpatch/suites/
  __init__.py     registry; runs every suite, merges findings, applies oracles
  authz.py        csrf.py    session.py    config.py    deps.py
```

Each suite implements:

- `detect(root, ir, paths, settings) -> list[dict]` — static, no model calls. Route
  suites may mark a finding `needs_runtime` so triage can rank it first.
- `verify(finding, sandbox, probe, identities) -> oracle result` — deterministic; may
  fire requests through the existing probe (cookie jar shared with the exploit step).
- optional `patchable(finding) -> bool` and patch guidance for the existing patch loop,
  whose verification re-runs the same oracle instead of re-firing an exploit marker.

Route-suite candidates share the triage budget with path candidates (one ranked list,
`MAX_TRIAGE` still 15). `app-check` and `package-advisory` findings skip triage:
config findings are ranked by severity class, dep findings by advisory CVSS.

### 3. Per-family detection and oracles

**authz** — detection: route takes an object/owner parameter AND is behind an
authentication guard (reusing the IR's guard/SecurityControl records) AND the handler
resolves an object by that parameter (a DB/file query keyed on it) AND no ownership
comparison between a principal-derived value and the object/param is found between
source and use. A comparison against `req.user.id`, `request.user`, `Auth::id()`,
`request.user.id` etc. marks the route protected. Triage ranks candidates (is the
object user-scoped? does the route expose another user's data?). Oracle
(`identity-pair`): prepared targets declare two identities
(`identities: [{name: "user1", login: {route, body, success}}, …]` in the target
config, NodeGoat's seeded user1/user2 being the first real case). Proof = as A,
request B's object (the object id is discovered from B's own successful request, or
declared), the response contains B's harness nonce (seeded data), plus both controls
(refused without session; A's own object still works). No declared second identity →
the finding stays `candidate` with the reason "no second identity available".

**csrf** — detection: cookie-session apps (session middleware present) with
state-changing routes lacking the framework's CSRF protection: Express without
`csurf`-style middleware or per-route token check; Django without `CsrfViewMiddleware`
or on `csrf_exempt` views; Laravel API routes using web/session middleware without
`VerifyCsrfToken` coverage. Oracle (`state-change`): log in, fire the change with the
cookie but no token/Origin/Referer, verify the change with a nonce read-back. Then
read the session cookie's `SameSite`: absent/None → proven; Lax → proven only if a
state-changing top-level GET route with the same flaw exists, else `mitigated
(SameSite=Lax)`; Strict → `mitigated`.

**session** — detection: locate login/logout routes (post-authentication redirects,
guards, `@login_required`, session middleware) from the mapper and IR. Oracles, all
deterministic on the probe: `header-set` (session `Set-Cookie` missing `HttpOnly` or
`SameSite`; `Secure` advisory-only, sandbox is plain HTTP); `cookie-rotation`
(session id before vs after login — unchanged id = fixation); logout invalidation
(pre-logout cookie still authorizes after logout).

**deps** — detection: parse the lockfiles present (`package-lock.json`,
`requirements*.txt`/`pyproject.toml`+`uv.lock`/`Pipfile.lock`, `composer.lock`;
yarn/pnpm lockfiles later), resolving direct and transitive pins; batch-query OSV
(npm, PyPI, Packagist) with a local cache of advisory snapshots keyed by
`ecosystem:package@version`. Reachability from the mapper's import records: `imported`
(any scanned file imports the package's modules) and `used_at` when the advisory names
a vulnerable API that appears in source. Oracle (`advisory-match`): version in the
advisory's affected range. Findings are `confirmed`, ranked by CVSS, and the report
states plainly: confirmed by advisory match, not exploited; reachability shown, not
required. Remediation recommends the fixed version; the pipeline never edits the
manifest or lockfile.

**config** — static: `DEBUG = True` (Django settings source), `APP_DEBUG=true`
(Laravel config/env committed in source), `app.run(debug=True)` (Flask), Next.js dev
server, `allow_origins=["*"]` with credentials in source. Runtime (`header-set`):
probing a normal response for `X-Content-Type-Options`, `X-Frame-Options`/CSP
`frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`; CORS reflection
(`Origin: https://attacker.invalid` echoed in `Access-Control-Allow-Origin` with
`Allow-Credentials: true`); verbose errors (malformed input producing stack-trace
patterns in the response). Runtime observation → `confirmed`; static-only (reason
mode) → `candidate`. Patch: source config edits only; a fix that needs a new
dependency (e.g. adding helmet) is recommended, not patched.

### 4. Pipeline, CLI, worker

- New `scan` step after ingest/detect (deps + static config), emitting `step` events
  like the others so the page streams it; route-suite candidates join the mapped paths
  before triage. Result schema 1.3; `finding_card` learns the new types; replay of old
  runs migrates on read.
- Both modes run static suites and the dep scan; runtime oracles run in `full` mode
  only. On the public worker, prepared targets (which declare identities and ship
  advisory snapshots) run in full; visitor repos get static/config/deps plus
  `candidate`-level route checks.
- No new CLI flags: the suites are part of a run.

### 5. Targets, fixtures, benchmarks

- One new `targets/vuln-*` app per family, in the existing style, each with an
  unprotected flaw (in-scope) and a protected variant (control that must NOT be
  flagged): `vuln-authz` (two seeded users), `vuln-csrf`, `vuln-session`, `vuln-config`
  (config + header flaws); dep CVEs need no target — a lockfile fixture with known
  advisories.
- Labelled fixtures per family in the fixture manifest (safe cases: protected IDOR
  routes, CSRF-protected routes, rotated sessions; vulnerable cases), plus adversarial
  cases.
- NodeGoat's manifest: IDOR `/allocations/:userId`, CSRF on `/profile`, session
  management, security misconfiguration (headers), and known-vulnerable components
  move to in-scope as each suite lands; function-level access control and ReDoS stay
  out with reasons.
- `standards.py` gains CWE/ASVS entries: CWE-862/639 (authorization), CWE-352 (CSRF),
  CWE-613/1004 (sessions), CWE-16/732 (config), CWE-1104 (dependencies).

### 6. Eval corpus knock-on

The recall-eval design (2026-12-21) grows the five families as scoreable kinds; its
manifests' out-of-scope reasons for these families are replaced by in-scope flaws as
coverage lands. Recall per family becomes a row in the same report.

### 7. Build order

1. Contract + suites skeleton + schema 1.3 + report/UI plumbing, proven end to end
   with the first suite (**deps**, the simplest).
2. **config**.
3. **session** (identities and cookie-jar oracles; NodeGoat becomes the first real
   target with two identities).
4. **csrf** (builds on session's identity machinery).
5. **authz** (identity-pair oracle; hardest detection).

Each stage lands with its target, fixtures, benchmark manifest entries and a BUILD_LOG
line; nothing ships half-covered (a suite that detects but cannot prove reports
`candidate`, never `confirmed`).

## Calls settled after the builder check

These were open when the first draft was written; the author settled them, and they
are listed so they can be overruled while reading:

1. **`proven` vs `confirmed`, family by family.** The line is whether the harness
   *demonstrates the flaw's effect*, or *observes a misconfiguration fact*.
   - `proven`: authz (A reads B's object), CSRF (state changed without a token),
     session rotation (pre-auth id still valid after login), session invalidation
     (pre-logout cookie still authorizes after logout) — each is an exploit-style
     demonstration, on the existing `marker_observed`-equivalent branch, and each
     enters the patch loop.
   - `confirmed`: missing session-cookie attributes, all config findings (static or
     runtime-observed), dep advisory matches — deterministic observations of a fact,
     never `proven`, and patchable only via the confirmed branch of the state machine.
2. **Eval scoring for suite kinds** (also settled in the recall-eval design): the
   `proven` tier becomes `proven/confirmed`; route-less findings match on their
   `subject` (package+version, or check id+app) instead of route+kind; deterministic
   kinds show no `flagged` tier ("—" in the report) since they skip triage.
3. **Identities and B's nonce outside prepared targets.** Eval corpus manifests may
   declare `identities` (login route + credentials, recorded from the repo's own seed
   data or docs — NodeGoat's user1/user2 are the first case) and pass them into the
   run; the "harness nonce" for real repos is a *distinctive seeded value already in
   B's data* (read via B's own request), not a per-run token — per-run nonces stay a
   prepared-target feature (seed script reads an env var). Without a declared second
   identity the finding stays `candidate` with the reason.
4. **Runtime oracles on the public worker** run wherever a sandbox run happens,
   remote sandbox included — but identity-based oracles (authz, CSRF, session) need
   declared identities, which only prepared targets have. Visitor repos get the
   identity-free config oracles (header/CORS/error probes); identity findings stay
   `candidate` with the reason.
5. **Static config findings never reach `confirmed` on their own.** A static hit
   (`DEBUG=True`, permissive CORS in source) is `candidate` until runtime observation
   confirms it — including in `full` mode when the app fails to start. The dep scan
   is the only family whose static evidence confirms, because the advisory match
   itself is the ground truth.
6. **The dep scan runs for every lockfile ecosystem present**, before the
   unsupported-stack early return: a React frontend or a Go app with a lockfile gets
   dependency findings and a clear "not mapped" stack message, on the public worker
   too (it is static).

## Calls left to the builder

- Lockfile parser details. v1 lockfiles (user-set): npm `package-lock.json`,
  **bun** `bun.lock` (text) / `bun.lockb` (binary, if parseable without a bun
  toolchain, else report skipped with reason), **pnpm** `pnpm-lock.yaml`, pip
  (`requirements*.txt`, `uv.lock`, `poetry.lock`, `Pipfile.lock`), Packagist
  `composer.lock`; yarn deferred.
- The identity declaration format in `targets.py` (proposed in §3) and how B's object
  id is discovered (declared vs. read from B's own request).
- How route-suite candidates split the triage budget (proposed: one shared ranked
  list, existing caps).
- Advisory snapshot cache location and refresh policy (proposed: `backend/proofpatch/
  advisories/` JSON, refreshed by a script, pinned for tests).
- Frontend presentation of the four finding types and the `mitigated` label.
