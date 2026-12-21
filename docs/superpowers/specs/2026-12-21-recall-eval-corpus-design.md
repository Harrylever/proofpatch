# Recall eval corpus and run ledger — design

Date: 2026-12-21
Status: approved approach (option 3: real fix-commit pairs + vulnerable-by-design apps, tiered recall), pending design approval

## Intent and why

proofpatch is scored today only against manifests written by hand: the demo targets,
OWASP NodeGoat, and 136 safe fixtures for false positives. There is no evidence of
how well it finds a *known* vulnerability in code nobody wrote for it.

This adds a **recall eval**: a corpus of public repositories pinned at a
known-vulnerable version, each with a manifest naming the documented flaw(s) the
way `benchmarks.py` names NodeGoat's; a runner that audits each target and records
what happened; a scorer that reports recall in tiers; and a loop that turns each
failure into a fix and a regression test.

The question the eval answers: *on a repo at a known-vulnerable commit, did
proofpatch find the known bug — and where it didn't, why?*

## Goals

- Source real public repos on the seven fully supported stacks (Express, NestJS,
  Next.js, FastAPI, Flask, Django, Laravel) at the parent of a security-fix commit,
  from public advisories, sampled without cherry-picking.
- Supplement with vulnerable-by-design apps that have written flaw catalogs, so the
  end-to-end proven/fixed number has enough targets.
- Give every target a manifest: in-scope flaws with route, sink kind, file and
  optional fix lines; out-of-scope documented flaws with a reason (never counted).
- Track every run in a ledger: target, commit, proofpatch git sha, tiers reached,
  model calls, cost, timestamps.
- Score recall per flaw, per target, per framework and per sink kind, in tiers:
  `mapped` → `flagged` → `proven` → `fixed`.
- Classify every miss into a cause bucket, and make each fix show a before/after
  recall delta plus a regression fixture.

## Non-goals

- Fixing the vulnerable repos, or contacting their maintainers. We only clone and
  audit them locally; nothing is sent upstream.
- A false-positive corpus beyond what exists (the safe fixture manifest stays the
  FP measure; real-repo findings can be added to it later).
- A hosted dashboard or a page on the site in this version. The report is a
  committed markdown file and CLI output.
- Scoring flaws proofpatch does not map (authorization, sessions, CSRF, dependency
  CVEs, config). Those are listed as out of scope with a reason.

## Anti-goals

- Counting `mapped` as `proven`, or counting a flaw the advisory describes but
  proofpatch's families cannot express.
- Labelling a target by looking at proofpatch's output. The label comes from the
  advisory and the fix diff only, written before the target is run.
- Hiding a repo that fails to build. It is reported as not runnable and excluded
  from the sandbox-tier denominator, with the reason recorded.
- Inflating the corpus with easy duplicates of one pattern.

## Constraints

- Public repos only, shallow-cloned at pinned commits into `workdir/evals/<id>`
  (git-ignored, like `workdir/`). Full run artifacts stay in `runs/` (git-ignored).
- Sandbox rules are unchanged: internal network only, no published ports, existing
  memory/read-only/capability/timeout limits, source-only patches.
- Runs happen on a machine with Docker and the Fireworks key in `.env`. CI keeps
  running offline tests only; the ledger is refreshed locally and committed.
- Model spend is cents per target; the runner records it per run.

## Approaches considered

1. **Real fix-commit pairs only.** True to "random public projects" and gives real
   recall. Downside: few repos boot in the sandbox, and labels need a review step.
2. **Vulnerable-by-design apps only.** NodeGoat-style labels are cheap and every
   target proves end-to-end, but it is not real-world code and the set is small.
3. **Both, with tiered recall (chosen).** Real fix-commit pairs as the main corpus
   for mapped/flagged recall; vulnerable-by-design apps as the supplement that
   carries the proven/fixed tiers. Tiers keep a repo that cannot boot from counting
   as a miss.

## Design

### 1. Layout

```
evals/
  README.md                 how to source, label, run, score, and feed failures back
  targets/<id>.json         one manifest per target (committed)
  candidates.jsonl          sourced candidates and their status (committed)
  runs.jsonl                append-only run ledger, one line per run (committed)
  reports/<date>-<sha>.md   generated recall report (committed)
```

Clones go to `workdir/evals/<id>`; raw run output goes to `runs/<run-id>/` as today.
`.gitignore` adds `workdir/evals/` (already under `workdir/`).

### 2. Manifest schema (`evals/targets/<id>.json`)

```json
{
  "id": "express-owner-name-ghsa-xxxx",
  "name": "owner/name",
  "source": "https://github.com/owner/name",
  "commit": "<vulnerable commit sha>",
  "fix_commit": "<fix sha>",
  "framework": "Express",
  "language": "JavaScript",
  "origin": "fix-commit | vulnerable-app",
  "advisory": "https://github.com/advisories/GHSA-...",
  "cwe": "CWE-89",
  "labelled_by": "claude | human",
  "label_notes": "what the diff shows and why the route/kind was chosen",
  "in_scope": [
    {"id": "sqli-search", "title": "SQL injection on GET /api/search",
     "route": "GET /api/search", "kind": "sql",
     "file": "src/routes/search.js", "fix_lines": [12, 14]}
  ],
  "out_of_scope": [{"title": "...", "reason": "..."}],
  "sandbox": {"expected": "runnable | unrunnable | unknown", "notes": "..."},
  "identities": [{"name": "user1", "login": {"route": "POST /login", "body": {"userName": "user1", "password": "User1_123"}, "success": 302}}]
}
```

- `identities` (optional, from the security-suites design) declares login routes and
  credentials recorded from the repo's own seed data or docs; authz/CSRF/session
  findings in the sandbox tiers need them, and without them those families cap at
  `candidate` in the eval too.

- `kind` uses proofpatch's sink kinds (`sql`, `nosql`, `eval`, `shell`, `path`,
  `ssrf`, `open_redirect`, `xss`, `ssti`, `deserialization`, `prototype_pollution`).
- `route` is the request route the vulnerable handler serves; if the advisory does
  not name it, the labeller derives it from the fix diff's handler. If it cannot be
  derived with confidence, the target stays `pending` and is not scored.
- `file` (and `fix_lines` when the diff gives them) disambiguate when a route has
  several sinks; matching follows `benchmarks.score_case`'s rules — route + kind,
  then file when given.

### 3. Sourcing

`scripts/eval_source.py` (or `python -m proofpatch evals source`; builder's call):

- Query OSV.dev (and the GitHub Advisory Database as fallback) for advisories in
  the npm, PyPI and Packagist ecosystems whose CWE maps to a proofpatch sink kind:
  CWE-89 → sql, CWE-943/NoSQL → nosql, CWE-94/95 → eval, CWE-78/77 → shell,
  CWE-22/23/36 → path, CWE-918 → ssrf, CWE-601 → open_redirect, CWE-79 → xss,
  CWE-1336 → ssti, CWE-502 → deserialization, CWE-1321 → prototype_pollution.
- Keep records that carry a fix commit (`GIT` reference or an `affected` range with
  a fixed event) in a repository that `detect.py` reports as a fully supported
  stack. Vulnerable commit = the parent of the fix commit.
- Sample a fixed number per framework with a recorded seed and query date, so the
  corpus is reproducible and not hand-picked. Append to `candidates.jsonl` with
  status `candidate`.
- Labelling: clone the fix commit and its parent, read the diff and advisory, and
  write the manifest. Claude does the first pass; the user reviews. Record
  `labelled_by` and `label_notes`. A candidate whose flaw is not request-reachable
  or not a mapped kind is closed as `out_of_scope` with the reason, not silently
  dropped.
- Vulnerable-by-design targets: one manifest per app from its published flaw
  catalog, same schema. NodeGoat's existing manifest in `benchmarks.py` is the
  reference and the first target converted.

### 4. Running

`scripts/eval_run.py` (or `python -m proofpatch evals run`):

- `--target <id>` or `--all`; `--tier static | reason | full`:
  - `static`: clone at the pinned commit and run ingest + map only (no model, no
    Docker). Cheap; runs on every target.
  - `reason`: map + triage + exploit plan (model, no sandbox). Gives `flagged`.
  - `full`: the existing sandbox exploit + patch flow (`cli.audit(..., exploit=True,
    patch=True, all_findings=True)`). Gives `proven` and `fixed`.
- Every run records: timestamp, target id, commit, proofpatch git sha + dirty flag,
  tier, run directory, per-flaw statuses, model calls and cost from
  `routing.jsonl`, wall time, and the sandbox outcome (runnable / build failed /
  start failed).
- Re-running appends a new ledger line; the report selects the latest comparable
  line per (target, proofpatch sha, configuration, tier), so a `static` run at the
  same sha cannot replace a `full` run's proven/fixed results, and the delta
  compares like tiers against the previous sha.

### 5. Scoring

For each in-scope flaw, the highest tier reached:

| Tier | Condition |
|---|---|
| `missed` | no reported path matches the flaw's route and kind (and file, when given) |
| `mapped` | a matching path is reported (tainted or not; the report notes which) |
| `flagged` | triage marked a matching finding exploitable (deterministic kinds skip triage and show "—" here) |
| `proven/confirmed` | the sandbox confirmed the exploit for that finding (marker, nonce or harness oracle), or a deterministic oracle confirmed it (advisory match, runtime config observation) |
| `fixed` | the patch was verified for it |

- The suites families (authorization, CSRF, sessions, config, dependency CVEs) score
  on the same tiers: route-level ones match on route and kind like any path;
  route-less ones (dep, app-level config) match on their `subject` — package and
  pinned version for advisories, check id and app for config checks — with no
  `flagged` tier.

- Recall@tier = flaws at or above the tier ÷ in-scope flaws.
- Reported by framework, by sink kind, and overall; sandbox tiers only count
  targets that started in the sandbox, with runnable count shown beside them.
  Runnability is determined independently of findings — `no_targets` (no finding
  qualified for exploitation) does not mean unrunnable. A target whose runnability
  is unknown stays out of the sandbox-tier denominator until checked; a
  known-runnable target with no proof counts as a miss.
- The report lists every flaw below `proven` with its cause bucket (section 6) so
  the number and the work list are the same document.

### 6. Improvement loop

- `evals report` (or a subcommand of the runner) writes
  `evals/reports/<date>-<sha>.md`: headline table (tier recall × framework),
  per-target rows, failure table with cause buckets.
- Cause buckets, classified from `result.json`: `ingest_failed`,
  `detect_missed`, `no_route_found`, `no_candidate_path`, `taint_missed`
  (mapped untainted), `not_triaged` (cut by the triage cap), `judged_unlikely`,
  `no_usable_plan`, `plan_rejected`,
  `exploit_not_confirmed`, `sandbox_build_failed`, `sandbox_start_failed`,
  `patch_failed`, `patch_build_failed`, `verification_inconclusive`.
- Loop per improvement: pick the largest fixable bucket → fix in the mapper,
  triage prompt, exploit planner or sandbox → add a labelled fixture (trimmed from
  the target's code) to the safe/manifest fixtures or a unit test → re-run `static`
  (and `reason`/`full` where Docker allows) → the new ledger line shows the delta →
  PR cites before/after recall and links the report.

### 7. Calls settled after the builder check

These were open when the first draft was written; the author settled them, and
they are listed so they can be overruled while reading:

1. **Route matching.** Primary match is route + kind (exact). When the manifest
   names `file`, a path in that file with the same kind also counts as `mapped`,
   tagged `match: "file"` — but only with evidence the routes are equivalent (the
   same route after normalising mount prefix, Nest global prefix, version segment
   or Django `ANY`) or that the path's sink reaches the labelled call site
   (`fix_lines`). An unrelated route in the same file does not count (for example
   two SQL flaws in one Nest controller). Matching is one-to-one like
   `benchmarks.score_case`'s bipartite matching: one path cannot satisfy two
   distinct flaws. Exception for grouped findings: the mapper's `group_paths`
   combines several calls in one handler into one finding that retains their
   line numbers, so for the `flagged` tier the matching is against the
   attributable call sites inside the group (one grouped finding can flag
   several labelled calls in the same handler); `proven` and `fixed` credit stays
   tied to the call actually verified. A route-string difference shows up as a separate mapper
   route-resolution signal in the report rather than as a hidden recall failure.
   The labeller still writes the route from the fix diff, never from proofpatch.
2. **`fixed` tier.** `fixed` means `patch.fixed` — the original exploit is blocked
   and normal use still works — the same definition `benchmarks.score` uses.
   `root_cause_verified` (payload variants blocked and diff review passed) is
   recorded as a stricter sub-count beside it, not as the tier.
3. **One patch per target per run.** The pipeline patches the first proven
   finding; the `full` runner keeps that shipped behaviour. Multi-flaw targets are
   marked "fixed capped at 1" in the report. Looping patch over every proven
   finding is deferred until the corpus shows it matters.
4. **`full` is attempted on every target** in a default batch, real fix-commit
   repos included. Targets that fail to build or start are bucketed, excluded from
   the sandbox-tier denominators, and shown with the runnable count beside the
   number.
5. **Shipped settings.** Eval runs use the product's defaults (`MAX_FILES=200`,
   `MAX_TRIAGE=15`, `NEXUS_MODEL=auto`) because the eval measures the product as
   shipped. The ledger records `nexus_model`, `max_files` and `max_triage` so the
   report only compares runs with the same config; a matching path cut by the
   triage cap is bucketed `not_triaged`.
6. **Vulnerable-by-design supplement.** NodeGoat plus externally sourced apps
   with published flaw catalogs. The in-repo `targets/vuln-*` demos are also
   converted to the same manifest schema (their labels already exist in
   `benchmarks.TARGETS`) so the `proven`/`fixed` tiers have data from day one.
7. **Cost** is the sum of `usage.cost` in `routing.jsonl` (it is recorded there
   per call); no price table is maintained.
8. **`reason` tier** keeps the shipped behaviour of planning only the top flagged
   lead; plan-related cause buckets are attributed to that lead.

### 8. Calls left to the builder

- CLI shape (scripts vs `proofpatch evals` subcommand) and shared scoring helpers
  with `benchmarks.py` rather than duplicated matching code.
- Exact OSV query, dedupe key (advisory id + repo + fix commit), and how many
  candidates per framework (proposed starter: ~15 labelled real targets spread
  across all seven frameworks, plus 3–4 vulnerable-by-design apps including
  NodeGoat).
- Report layout and whether the runner can resume an interrupted batch.
- Whether a target manifest with `route: null` is allowed as `pending` (proposed:
  yes, excluded from denominators and listed in the report).
