# Security suites foundation + dependency CVEs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the suites finding contract (schema 1.3, `confirmed` evidence state) and ship the first suite — dependency CVEs confirmed by OSV advisory match with reachability shown.

**Architecture:** A new `proofpatch/suites/` package holds one module per family; every suite emits findings of one contract shape into `result["suite_findings"]`. `suites/deps.py` parses lockfiles (npm, bun, pnpm, pip, Packagist), matches pinned versions against an OSV advisory snapshot, and records import reachability. The pipeline runs a static `scan` step after `map` (before the unsupported-stack early return), the report/CLI/summary render suite findings, and benchmarks can score `dep_cve` flaws.

**Tech Stack:** Python 3.13, stdlib `json`/`tomllib`/`re`, existing `proofpatch` pipeline, pytest.

**Spec:** `docs/superpowers/specs/2026-12-21-security-suites-design.md` (plus the scoring section of `docs/superpowers/specs/2026-12-21-recall-eval-corpus-design.md`)

**Scope note:** this is plan 1 of the suites work (foundation + dependency CVEs). Frontend rendering of suite findings and the recall-eval scorer change are follow-up plans; the four route-level suites (config, session, csrf, authz) get their own plans on this same contract.

## Global Constraints

- Schema stays **additive**: never rename or remove existing `result.json` keys; old runs migrate on read.
- A model never decides a suite verdict; `proven` stays reserved for exploit-style demonstration, `confirmed` for deterministic observations (advisory match here).
- Never weaken the sandbox; the dep scan is static and runs no repo code.
- Pipeline patches touch source only; dependency bumps are remediation text, never applied edits.
- Never commit secrets. Backend tests: `(cd backend && uv run pytest -q)`. Use `uv`/`bun`, never pip/npm.
- Append a line under today's date in `BUILD_LOG.md` for user-visible changes. PR titles are Conventional Commits.

## Review Focus

- A lockfile with 10 000+ packages (or a package repeated at several versions): every distinct `name@version` is checked once, work is capped, and the run reports `truncated: true` instead of hanging.
- An advisory marked `withdrawn` in OSV: never reported as a finding.
- Non-registry specs in lockfiles (`file:`, `workspace:*`, `link:`, git URLs, `npm:alias@x`): skipped with a reason, never crash the parser or produce a bogus version.
- A repo whose stack is unsupported (React frontend, Go app) but that has a lockfile: dependency findings still appear, with the "not mapped" stack message beside them.
- A large monorepo lockfile with nested `node_modules` paths: package names are normalised (scope kept, nested path stripped) so advisories match.

---

### Task 1: `confirmed` evidence branch

**Files:**
- Modify: `backend/proofpatch/evidence.py`
- Test: `backend/tests/test_suites_contract.py` (new)

**Interfaces:**
- Produces: `STATES` gains `"confirmed"`; `advance("attempted", "oracle_confirmed") == "confirmed"`; `advance("confirmed", "patch_attempt") == "fix_attempted"`; `suite_finding_state(finding: dict, patch: dict | None = None) -> str` returning `"candidate"` for `evidence_state` in `{"candidate","strong_candidate"}`, `"confirmed"` when `finding["evidence_state"] == "confirmed"` and no patch, else the patch chain (`fix_attempted` / `exploit_blocked` / `regression_passed` / `fix_verified`) derived from `patch.fixed`, `patch.regression.normal_use_passed`, `patch.root_cause_verified`.

- [ ] **Step 1: Write the failing test**

```python
# backend/tests/test_suites_contract.py
import pytest
from proofpatch import evidence

def test_confirmed_branch_is_legal_and_terminal_for_suites():
    assert "confirmed" in evidence.STATES
    assert evidence.advance("attempted", "oracle_confirmed") == "confirmed"
    assert evidence.advance("confirmed", "patch_attempt") == "fix_attempted"
    with pytest.raises(ValueError):
        evidence.advance("candidate", "oracle_confirmed")

def test_suite_finding_state_tracks_confirmation_and_patch():
    f = {"evidence_state": "confirmed"}
    assert evidence.suite_finding_state(f) == "confirmed"
    assert evidence.suite_finding_state({"evidence_state": "candidate"}) == "candidate"
    assert evidence.suite_finding_state(f, {"fixed": True}) == "exploit_blocked"
    assert evidence.suite_finding_state(f, {"fixed": True, "root_cause_verified": True}) == "fix_verified"
    assert evidence.suite_finding_state(f, {"fixed": False}) == "inconclusive"
```

- [ ] **Step 2: Run it and confirm it fails**

Run: `cd backend && uv run pytest tests/test_suites_contract.py -q` — Expected: FAIL (no `"confirmed"` in STATES).

- [ ] **Step 3: Implement in `evidence.py`**

Add `"confirmed"` to `STATES`, `"oracle_confirmed"` to `EVENTS`, transitions `"attempted": {..., "oracle_confirmed": "confirmed"}`, `"confirmed": {"patch_attempt": "fix_attempted"}` (same successors as the `fix_attempted` chain), and `suite_finding_state` as specified. `finding_state` (path findings) is unchanged.

- [ ] **Step 4: Run the test and the full backend suite**

Run: `cd backend && uv run pytest tests/test_suites_contract.py -q` then `uv run pytest -q` — Expected: all pass (no existing state-machine test relies on `"confirmed"` being illegal; if one asserts the exact `STATES` tuple, update it to include `"confirmed"`).

- [ ] **Step 5: Commit**

```bash
git add backend/proofpatch/evidence.py backend/tests/test_suites_contract.py
git commit -m "feat(evidence): add confirmed state for deterministic suite oracles"
```

---

### Task 2: Schema 1.3 and migration

**Files:**
- Modify: `backend/proofpatch/dataflow.py` (`SCHEMA_VERSION = "1.3"`), `backend/proofpatch/ir.py` (`migrate_result`)
- Test: `backend/tests/test_suites_contract.py`

**Interfaces:**
- `SCHEMA_VERSION == "1.3"`.
- `migrate_result(result)` sets `out["suite_findings"] = out.get("suite_findings") or []` and `f.setdefault("type", "route-path")` on each `findings` entry; `result["suites"]` defaults to `{}`.

- [ ] **Step 1: Write the failing test** — build a minimal old result (copy the shape used in `tests/test_task11_ir_evidence.py`'s migration test: `schema_version: "1.2"`, one finding with a `path`), call `migrate_result`, assert `out["schema_version"] == "1.3"`, `out["suite_findings"] == []`, `out["findings"][0]["type"] == "route-path"`.

- [ ] **Step 2: Run and confirm failure** — `cd backend && uv run pytest tests/test_suites_contract.py -q`.

- [ ] **Step 3: Implement** — bump `SCHEMA_VERSION` in `dataflow.py`; add the three defaults in `migrate_result` (`ir.py`). Update any test that hard-codes `"1.2"` (grep `"1.2"` under `backend/tests`).

- [ ] **Step 4: Run** — `cd backend && uv run pytest -q`; Expected: pass.

- [ ] **Step 5: Commit** — `git commit -m "feat(schema): bump result schema to 1.3 with suite finding defaults"`.

---

### Task 3: Suites package and finding contract

**Files:**
- Create: `backend/proofpatch/suites/__init__.py`
- Test: `backend/tests/test_suites_contract.py`

**Interfaces:**
- `TYPES = ("route-path", "route-check", "app-check", "package-advisory")`
- `FAMILIES = ("sql", "nosql", "eval", "shell", "path", "env_route", "ssrf", "open_redirect", "xss", "ssti", "deserialization", "prototype_pollution", "authz", "csrf", "session", "config", "dep_cve")`
- `make_finding(*, type: str, family: str, subject: dict, title: str, detail: str, evidence_state: str, oracle: dict, remediation: str, severity: str = "unknown", reachability: dict | None = None) -> dict` — returns the contract dict: `{id, type, family, subject, title, detail, evidence_state, oracle, remediation, severity, reachability}`. `id` is `f"{family}:{type}:{stable_subject_key}"` where the key is `subject.package + "@" + subject.version` for `package-advisory`, `subject.check` for `app-check`, `f"{subject.method} {subject.route}"` for `route-check`, and `subject.fingerprint` for `route-path`. Raises `ValueError` on unknown `type`/`family`/`evidence_state` (allowed: `candidate`, `confirmed`).
- `Suite` dataclass: `name: str`, `families: tuple[str, ...]`, `detect: Callable[[Path, list[str], list, dict], list[dict]]`, `runtime: bool = False`.
- `SUITES: list[Suite]` registry (empty until Task 6 registers `deps`), `run_static(root: Path, files: list[str], paths: list, stack: dict) -> list[dict]` concatenating each suite's `detect` and deduplicating by `id` (first wins), sorted by `(family, id)`.
- `card(f: dict) -> dict` — `{"id", "type", "family", "title", "subject", "severity", "evidence_state", "oracle_kind": f["oracle"]["kind"], "detail", "reachability"}` for events/UI.

- [ ] **Step 1: Write failing tests** — `make_finding` returns the contract with a deterministic `id` for a package-advisory subject; unknown type raises `ValueError`; `run_static` on an empty registry returns `[]`; `card` drops nothing from the fields listed.

- [ ] **Step 2: Run and confirm failure.**

- [ ] **Step 3: Implement `suites/__init__.py`** (import `hashlib` only if needed for `route-path` fingerprints; no new dependencies).

- [ ] **Step 4: Run** — `cd backend && uv run pytest tests/test_suites_contract.py -q`.

- [ ] **Step 5: Commit** — `git commit -m "feat(suites): add finding contract and suite registry"`.

---

### Task 4: Lockfile parsers

**Files:**
- Create: `backend/proofpatch/suites/lockfiles.py`
- Create fixtures: `backend/tests/fixtures/lockfiles/{package-lock.json,bun.lock,pnpm-lock.yaml,requirements.txt,uv.lock,composer.lock}`
- Test: `backend/tests/test_suites_lockfiles.py` (new)

**Interfaces:**
- `@dataclass(frozen=True) LockedPackage: name: str; version: str; ecosystem: str; direct: bool; lockfile: str` — ecosystems are OSV's: `"npm"` (npm, bun and pnpm lockfiles), `"PyPI"`, `"Packagist"`.
- `@dataclass LockParse: lockfile: str; packages: list[LockedPackage]; skipped_reason: str = ""`
- `parse_lockfile(path: Path, root: Path) -> LockParse | None` (None when the file name is not a known lockfile), and `find_lockfiles(root: Path) -> list[Path]` searching the repo root plus one level of sub-directories (`apps/*`, `packages/*`, `services/*`), skipping `node_modules`, `.git`, `vendor`, `.venv`, `dist`, `build`.
- Per format:
  - `package-lock.json`: lockfileVersion 2/3 `packages` map (strip `node_modules/` prefixes from keys, keep `@scope/`; `direct` = listed in the root `packages[""]` dependencies/devDependencies/optionalDependencies, or v1 top-level `dependencies`); v1 nested `dependencies` map recursively. Skip entries with no `version` or with `resolved` starting `file:`/`git+`/`link:` or version starting `file:`/`link:`/`workspace:`/`npm:`.
  - `bun.lock`: JSONC (strip `//` line comments and trailing commas) with `packages` map of `"name@version"` keys; `direct` from `workspace` root `dependencies`. `bun.lockb` is binary: return `LockParse("bun.lockb", [], "binary bun.lockb cannot be read without the bun toolchain; commit bun.lock")`.
  - `pnpm-lock.yaml`: `importers` (root `.`) direct dependencies + `packages` keys of the form `/name@version` or `/@scope/name@version` (strip peer suffix `(...)` and leading `/`).
  - `requirements.txt` (and `requirements/*.txt`): lines `name==version`, extras `name[extra]==version`, markers and `-r` lines skipped, `direct=True`.
  - `uv.lock` / `poetry.lock`: TOML (`tomllib`) `[[package]]` entries with `name`/`version`; `direct=True` for uv.lock, `direct=False` for poetry.lock.
  - `Pipfile.lock`: JSON `default`/`develop` maps `name -> {"version": "==1.2.3"}`.
  - `composer.lock`: JSON `packages` + `packages-dev` entries `name`/`version` (strip leading `v`), `direct=False`.
- `resolve_packages(root: Path, max_packages: int = 5000) -> tuple[list[LockedPackage], list[LockParse]]` — parses every lockfile, dedupes by `(ecosystem, name, version)`, keeps lockfile order, and when the cap is hit appends a synthetic `LockParse(lockfile="", packages=[], skipped_reason=f"package cap {max_packages} reached")`; parse errors become `skipped_reason` on that file, never an exception.

- [ ] **Step 1: Create the fixtures** — small hand-written lockfiles each pinning 2–3 packages (one direct, one transitive, one scoped), plus a `package-lock.json` containing a `file:` dependency and a nested duplicate version.
- [ ] **Step 2: Write failing tests** — one test per format asserting exact `(name, version, ecosystem, direct)` tuples; `bun.lockb` skipped reason; cap truncation; dedupe across lockfiles; `find_lockfiles` skips `node_modules`.
- [ ] **Step 3: Run and confirm failure** — `cd backend && uv run pytest tests/test_suites_lockfiles.py -q`.
- [ ] **Step 4: Implement `lockfiles.py`** (stdlib only; `pnpm-lock.yaml` is line-oriented: match `^\s{2}(/?)...` package keys and the root `importers:` block — do not add a YAML dependency).
- [ ] **Step 5: Run tests** — pass.
- [ ] **Step 6: Commit** — `git commit -m "feat(suites): parse npm, bun, pnpm, pip and composer lockfiles"`.

---

### Task 5: OSV advisory lookup and snapshot cache

**Files:**
- Create: `backend/proofpatch/suites/osv.py`
- Create: `backend/proofpatch/advisories/osv_snapshot.json` (checked-in snapshot, initially `{"generated_at": "", "entries": {}}`, refreshed by the script)
- Create: `scripts/refresh_advisories.py`
- Create fixture: `backend/tests/fixtures/osv_snapshot.json`
- Test: `backend/tests/test_suites_osv.py` (new)

**Interfaces:**
- Snapshot format: `{"generated_at": iso8601, "entries": {"<ecosystem>:<name>@<version>": [advisory, ...]}}`; `advisory = {"id": "GHSA-…" or "PYSEC-…", "aliases": [...], "summary": str, "severity": str, "cvss": float | None, "fixed": str | None, "url": str, "withdrawn": bool}`.
- `SNAPSHOT_PATH = Path(__file__).resolve().parent.parent / "advisories" / "osv_snapshot.json"`
- `load_snapshot(path: Path | None = None) -> dict` — path defaults to `os.environ.get("OSV_SNAPSHOT")` or `SNAPSHOT_PATH`; missing/corrupt file returns `{"generated_at": "", "entries": {}}` with no exception.
- `key(ecosystem: str, name: str, version: str) -> str` → `f"{ecosystem}:{name}@{version}"`.
- `advisories_for(pkg: LockedPackage, snapshot: dict) -> list[dict]` — entries at `key(...)`, filtered to `not a.get("withdrawn")`, sorted by `(-(cvss or 0), id)`.
- `query_osv(packages: list[LockedPackage], fetch=None) -> dict[str, list[dict]]` — builds `[{"package": {"ecosystem", "name"}, "version"}]` for `POST https://api.osv.dev/v1/querybatch`, then `GET https://api.osv.dev/v1/vulns/{id}` for each returned id (deduped); `fetch(url, body)` is injectable (default `urllib.request`); converts OSV records to the advisory dict (CVSS from `severity[0].score` if present, `fixed` = first `ranges[].events[].fixed`, `withdrawn` = bool). Network failure raises `OsvError(RuntimeError)`.
- `refresh(packages, snapshot_path) -> dict` — queries OSV and merges results into the snapshot file, returning the new snapshot.
- `scripts/refresh_advisories.py <repo-dir>` — resolves lockfiles with `lockfiles.resolve_packages`, calls `refresh`, prints counts.

- [ ] **Step 1: Write the fixture snapshot** — 2 entries: a vulnerable package (`npm:lodash@4.17.20` → GHSA-p6mc-m468-83gw, cvss 7.4, fixed 4.17.21), and a withdrawn advisory entry that must be filtered.
- [ ] **Step 2: Write failing tests** — `advisories_for` returns the active advisory only, sorted by cvss; `query_osv` with a fake `fetch` maps an OSV batch + vuln JSON into the advisory dict (withdrawn kept with `withdrawn: True`); `load_snapshot` on a missing path returns empty entries; `refresh` merges without dropping existing keys.
- [ ] **Step 3: Run and confirm failure.**
- [ ] **Step 4: Implement `osv.py` and the refresh script** (stdlib `urllib.request`; no new dependency).
- [ ] **Step 5: Run tests** — pass.
- [ ] **Step 6: Commit** — `git commit -m "feat(suites): match pinned versions against OSV advisories"`.

---

### Task 6: The dependency suite

**Files:**
- Create: `backend/proofpatch/suites/deps.py`
- Modify: `backend/proofpatch/suites/__init__.py` (register the suite)
- Test: `backend/tests/test_suites_deps.py` (new)

**Interfaces:**
- `detect(root: Path, files: list[str], paths: list, stack: dict, snapshot: dict | None = None) -> list[dict]` — resolves packages (`lockfiles.resolve_packages(root)`), loads the snapshot if `snapshot is None`, emits one `make_finding` per `(package, advisory)` pair: `type="package-advisory"`, `family="dep_cve"`, `subject={"package", "version", "ecosystem", "advisories": [ids], "fixed": [fixed versions], "lockfile"}`, `title=f"Vulnerable dependency: {name}@{version}"`, `detail` from the advisory summary, `evidence_state="confirmed"`, `oracle={"kind": "advisory-match", "result": f"{advisory id} lists {ecosystem}:{name}@{version} as affected"}`, `remediation=f"Upgrade {name} to {fixed} or later (recommended; not applied)"`, `severity` from cvss band (`critical >= 9`, `high >= 7`, `medium >= 4`, `low` otherwise, else `"unknown"`), `reachability=reachability_for(name, ecosystem, root, files)`.
- `reachability_for(name: str, ecosystem: str, root: Path, files: list[str]) -> dict` — `{"imported": bool, "import_sites": [f"{file}:{line}", ...]}`. Patterns: npm — `require('<name>')`, `require("<name>/…")`, `from '<name>'`, `import '<name>'`; PyPI — `^\s*(import|from)\s+<module>\b` where module = name lowercased with `-`→`_`; Packagist — `use <Vendor>\<Pkg>` or `<vendor>/<pkg>` in a `require` call. Searches only `files` (the ingested source list), at most 5 sites, never raises.
- `truncation`: a synthetic `LockParse` with `skipped_reason` starting `"package cap"` becomes `result["suites"]["deps"]["truncated"] = True` — `detect` exposes it via the module-level helper `last_summary() -> dict` (`{"lockfiles": [...], "packages": int, "advisories": int, "truncated": bool, "skipped": {lockfile: reason}}`), reset on every `detect` call.

- [ ] **Step 1: Write failing tests** — tmp repo with the npm fixture lockfile and `src/a.js` containing `const _ = require("lodash")`: `detect` returns one confirmed `package-advisory` finding for lodash@4.17.20 with `reachability.imported is True` and `import_sites == ["src/a.js:1"]`; without the import, `imported is False` and the finding is still emitted; a package with no advisory emits nothing; `last_summary()` has `truncated: False`; a fixture with >cap packages sets `truncated: True`.
- [ ] **Step 2: Run and confirm failure.**
- [ ] **Step 3: Implement `deps.py`** and append `Suite(name="deps", families=("dep_cve",), detect=detect)` to `SUITES`.
- [ ] **Step 4: Run tests** — pass.
- [ ] **Step 5: Commit** — `git commit -m "feat(suites): add dependency CVE suite with reachability"`.

---

### Task 7: Standards entry for `dep_cve`

**Files:**
- Modify: `backend/proofpatch/standards.py`
- Test: `backend/tests/test_suites_contract.py`

**Interfaces:** `tags_for("dep_cve")` returns `title`, `cwe` `CWE-1104` ("Use of Unmaintained Third Party Components"), `asvs` (`id` matching `^v5\.0\.0-\d+\.\d+\.\d+$`, `text`, `url`), and an `explanation`.

- [ ] **Step 1: Write the failing test** — assert `tags_for("dep_cve")["cwe"]["id"] == "CWE-1104"`, the asvs id regex, non-empty text/explanation.
- [ ] **Step 2: Run and confirm failure.**
- [ ] **Step 3: Implement** — copy the ASVS requirement id and wording verbatim from the OWASP/ASVS repository at tag `v5.0.0` (the component/dependency requirement; `ASVS_URL` uses the same file naming as the existing entries). Add `"dep_cve"` to `STANDARDS` and `FAMILY_EXPLANATIONS`.
- [ ] **Step 4: Run tests** — pass.
- [ ] **Step 5: Commit** — `git commit -m "feat(standards): tag dependency CVEs with CWE-1104 and ASVS"`.

---

### Task 8: Pipeline `scan` step

**Files:**
- Modify: `backend/proofpatch/pipeline.py`
- Test: `backend/tests/test_suites_pipeline.py` (new)

**Interfaces:**
- `audit(...)` runs `scan` after `map` and **before** the unsupported-stack early return, in both `mode`s; pasted code (`code is not None`) emits `step scan status="skipped" reason="pasted code has no lockfiles"` and sets `suite_findings: []`.
- `emit("step", step="scan", status="start")` then `emit("step", step="scan", status="done", findings=[suites.card(f) for f in suite_findings], summary=...)`; the `metrics["phases_ms"]["scan"]` is recorded.
- `result["suite_findings"] = [...]`, `result["suites"] = {"deps": summary}` (only families that produced findings or ran are listed; `summary` is `suites.deps.last_summary()` for deps).
- Unsupported-stack early return includes `suite_findings`/`suites`, and the report markdown adds a `## Vulnerable dependencies` section before returning.
- `suite_card(f: dict) -> dict` = `suites.card(f)` re-exported from `pipeline` (same name style as `finding_card`).

- [ ] **Step 1: Write failing tests** — monkeypatch `proofpatch.suites.osv.load_snapshot` (or set `OSV_SNAPSHOT` to the fixture) and build a tmp repo: `package.json` with `"dependencies": {"express": "^4.0.0"}` plus the fixture `package-lock.json` and `src/a.js`; call `pipeline.audit(str(tmp), Settings(api_key="", base_url="", model="auto", max_files=200, runs_dir=tmp/"runs"), mode="reason", exploit=False, patch=False, nexus=scripted_nexus(...))` (pattern from `tests/test_exploit.py`); assert the `scan` step events fired, `result["suite_findings"][0]["family"] == "dep_cve"`, `result["suites"]["deps"]["packages"] == 2`, and the unsupported case (no supported framework, lockfile present) still returns the dep finding with `result["unsupported"]`.
- [ ] **Step 2: Run and confirm failure.**
- [ ] **Step 3: Implement** — add a `_scan(ing, paths, stack, emit, metrics)` helper in `pipeline.py` that calls `suites.run_static(ing.root, ing.files, paths, stack)`, wires it into `audit` at both points, and keeps the early-return report path unchanged otherwise.
- [ ] **Step 4: Run tests** — pass; then `cd backend && uv run pytest -q`.
- [ ] **Step 5: Commit** — `git commit -m "feat(pipeline): run the static suites scan step before triage"`.

---

### Task 9: Report section for suite findings

**Files:**
- Modify: `backend/proofpatch/report.py`
- Test: `backend/tests/test_suites_report.py` (new)

**Interfaces:**
- `build_facts(result)` adds `"suite_findings": [{"id", "type", "family", "title", "subject", "severity", "evidence_state", "oracle", "detail", "remediation", "reachability"}]` (from `result.get("suite_findings") or []`).
- `to_markdown` renders, when non-empty, a `## Vulnerable dependencies` section: one bullet per finding `- **<name>@<version>** (<ecosystem>) — <advisory ids>; severity <severity>; fixed in <fixed>; reachability: <imported at file:line | not imported in scanned source>`, followed by the line `Confirmed by advisory match against OSV, not exploited.` and a `Remediation:` line.
- `agent_prompt(facts)` appends a "Dependency updates" list (name, version, advisory, fixed version) when `suite_findings` has dep entries; no model call is added (template prose only).
- `build_report` prose is unchanged; a dep-only run keeps the existing template fallback.

- [ ] **Step 1: Write failing tests** — a result with one dep finding renders the section and the confirmation sentence; a result without `suite_findings` has no section (old reports byte-identical apart from schema).
- [ ] **Step 2: Run and confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run tests** — pass.
- [ ] **Step 5: Commit** — `git commit -m "feat(report): list confirmed vulnerable dependencies"`.

---

### Task 10: CLI and worker summary

**Files:**
- Modify: `backend/proofpatch/cli.py` (`render`), `backend/proofpatch/server.py` (`summarize`)
- Test: `backend/tests/test_suites_report.py`

**Interfaces:**
- `cli.render(res)` appends `Vulnerable dependencies: N confirmed (advisory match)` and one line per finding (`name@version advisory fixed-in reachability`).
- `summarize(result)` adds `"suite_findings": {"total": int, "by_family": {family: count}}` and `"suite_findings_cards": [suites.card(f) …]` (so the done event and `/runs` carry them).

- [ ] **Step 1: Write failing tests** for `render` output containing the line and for `summarize` counts.
- [ ] **Step 2: Run and confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run tests** — pass.
- [ ] **Step 5: Commit** — `git commit -m "feat(cli): print confirmed dependency findings in run output"`.

---

### Task 11: Benchmark scoring for `dep_cve` + NodeGoat manifest

**Files:**
- Modify: `backend/proofpatch/benchmarks.py` (`score`)
- Modify: `backend/tests/test_benchmark.py`
- Test: `backend/tests/test_suites_benchmark.py` (new)

**Interfaces:**
- `score(result, benchmark)` handles an in-scope flaw with `"kind": "dep_cve"` and `"packages": ["ejs", ...]`: it matches `result["suite_findings"]` where `type == "package-advisory"` and `subject["package"]` is in the flaw's `packages` and `evidence_state == "confirmed"`; status is `"confirmed (advisory match)"` when matched, else `"missed"`. Existing route+kind flaws are unchanged.
- `NODEGOAT`: move `"Using components with known vulnerabilities"` out of `out_of_scope` into `in_scope` as `{"id": "vuln-deps", "title": "Using components with known vulnerabilities", "route": None, "kind": "dep_cve", "packages": [...]}` — the package list is filled by running the dep scan on `workdir/nodegoat` with a refreshed snapshot and recording the packages OSV actually lists (task step below); the summary counts it like any in-scope flaw.

- [ ] **Step 1: Write failing tests** — `score` with a fabricated result containing a `package-advisory` finding for `ejs` reports `1 of 1 … proven` with `proven_by_marker == 0`; a result without it reports `missed`.
- [ ] **Step 2: Run and confirm failure.**
- [ ] **Step 3: Implement `score`** (keep `proven`/`found`/`total` keys and summary wording; treat confirmed dep flaws as proven for counting but never as marker proofs).
- [ ] **Step 4: Refresh and record NodeGoat's packages** — run `cd backend && uv run python ../scripts/refresh_advisories.py ../workdir/nodegoat` (needs network once), copy the matched package names into `NODEGOAT["in_scope"]`, and check the committed snapshot diff is only NodeGoat entries. If `workdir/nodegoat` is absent, clone it per `scripts/nodegoat.sh prepare` first.
- [ ] **Step 5: Run the backend suite** — pass (update `test_benchmark.py` expectations that hard-code NodeGoat's 4 in-scope flaws).
- [ ] **Step 6: Commit** — `git commit -m "feat(benchmark): score dependency CVE flaws against OSV matches"`.

---

### Task 12: Docs and build log

**Files:**
- Modify: `README.md` (architecture table: add a `2b Scan` row for the dependency/static suites; the "Dependencies" wording stays for dataflow provenance), `BUILD_LOG.md`
- Test: none (docs).

- [ ] **Step 1: Update README** — add the scan row and one sentence: dependency CVEs are confirmed by advisory match against OSV with reachability shown, not exploited.
- [ ] **Step 2: Add a BUILD_LOG line** under `## Mon 21 Dec 2026` (or today's heading if it exists) describing the suites contract + dep scan, tests passing count.
- [ ] **Step 3: Run everything** — `cd backend && uv run pytest -q` and `uv run python ../scripts/perf_baseline.py --check`; Expected: pass.
- [ ] **Step 4: Commit** — `git commit -m "docs(suites): document the dependency scan and suites contract"`.
