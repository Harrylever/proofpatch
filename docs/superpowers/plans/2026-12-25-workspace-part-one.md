# Workspace Part One Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an organization connect repositories it can write to, and see an Overview and repositories table built from real PR Guard and run data.

**Architecture:** A migration adds repository connections and run attribution to the Guard database. A new `workspace.py` service authorizes Clerk sessions and builds the overview; thin FastAPI routes expose it. A new Next.js `/workspace` route calls them with the Clerk session token.

**Tech Stack:** Python 3.11+, FastAPI, PyJWT, psycopg 3; Next.js 16 (`cacheComponents`), React 19, Clerk, Tailwind.

**Spec:** `docs/superpowers/specs/2026-12-25-workspace-design.md`

## Global Constraints

- Work on `claude/quirky-heisenberg-vxgwv8`; never push or merge to `main` without confirmation.
- `uv` for Python, `bun` for the frontend; never pip, npm or npx. No new dependencies.
- Organization and role come only from the verified token.
- Workspace responses never contain `plan`, `variants`, markers or response bodies.
- `uv run pytest` stays offline; database tests are gated by `TEST_DATABASE_URL`, pointed at a throwaway database.
- Read the relevant guide in `frontend/node_modules/next/dist/docs/` before writing route code.
- Never sample data in the UI. Sandbox and public-mode limits do not change.

## Review Focus

- **Repository name reused by another owner:** the old organization sees nothing (Task 1).
- **Two organizations connect at the same moment:** exactly one wins (Task 1).
- **Expired session when starting a run:** the run starts, anonymously (Task 3).
- **Missing or damaged run folder:** the overview still loads; spend skips it and stack is null (Task 2).
- **Switching organization while a request is in flight:** the old organization's data never appears under the new one (Task 4).

## Files

- Create `backend/proofpatch/migrations/002_workspace.sql`: the two tables
- Create `backend/proofpatch/workspace.py`: authorization, connection, overview
- Modify `backend/proofpatch/{db,clerk_auth,server}.py`: queries, session claims, routes
- Create `backend/tests/test_workspace.py`; modify `test_db.py`, `test_clerk_auth.py`
- Create `frontend/src/app/workspace/page.tsx`, `frontend/src/components/workspace/{workspace,overview,repositories}.tsx`
- Modify `frontend/src/lib/api.ts`, `auth-controls.tsx`, `run-form.tsx`, `landing.tsx`, `home.tsx`

---

### Task 1: Tables and queries

**Files:** `migrations/002_workspace.sql`, `db.py`, `tests/test_db.py`

**Interfaces, produced on `Store`:**
- `connect_repo(org_id: str, repo: str, installation_id: int, user_id: str) -> bool`; True when this organization now holds it, False when another holds a live connection
- `disconnect_repo(org_id: str, repo: str) -> bool`
- `workspace_repos(org_id: str) -> list[dict]`; keys `repo, connected_at, guarded`
- `add_workspace_run(run_id: str, org_id: str, user_id: str, source: str) -> None`
- `workspace_run_ids(org_id: str) -> list[dict]`; keys `run_id, repo`, newest first
- `workspace_checks(org_id: str, since: datetime) -> dict`; keys `prs, regressions`
- `last_checks(org_id: str) -> dict[str, dict]`; by repo, the check fields plus `results`
- `latest_regression(org_id: str, since: datetime) -> dict | None`

Tables: `workspace_repos(repo text PRIMARY KEY REFERENCES repos(repo), org_id, installation_id bigint, connected_by, connected_at)` and `workspace_runs(run_id text PRIMARY KEY, org_id, user_id, source, repo text NULL, created_at)`, both indexed on `org_id`.

A connection is **live** when `repos.installation_id = workspace_repos.installation_id` and neither the repo nor the installation has `removed_at`. Every read joins through this rule. `connect_repo` is one `INSERT ... ON CONFLICT (repo) DO UPDATE ... WHERE` same organization or not live, so a stale connection can be replaced and a live one cannot.

`workspace_run_ids` is the union of `workspace_runs` and the `source_run_id` of active exploits on live repos. Checks count only when `status = 'done'` and `results` is a non-empty array; PRs and regressions count distinct `(repo, pr_number)`, a regression having a `came_back` verdict.

- [ ] **Step 1: Write failing tests** in `test_db.py`; add both tables first in the fixture's cleanup list.
  - `test_workspace_repo_belongs_to_one_org`: `org_a` connects True, again True; `org_b` False; after `org_a` disconnects, `org_b` True
  - `test_concurrent_connect_has_one_winner`: two threads, results sorted equal `[False, True]`
  - `test_connection_ends_with_its_installation`: after `remove_installation(7)`, and again after `add_repos(8, [repo])`, `workspace_repos("org_a") == []`; `org_b` can connect through 8
  - `test_disconnect_is_scoped_to_the_org`: `org_b` disconnecting `org_a`'s repo returns False and changes nothing
  - `test_workspace_checks_count_prs_once`: two regressing commits on PR 4 and one passing PR 5 give `{"prs": 2, "regressions": 1}`; a check with empty results, and one before `since`, add nothing
  - `test_workspace_run_ids_join_started_and_guarded_runs`: a run in both sources appears once; another organization's run never appears
- [ ] **Step 2:** Start a throwaway Postgres 16 in the scratchpad; run `TEST_DATABASE_URL=... uv run pytest tests/test_db.py -q`. Expected: new tests fail, old ones pass.
- [ ] **Step 3:** Write the migration and methods.
- [ ] **Step 4:** Run again. Expected: all pass, none skipped.
- [ ] **Step 5:** Commit `feat(worker): store workspace repositories and runs`.

### Task 2: Session claims and workspace service

**Files:** `clerk_auth.py`, `workspace.py`, `tests/test_clerk_auth.py`, `tests/test_workspace.py`

**Interfaces:**
- Consumes: Task 1's `Store` methods; `GitHubApp.collaborator_permission`, `ClerkAuth.github_login`, `pull_request.WRITERS`
- Produces:
  - `clerk_auth.Session(user_id: str, org_id: str | None, org_role: str | None)`, a frozen dataclass; role without the `org:` prefix
  - `ClerkAuth.session(token: str) -> Session`; `verify_session` returns `session(token).user_id`
  - `workspace.WorkspaceError(status: int, message: str)`
  - `workspace.Workspace(store, app, auth, run_info)`, where `run_info(run_id: str) -> dict | None` gives `{"stack": str | None, "cost_usd": float}`
  - `.member(token) -> Session`, `.connect(token, repo) -> dict`, `.disconnect(token, repo) -> None`, `.overview(token) -> dict`, `.attribute(token, run_id, source) -> bool`
  - `workspace.repo_status(guarded: int, results: list | None) -> dict`; `{"kind", "count"}`, kind one of `no_proofs, waiting, came_back, still_open, unknown, all_failing`

Clerk version 2 tokens carry `o: {id, rol, slg}`, version 1 `org_id` and `org_role`. Read both, and confirm the names in the installed `@clerk/backend` types.

`connect` accepts `owner/name` or a GitHub URL and checks in this order:

| Case | Status | Message |
|---|---|---|
| invalid session | 401 | sign in again |
| no active organization | 403 | choose or create an organization first |
| not a repository | 400 | enter a GitHub repository as owner/name |
| no GitHub account in Clerk | 400 | connect a GitHub account to your profile first |
| App not installed | 404 | install the proofpatch-guard App on {repo} first |
| no write access | 403 | GitHub account {login} does not have write access to {repo} |
| held by another workspace | 409 | {repo} is already connected to another workspace |

Clerk outage 503; GitHub 404 on the permission lookup counts as no write access; other GitHub failures 502. `disconnect` needs role `admin` (403) and returns 404 for a repo not in the workspace.

`overview` returns `{"org": {"role"}, "window_days": 7, "stats": {"guarded", "prs_refired", "regressions", "spend_usd"}, "regression": {...} | None, "repos": [{"repo", "stack", "guarded", "last_check": {"pr_number", "finished_at", "url"} | None, "status"}]}`. The regression has `repo, pr_number, head_ref, finished_at, url, exploits: [{method, route, vuln_type, run_id}]`. Spend sums runs whose id timestamp is inside the window; stack is that of the repo's newest linked run that has one.

- [ ] **Step 1: Write failing tests**
  - `test_session_reads_org_from_both_token_versions`: `o={"id": "org_a", "rol": "admin"}` and `org_id="org_a", org_role="org:admin"` both give `Session("user_123", "org_a", "admin")`; neither gives `None, None`; a non-dict `o` does not raise
  - `test_connect_refusals`: parametrized over the table, asserting status, and that `connect_repo` was not called before the 409 case
  - `test_disconnect_requires_admin`
  - `test_repo_status`: parametrized over the spec's status table, including `came_back` winning over `still_open`
  - `test_overview_survives_missing_runs`: `run_info` returning None gives `stack: None` and `spend_usd: 0`
  - `test_overview_never_leaks_payloads`: a store row with marker `SECRET-MARKER` in its results; the JSON output lacks it
  - `test_attribute_never_raises`: invalid token, Clerk 503, no organization and a store error each return False
- [ ] **Step 2:** `uv run pytest tests/test_workspace.py tests/test_clerk_auth.py -q`. Expected: new tests fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run again, plus `tests/test_pull_request.py`. Expected: pass.
- [ ] **Step 5:** Commit `feat(worker): authorize workspaces and build the overview`.

### Task 3: Worker endpoints

**Files:** `server.py`, `tests/test_workspace.py`, `README.md` (endpoint table)

**Interfaces, produced:**
- `GET /workspace`: the overview
- `POST /workspace/repos` with `{"repo"}`: 201, `{"repo"}`
- `POST /workspace/repos/disconnect` with `{"repo"}`: 204 (POST, so CORS methods stay unchanged)
- `POST /runs` response gains `"workspace": bool`; `/health` gains `"workspace": bool`

`create_app` gains `workspace_service=None`, built like `pull_request_service` when Guard and Clerk are configured, sharing one `ClerkAuth`. Attribute a run after its id is reserved and before its thread starts. `run_info` reads `result.json` and `model_spend`, returning None on a missing or unreadable folder.

- [ ] **Step 1: Write failing tests**: unconfigured gives 503; no bearer header gives 401; `WorkspaceError` status and message pass through; an unexpected exception gives 502 without its text; `POST /runs` with a rejected token still gives 202 and `workspace: false`; with a valid one `true`.
- [ ] **Step 2:** `uv run pytest tests/test_workspace.py -q`. Expected: new tests fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Full `uv run pytest -q`, then again with `TEST_DATABASE_URL`. Expected: pass.
- [ ] **Step 5:** Commit `feat(worker): serve the workspace`.

### Task 4: Workspace page

**Files:** the frontend files above, `docs/PARITY.md`, `docs/DEPLOY.md`, `BUILD_LOG.md`

**Interfaces:**
- Consumes: Task 3's endpoints
- Produces in `api.ts`: `WorkspaceOverview`, `getWorkspace(token)`, `connectRepo(token, repo)`, `disconnectRepo(token, repo)`; `startRun(input, mode, token?: string | null)`; `Health.workspace?: boolean`

- `/workspace` checks `auth()` on the server inside `Suspense`; signed out redirects to `/sign-in?returnUrl=/workspace`.
- Layout and copy follow the Guard artboard with the site's existing tokens: header with logo and organization switcher, heading "Every exploit you've fixed, still failing.", four figures, the regression card, the repositories table. No Live target or chain card, and no links to part two's pages. The heading becomes "Your workspace" when nothing is guarded, a regression is open or a check is not all failing.
- The data component is keyed by organization id, so a switch remounts it and drops late responses.
- States: loading; no organization (Clerk's `OrganizationList`, personal hidden); worker not configured ("The workspace is not available on this worker yet."); error with Retry; no repositories (connect form and App install link); filled.
- Disconnect shows for admins only and asks for confirmation in the row.
- The signed-in header gains a Workspace link. All three `startRun` callers pass `await getToken()`, falling back to null on failure.

- [ ] **Step 1:** `bun install --frozen-lockfile`; read the Next.js guides for `cacheComponents` and redirects.
- [ ] **Step 2:** Implement.
- [ ] **Step 3:** `bun run lint && bun run build`. Expected: 0 errors.
- [ ] **Step 4:** Check in Chromium at 1440 px and 390 px with worker responses stubbed from Task 2's shapes, covering every state and an organization switch with a delayed first response. Record that a real Clerk session was not exercised if no keys are available.
- [ ] **Step 5:** Update PARITY (G4 `partial`, N5's worker verification), DEPLOY (Clerk settings also enable the workspace) and BUILD_LOG.
- [ ] **Step 6:** Commit `feat(frontend): add the workspace overview`; push the branch.
