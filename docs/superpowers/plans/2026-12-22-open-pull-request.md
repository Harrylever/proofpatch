# Open a Pull Request from a Run Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an authenticated GitHub collaborator turn a run's proven, fixed patch into an idempotent GitHub pull request.

**Architecture:** A new `clerk_auth.py` verifies session JWTs and resolves the connected GitHub account. `pull_request.py` validates the run, applies its unified diff to GitHub's current base tree and publishes through the existing App. A protected FastAPI route connects this service to a small Clerk-aware card on the run page.

**Tech Stack:** Python 3.11+, FastAPI, PyJWT, httpx, existing psycopg store; Next.js 16, React 19, Clerk, TypeScript, Tailwind.

**Spec:** `docs/superpowers/specs/2026-12-22-open-pull-request-design.md`

## Global Constraints

- Work only in the `worktree-open-pull-request` worktree; never push or merge to `main` without confirmation.
- Use `uv` for Python and `bun` for the frontend, never npm/npx.
- Require marker proof, `exploit.patch.fixed == true`, a non-empty diff and a GitHub source. Never PR judged proofs, failed/skipped fixes, pasted code or local paths.
- Require a connected GitHub account with `write`, `maintain` or `admin` repository permission, plus an active proofpatch-guard App installation.
- Never trust a browser-supplied GitHub username. Never expose App, Clerk or installation credentials.
- Patch paths are repository-relative after prefixing a `/tree/<branch>/<folder>` source folder. Reject absolute paths, `..`, non-UTF-8/binary changes, symlinks and stale diff context.
- Keep source-only patch restrictions. Do not change sandbox or public-mode limits.
- Do not change receipt behavior or files exclusively owned by PR #64; shared-file edits should be minimal.
- User-visible changes update `docs/PARITY.md` and `BUILD_LOG.md`.

## Review Focus

- **Changed base file:** the request must fail rather than silently produce a different patch; `test_apply_diff_refuses_stale_context` (Task 2) and the endpoint conflict test (Task 4).
- **Untrusted diff paths:** `/tree/.../<folder>` prefixes must not permit `../` or absolute paths; `test_apply_diff_rejects_path_escape_and_absolute_paths` (Task 2).
- **Authorization edge:** signed-in but no GitHub connection, App absent, or read-only collaborator must not create refs; refusal tests (Tasks 3 and 4).
- **Retry/race:** an existing open PR is returned; an existing branch without an open PR is never overwritten; `test_existing_branch_without_pr_is_not_overwritten` (Task 3).
- **Clerk token shape:** wrong `kid`, issuer, authorized party or expiry must fail closed; `test_session_verification_rejects_wrong_issuer_azp_expiry_and_kid` (Task 1).

---

### Task 1: Clerk Session and GitHub Identity Verification

**Files:**
- Create: `backend/proofpatch/clerk_auth.py`
- Test: `backend/tests/test_clerk_auth.py`

**Interfaces:**
- Produces: `AuthError(ValueError)`; `ClerkAuth(issuer: str, backend_key: str, allowed_origins: list[str], transport: httpx.BaseTransport | None = None)`; `.verify_session(token: str) -> str`; `.github_login(user_id: str) -> str | None`; `from_env(allowed_origins: list[str]) -> ClerkAuth | None`.
- Configuration: `CLERK_ISSUER` (no trailing slash after normalization) and `CLERK_SECRET_KEY`; both are required for a non-None verifier.

- [ ] **Step 1: Write failing JWT and identity tests**

Generate one RSA test key, serve its public JWKS from `httpx.MockTransport`, and sign session tokens using the private key. Cover:

```python
def test_session_verification_accepts_valid_token_and_returns_subject(): ...
def test_session_verification_rejects_wrong_issuer_azp_expiry_and_kid(): ...
def test_github_login_reads_only_the_connected_github_username(): ...
def test_github_login_returns_none_for_email_only_or_clerk_failure(): ...
```

A valid token has `iss=https://clerk.example.test`, `azp=http://localhost:3000`, `sub=user_123`, `exp` in the future. Require `iss`, `sub`, `azp` and `exp`; `azp` must exactly match one of the allowed origins. Mock `GET https://api.clerk.com/v1/users/user_123`, assert Bearer authentication, and select the verified `oauth_github` account's `username` from the User object's `external_accounts`. Missing username or unverified account returns None.

- [ ] **Step 2: Run the tests and confirm they fail**

Run: `(cd backend && uv run pytest tests/test_clerk_auth.py -q)`
Expected: collection/import failure because `proofpatch.clerk_auth` does not exist.

- [ ] **Step 3: Implement the verifier**

Fetch and cache `${issuer}/.well-known/jwks.json` through the injected HTTP client; select a key by the unverified header's `kid` and reject an unknown key. Decode only with RS256, the matching public key and the configured issuer; do not require an audience because Clerk session tokens use `azp`. Catch JWT/HTTP/JSON failures and raise `AuthError` with a safe generic message. `github_login` uses the backend key, checks for HTTP success and never returns the response body in an exception.

- [ ] **Step 4: Run the focused tests**

Run: `(cd backend && uv run pytest tests/test_clerk_auth.py -q)`
Expected: all Task 1 tests pass.

- [ ] **Step 5: Commit**

```bash
git add backend/proofpatch/clerk_auth.py backend/tests/test_clerk_auth.py
git commit -m "feat(auth): verify clerk sessions on the worker"
```

### Task 2: Parse Run Sources and Apply Diffs Safely

**Files:**
- Create: `backend/proofpatch/pull_request.py`
- Test: `backend/tests/test_pull_request.py`

**Interfaces:**
- Produces: `class PullRequestError(RuntimeError)` with `.status: int` and a safe message; `parse_source(source: str) -> tuple[str, str | None, str]` returning `(owner/repo, source_branch, folder)`; `diff_paths(diff: str, prefix: str = "") -> list[str]` returning validated changed paths from diff headers; `apply_diff(diff: str, files: dict[str, str], prefix: str = "") -> dict[str, str]` returning only changed full-repository paths and new contents; `pull_request_title(result: dict) -> str`; `pull_request_body(result: dict, run_id: str, site_url: str = "") -> str`.

- [ ] **Step 1: Write failing source and diff tests**

```python
def test_parse_source_handles_root_git_suffix_branch_and_folder(): ...
def test_parse_source_rejects_non_github_and_local_sources(): ...
def test_apply_diff_changes_multiple_hunks_and_files(): ...
def test_apply_diff_prefixes_a_source_folder(): ...
def test_apply_diff_refuses_stale_context(): ...
def test_apply_diff_rejects_path_escape_and_absolute_paths(): ...
def test_apply_diff_rejects_binary_delete_rename_and_mode_only_changes(): ...
def test_pr_title_and_body_describe_the_actual_proof_and_link_the_run(): ...
```

Use a diff generated by `difflib.unified_diff` for normal cases. The multi-file test asserts untouched input files are not returned and original dictionaries are not mutated. Folder prefix `targets/vuln-express` turns `a/server.js` into `targets/vuln-express/server.js`. A changed context line raises `PullRequestError(status=409)`. The PR title starts `fix(security):`; the body contains the finding's vulnerability type, method/route, marker proof status, patch outcome, changed-file list and `<site_url>/?run=<run_id>` when configured.

- [ ] **Step 2: Run the tests and confirm they fail**

Run: `(cd backend && uv run pytest tests/test_pull_request.py -q)`
Expected: import failure for `proofpatch.pull_request`.

- [ ] **Step 3: Implement the pure patch helpers**

Parse unified diff `---`/`+++` and `@@ -old_start,old_count +new_start,new_count @@` records. Normalize only repository-relative POSIX paths; reject absolute paths, empty paths, `..`, backslashes and NUL. Prefix the already-normalized source folder before touching content. Match each hunk at the declared old-file position using every context/deletion line exactly; add lines verbatim and preserve whether the original ends in a newline. Refuse binary patches, renames, deletes, new files, symlink/mode changes and any non-source extension using `patch.SOURCE_EXTS`/`NOT_EDITABLE` rules without writing to disk.

`parse_source` reuses `ingest.split_tree_url`, then validates the clone URL's `owner/repo` shape. PR body/title are built from code-recorded facts, not model prose alone.

- [ ] **Step 4: Run focused tests plus existing patch tests**

Run: `(cd backend && uv run pytest tests/test_pull_request.py tests/test_patch.py -q)`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add backend/proofpatch/pull_request.py backend/tests/test_pull_request.py
git commit -m "feat(proof): apply run patches to repository paths"
```

### Task 3: Publish the Patch with the GitHub App

**Files:**
- Modify: `backend/proofpatch/github_app.py`
- Modify: `backend/proofpatch/pull_request.py`
- Test: `backend/tests/test_github_app.py`
- Test: `backend/tests/test_pull_request.py`

**Interfaces:**
- Add `GitHubError.status: int | None`; `_call` sets it for HTTP errors.
- Add to `GitHubApp`: `repository(installation_id: int, repo: str) -> dict`; `collaborator_permission(installation_id: int, repo: str, username: str) -> str`; `git_ref(installation_id: int, repo: str, ref: str) -> dict`; `git_commit(installation_id: int, repo: str, sha: str) -> dict`; `git_blob(installation_id: int, repo: str, sha: str) -> bytes`; `create_blob(installation_id: int, repo: str, content: bytes) -> str`; `create_tree(installation_id: int, repo: str, base_tree: str, entries: list[dict]) -> str`; `create_commit(installation_id: int, repo: str, message: str, tree: str, parent: str) -> str`; `create_ref(installation_id: int, repo: str, ref: str, sha: str) -> None`; `find_open_pr(installation_id: int, repo: str, branch: str) -> dict | None`; `create_pr(installation_id: int, repo: str, branch: str, base: str, title: str, body: str) -> dict`.
- Add `PullRequestService(app: GitHubApp, store, auth: ClerkAuth, site_url: str = "")` and `.open(run_id: str, result: dict, session_token: str, title: str | None = None, base: str | None = None) -> dict` returning `{url, number, branch, base}`.

- [ ] **Step 1: Write failing mocked GitHub publication tests**

Extend the existing mock-transport fixtures with one installation-token fixture. Tests must assert methods, URL paths and JSON bodies, not just return values:

```python
def test_github_git_data_methods_create_a_commit_and_pr(): ...
def test_open_pr_requires_eligible_marker_fixed_run(): ...
def test_open_pr_requires_github_connection_installation_and_write_permission(): ...
def test_open_pr_builds_only_the_changed_tree_entries(): ...
def test_open_pr_returns_existing_pr_instead_of_duplicating(): ...
def test_existing_branch_without_pr_is_not_overwritten(): ...
def test_github_failure_returns_safe_mapped_error(): ...
```

The successful fixture serves repository metadata, permission `write`, base ref/commit/tree entries and blobs, then creation endpoints. Assert the PR head is `proofpatch/<run_id>`, base comes from the source branch (or explicit argument), commit parent is the base head and tree entries use the changed full paths. A read-only permission is 403; a missing installation is 404 with the App install URL in the endpoint-facing error, not an auth bypass. A 422 ref-creation response triggers `find_open_pr` by head only; an existing matching branch is used to finish PR creation, while a branch with different content becomes 409 and no update-ref call occurs.

- [ ] **Step 2: Run the tests and confirm they fail**

Run: `(cd backend && uv run pytest tests/test_github_app.py tests/test_pull_request.py -q)`
Expected: failures for missing client methods and `PullRequestService`.

- [ ] **Step 3: Implement GitHub API calls and orchestration**

Keep all calls on `GitHubApp._call` so timeout, token caching and error handling stay consistent. `git_blob` accepts base64 content only. `create_tree` passes `base_tree` and full entries (`path`, `mode: 100644`, `type: blob`, `sha`).

`PullRequestService.open` order: verify session; resolve GitHub login; parse source; require marker proof/fixed/non-empty diff; load installation; require collaborator permission `write`/`maintain`/`admin`; choose explicit base, source branch or repository default; return an existing open PR if present; fetch base tree and only the blobs named by `diff_paths`; use `apply_diff`; create blobs/tree/commit/ref/PR. Do not update refs or force-push. If PR creation previously failed after ref creation, a matching existing branch is reused; different content is refused. Map GitHub 401/403 to permission/configuration failures and 409/422 stale/base failures to safe `PullRequestError`s without response bodies.

- [ ] **Step 4: Run the focused tests**

Run: `(cd backend && uv run pytest tests/test_github_app.py tests/test_pull_request.py tests/test_clerk_auth.py -q)`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add backend/proofpatch/github_app.py backend/proofpatch/pull_request.py backend/tests/test_github_app.py backend/tests/test_pull_request.py
git commit -m "feat(proof): publish patches through the github app"
```

### Task 4: Add the Protected Worker Endpoint

**Files:**
- Modify: `backend/proofpatch/server.py`
- Modify: `backend/tests/test_server.py`

**Interfaces:**
- Consumes: Tasks 1–3 interfaces.
- Produces: `POST /runs/{run_id}/pull-request` body `{title?: string, base?: string}`, response `{url, number, branch, base}`; `GET /health` adds `pull_requests: boolean`; CORS allows `Authorization`.

- [ ] **Step 1: Write failing endpoint tests with injected services**

Extend `create_app` with optional `pull_request_service` and `pull_request_auth` injection, or a single injected service factory, while preserving existing test calls. Fixture runs write a marker-fixed result and a real unified diff. Cover:

```python
def test_pull_request_requires_bearer_token(): ...
def test_pull_request_requires_configuration(): ...
def test_pull_request_opens_for_authenticated_collaborator(): ...
def test_pull_request_rejects_ineligible_run_and_missing_run(): ...
def test_pull_request_maps_stale_context_to_409(): ...
def test_cors_preflight_allows_authorization_from_the_frontend(): ...
def test_health_reports_pull_request_capability(): ...
```

Assert 401 for missing/malformed Bearer tokens, 503 when unconfigured, 404 for unknown run, 400 for judged/unfixed/pasted runs and 409 for stale context. A fake service may stand in for GitHub only after Task 3 tests establish its behavior.

- [ ] **Step 2: Run endpoint tests and confirm they fail**

Run: `(cd backend && uv run pytest tests/test_server.py -q)`
Expected: new tests fail because the route/capability is absent.

- [ ] **Step 3: Wire the endpoint**

Initialize `ClerkAuth.from_env(ORIGINS)` and construct `PullRequestService` only when Clerk config and the existing Guard tuple `(store, guard, app)` are available. Add `st.pull_requests` (None when unavailable). Load/migrate the selected run's result with `run_dir`, remove worker-only paths before passing it to the service, and pass the bearer token plus validated request fields. Require title length 1–72 when supplied. Convert `PullRequestError` to `HTTPException(error.status, safe_message)`; convert unexpected failures to 502 without details. Add `Authorization` to CORS and the boolean health capability.

- [ ] **Step 4: Run the backend suite**

Run: `(cd backend && uv run pytest)`
Expected: all backend tests pass, including all pre-existing tests.

- [ ] **Step 5: Commit**

```bash
git add backend/proofpatch/server.py backend/tests/test_server.py
git commit -m "feat(worker): add authenticated pull request endpoint"
```

### Task 5: Add the Run-Page Pull Request Control

**Files:**
- Create: `frontend/src/components/open-pull-request.tsx`
- Modify: `frontend/src/lib/api.ts`
- Modify: `frontend/src/components/home.tsx`

**Interfaces:**
- API: `openPullRequest(runId: string, token: string, input: {title?: string; base?: string}) -> Promise<{url: string; number: number; branch: string; base: string}>`; `Health.pull_requests?: boolean`.
- Component: `OpenPullRequest({runId, source, defaultTitle, configured}: {runId: string; source: string; defaultTitle: string; configured: boolean | undefined})`.
- Render from the run-page aside only when `runId` exists, `run.proof?.proof === "marker"`, `run.fixed === true` and `run.fix?.diff` is non-empty.

- [ ] **Step 1: Add the typed worker helper**

Use the existing `json<T>` error parser and `WORKER_URL`. Send `Authorization: Bearer ${token}` and JSON. Do not log the token or response details.

- [ ] **Step 2: Implement the component**

Use Clerk `useAuth`. Signed-out state links to `/sign-in`; unavailable worker state says PR creation is not configured and offers no enabled submit. Signed-in/configured state exposes title (default supplied by the caller) and optional base inputs and an `Open pull request` button. Disable double submits while pending, use `role="alert"` for errors, and replace the form with a success link after a 201 response. Reuse `SectionLabel`, `Input` and `Button`; no new dependencies or dialogs.

- [ ] **Step 3: Integrate into the run page**

Pass `runId`, `run.source ?? ""`, a short default title derived from `proven.vuln_type`/`proven.route`, and `!!health?.pull_requests`. Place it after `RunReceipt` and before `GuardCard`. Do not modify `RunReceipt` or receipt downloads.

- [ ] **Step 4: Verify frontend and inspect the production bundle**

Run: `(cd frontend && bun run lint && bun run build)`
Expected: 0 errors; no new warnings in changed files.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/open-pull-request.tsx frontend/src/lib/api.ts frontend/src/components/home.tsx
git commit -m "feat(frontend): open pull requests from proven runs"
```

### Task 6: Document Configuration and Update Parity Tracking

**Files:**
- Modify: `.env.example`
- Modify: `docs/DEPLOY.md`
- Modify: `README.md`
- Modify: `docs/PARITY.md`
- Modify: `BUILD_LOG.md`

- [ ] **Step 1: Document setup without secrets**

Add `CLERK_ISSUER` and `CLERK_SECRET_KEY` placeholders (never real values). Explain that P2 requires `contents: write` on proofpatch-guard, installation approval, the existing Guard database/App configuration, a connected Clerk GitHub account and repository write permission. Document the endpoint, base-conflict behavior and idempotent retry in the worker/API docs. Note that opening a PR does not weaken sandbox limits or grant proofpatch merge rights.

- [ ] **Step 2: Update parity and build log**

Mark P2 `partial (branch)` until a live PR has been opened and verified; record the remaining live configuration check rather than claiming it is live solely because unit tests pass. Add a D2 note that P2 is implemented on this branch while the sidebar remains G4/N5. Add today's dated BUILD_LOG line.

- [ ] **Step 3: Run final verification**

Run: `(cd backend && uv run pytest)` and `(cd frontend && bun run lint && bun run build)`.
Expected: all tests pass, frontend build succeeds with no new lint errors.

- [ ] **Step 4: Inspect the complete diff and commit documentation**

Run `git diff main --check` and `git status --short`; confirm no `.env`, run artifacts, secrets or receipt-only changes. Commit:

```bash
git add .env.example docs/DEPLOY.md README.md docs/PARITY.md BUILD_LOG.md
git commit -m "docs(proof): document pull request setup and parity"
```

## Final Handoff

Report exact test totals and any live checks not performed. Do not claim P2 is live until a real signed-in collaborator opens and verifies a PR. Do not push, open a PR or merge without the user's confirmation.
