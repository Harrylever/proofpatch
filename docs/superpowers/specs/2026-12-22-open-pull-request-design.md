# Open a pull request from a proven run (P2 / D2)

**Date:** 2026-12-22 · **Branch:** `worktree-open-pull-request` · **Parity:** P2 (closes the last functional gap in issue #55 / D2)

## Intent and why

A run that proves and fixes a flaw currently shows a diff and leaves the user to apply it by hand. A signed-in user should be able to turn that exact patch into a GitHub pull request from the run page. This is the remaining functional item of the Proof artboard after the 2026-12-21 run-page rebuild; the workspace sidebar stays with G4/N5.

PR #64 (signed receipts, P1) is in flight separately and touches `server.py`, `run-view.tsx`, `home.tsx`, `api.ts` and docs. This branch starts from `main` at `94ff449`, keeps receipt behavior untouched, and expects an ordinary merge/rebase when #64 lands.

## Goals

- A signed-in user whose connected GitHub account can write to the scanned repository opens a PR containing the run's verified patch.
- The PR carries enough evidence to review it: flaw, route, proof, verification outcome, changed files and a link back to the run.
- Every state on the page is truthful: unavailable, signed out, installing, submitting, failed and opened are distinct; a retry returns the existing PR instead of making duplicates.
- The worker, not the browser, holds the GitHub App credentials and enforces every rule.

## Non-goals / anti-goals

- No workspace sidebar, accounts dashboard or org-scoped run storage (G4/N5 beyond the JWT check needed here).
- No fork workflow, conflict-resolution UI or automatic merge.
- No weakening of public-mode or sandbox limits; opening a PR does not start a run.
- No PR for a judged proof, a failed fix, pasted code, a local path or a repository other than the scanned source.
- No browser-side App private key, long-lived installation token or user OAuth token.

## Constraints

- `backend/proofpatch/github_app.py` already provides App JWTs, cached installation tokens and an `httpx.MockTransport`-friendly client; `db.Store.repo()` maps an installed repository to its installation.
- `proofpatch-guard` is App ID 6327833 on the Khalide-Technologies org. It currently has checks write, contents read, pull requests write and metadata read. Opening branches and commits additionally needs **contents: write**; the owner must grant that in the GitHub App console and installations must approve it. Documentation will say so; the code reports it as unavailable until then.
- Clerk is the frontend auth provider. The worker must verify a Clerk session JWT against Clerk's JWKS and resolve the user's connected GitHub account through the Clerk Backend API. No client-supplied username is trusted.
- Diffs are generated relative to the ingested app root. A source URL of the form `/tree/<branch>/<folder>` therefore needs its folder prefixed to every diff path before the patch is applied to the GitHub tree.
- PR titles and branch names follow the repository's conventions. No secrets or private source may enter logs or error responses.

## Approaches considered

### A. Worker + existing GitHub App + Clerk session verification (chosen)

The frontend sends `Authorization: Bearer <Clerk session token>` to a new worker endpoint. The worker verifies the token, resolves the connected GitHub account, checks repository permission with the App installation token, applies the run diff to the recorded branch's current tree through the Git Data API, then creates a branch, commit and PR.

**Why:** it uses the integration and installation model already deployed for PR Guard, keeps all credentials server-side and makes the signed-in check enforceable rather than cosmetic. It also lands the specific N5 worker-JWKS verification needed by this route.

### B. Clerk-stored GitHub OAuth token used directly

**Rejected:** it depends on Clerk token-retention configuration and token refresh, moves more credential handling into the frontend or a new backend integration, and does not reuse the App's installation permission model.

### C. Download patch and let the user use `git`/`gh`

Already available in spirit through the shown diff. It does not meet the artifact's one-click PR affordance.

## Design

### Worker

New endpoint: `POST /runs/{id}/pull-request` with a small JSON body containing editable `title` and optional `base` branch. Response on success: `{url, number, branch, base}`. Clear HTTP statuses distinguish unauthenticated, no connected GitHub account, not installed, no write permission, ineligible run, stale/conflicting base and GitHub outage.

1. **Authenticate.** Verify `alg`, signature, expiry, issuer and authorized party against Clerk's published JWKS. The worker gets an explicit issuer/JWKS configuration (for example `CLERK_ISSUER`) and a Clerk Backend API key for account lookup. Do not disable signature verification, and fail closed when configuration is absent.
2. **Authorize the repository.** Resolve the Clerk user's connected GitHub account. Look up the active App installation with `Store.repo()`. Query that repository's collaborator permission through the installation token and require `write`, `maintain` or `admin`; do not equate being signed in with being allowed to write.
3. **Check the run.** Load and migrate the run result. Require a marker proof, `exploit.patch.fixed == true`, a non-empty source-only diff and a GitHub source matching the requested repository. Pasted code, local paths, judged proofs and failed/skipped patches return refusals, not PRs.
4. **Build the tree.** Parse repository, source branch and optional folder from the source URL. Default the base to the source branch when present, otherwise the repository's default branch; a caller-supplied base must still belong to that repository. Read the base head commit/tree and the touched file blobs. Apply every unified-diff hunk with strict context checks, prefixing paths with the source folder. Reject absolute paths, `..`, symlinks, unsupported file changes and any hunk that no longer matches. Never write outside the listed files.
5. **Publish.** Create replacement blobs and a new tree, commit with proofpatch authorship, create branch `proofpatch/<run_id>` and open the PR. Branch names and commit messages must be valid for Git refs. A retry returns an existing open PR for that branch. GitHub API failures are mapped to a safe error without leaking tokens or private source.

### GitHub client

Extend `GitHubApp` with narrowly scoped methods for repository metadata/permissions, refs, commits, trees, blobs, new commits/refs and pull creation. Keep timeout and error handling consistent with the existing client. Use Git Data objects instead of shelling out on the worker.

### Frontend

Add an `OpenPullRequest` card/section beside the receipt and Guard card for eligible runs. It uses `useAuth()`/`getToken()` and a typed `openPullRequest()` API helper. Signed out links to `/sign-in`; signed in shows title and base controls, submit progress, refusal text and a success link. Only render an enabled action when the worker reports the capability; installation and configuration guidance remain available without pretending the feature is live.

No new component library. Reuse existing button/input styles and the run page's typography. Keep the receipt component unchanged while #64 is open.

### Configuration, docs and tracking

- Add worker Clerk configuration and document the App's `contents: write` permission and installation approval in `docs/DEPLOY.md`.
- Add the endpoint to the worker API documentation and README limits.
- Report capability in `/health` (without exposing secrets), update `docs/PARITY.md` P2 and the D2 note, and append a dated `BUILD_LOG.md` entry.
- Local/CI configuration stays optional: tests inject fakes, and the public site does not claim PR creation works until the worker is configured.

## Verification

Offline tests cover JWT acceptance/rejection, missing GitHub connection, absent installation, insufficient permission, ineligible runs, source-folder path prefixes, multi-file and multi-hunk diffs, stale context refusal, GitHub error mapping, idempotent retries and successful PR creation. `uv run pytest`, `bun run lint` and `bun run build` are required. A live GitHub PR requires the App permission change plus worker configuration and is recorded separately if it cannot be exercised in this environment.

## Builder decisions

The builder may choose module names for the auth and PR service, the exact error-body shape and the compact form layout, provided the authorization, path-safety, conflict-refusal and idempotency rules above hold. Existing project patterns take precedence over new abstractions.
