# PR Guard (G2) — design

Issue: [#56](https://github.com/Harrylever/proofpatch/issues/56) · Parity: G2 (with the parts of G1 and P3 it needs) · 2026-12-21

## Intent

Once proofpatch has proven an exploit on a repository, that exploit should never quietly come
back. PR Guard re-fires every exploit proven on a repo against each pull request and puts the
answer on the PR as a check: red and merge-blocking when the PR brings a flaw back, green when
the PR fixes one.

It is being built for the buildathon: **judges must be able to install it on their own repos
and see it work** without us setting anything up for them by hand.

## The judge's path (the success test)

```
1. Fork the public demo repo; install proofpatch-guard on the fork
2. Paste the fork's URL on the site → full run proves the SQL injection, writes a patch
   → the proven exploit is guarded automatically (the App is installed on that repo)
3. Open a PR applying the patch        → check ✓ "1 exploit fixed by this PR"
4. Merge it
5. Open a PR that undoes the fix       → check ✗ "1 of 1 guarded exploits came back", merge blocked
```

Done when step 5 happens on a real fork with the exploit re-fired against the PR's code in a
throwaway Railway sandbox (the issue's done-when).

## Goals

- A GitHub App (`proofpatch-guard`, already registered — see Facts) that any account can install.
- Every exploit proven on a repo the App is installed on is guarded automatically.
- On every PR push, and whenever the base branch moves: fire each guarded exploit at the PR's
  base and at the merge result of the head into that base (not the head tree alone); post the
  `proofpatch / re-fire` check and one PR comment (updated on later pushes, not re-posted).
- Fail **only on regressions** (decided): verdict per exploit —

  | Base | Merge of head into base | Exploit verdict | Check |
  |---|---|---|---|
  | blocked | works | **came back** | failure |
  | works | works | still open on base | neutral |
  | works | blocked | **fixed by this PR** | success |
  | blocked | blocked | still failing (good) | success |
  | either side inconclusive (build failed, app didn't start, requests didn't complete) | | inconclusive | neutral, with the reason |
  | merge conflict between base and head | | inconclusive | neutral, "merge conflict" |

  The comparison is against the merged tree so a branch that predates a fix already on the base
  (say, it only edits the README) is not reported as bringing the exploit back: merging keeps
  the base's fix. The check's conclusion is the worst exploit verdict: any *came back* →
  failure; else any *inconclusive* or *still open* → neutral; else success. A route that no
  longer exists on the merged tree counts as blocked (the exploit no longer works); the app
  failing to start does not.
- "Re-run" on the check (the `check_run` `rerequested` event) runs it again.
- Persistent state in a Postgres database on Railway, declared with Railway IaC.

## Non-goals (this round)

- Suggested fix in the PR comment (G3), signed receipts (P1), opening PRs from a run (P2), the
  workspace pages (G4), team accounts (G10). The comment links to the run's replay instead.
- Private repos. The site only runs public GitHub URLs, so a private repo can't get a proven
  exploit yet. The App may be installed on one; its PRs get a neutral "no guarded exploits" check.
- Model calls during a check. Re-firing reuses the saved requests; a check costs sandbox time only.
- Blocking merges ourselves. GitHub only blocks when the repo marks `proofpatch / re-fire` as a
  required check; the judge README says how.

## Anti-goals (would make this a failure even if it "works")

- A red check on a PR that did not cause the regression.
- Running a judge's code anywhere but a throwaway Railway sandbox, or weakening any sandbox or
  public-mode limit (`AGENTS.md`).
- A check that stays "in progress" forever: every check reaches a conclusion, even on crash or
  timeout (neutral, with the reason).
- Secrets (App private key, webhook secret, database URL) in the repo, logs, check text or comments.

## Facts this builds on

- **The App exists:** `proofpatch-guard` on the Khalide-Technologies org, App ID 6327833,
  installable by any account, https://github.com/apps/proofpatch-guard. Permissions: checks
  write, contents read, pull requests write, metadata read. Events: `pull_request`, `check_run`,
  `push` (subscribed to base-branch updates; add `push` to the App's event list when building).
  Webhook URL `https://worker-0619237deb5d8e22.up.railway.app/github/webhook` (to be built),
  SSL verification on. Locally: `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_WEBHOOK_SECRET`,
  `GITHUB_APP_PRIVATE_KEY_PATH` in the git-ignored `.env`; the `.pem` lives outside the repo.
- **Proofs are replayable without models.** A proven exploit is saved in `result.json` under
  `exploit.proven.plan` (`steps` + `marker`), with payload variants under the patch attempts.
  `patch.patch_and_reprove` already re-fires steps in a fresh sandbox and decides blocked vs
  inconclusive (`_probe_complete`, `_hits`); PR Guard reuses that logic rather than copying it.
- **Remote sandboxes exist:** `remote.RemoteDocker` gives a throwaway Railway VM as the Docker
  host, destroyed on exit, swept by a ledger if the worker restarts. Production runs with
  `REMOTE_SANDBOX=1`.
- **The worker is a Railway sandbox, not a service.** It is deployed by
  `.github/workflows/deploy-worker.yml`, reads secrets from files in `/root` written by that
  workflow (`/root/.railway_token`, `/root/.sandbox_build_network`), and is on the project's
  private network. It runs one visitor run at a time (`st.active`).
- **Railway project `proofpatch`** (production) has one service today, `frontend`. No
  `.railway/` IaC file and no legacy `railway.json`/`railway.toml`.

## Approaches considered (storage)

| | Trade-off | |
|---|---|---|
| A. JSON files on the worker's disk | Nothing new; lost if the worker VM is rebuilt; only the worker can read it | rejected |
| B. Postgres on Neon | Durable; new external dependency outside the Railway project | rejected |
| **C. Postgres on Railway, declared in Railway IaC** | Durable, same project and private network as the worker, reviewable in source; one new service | **chosen by the user** |
| D. Guard list committed into the judge's repo | Needs write access to their code, which we deliberately didn't request | rejected |

## Design

### Railway (IaC)

- `railway config pull` from the repo root to import the existing project into
  `.railway/railway.ts` (TypeScript, the default). The import must plan as **no change**.
- Add `postgres("guard-db")` to the project's resources. `railway config plan`; the user reviews
  and applies it (agents never `apply` without the user's explicit OK on that plan).
- The frontend does not get `DATABASE_URL` this round (G4 will).
- The worker gets the database's **private** URL (`*.railway.internal`): the deploy workflow
  reads it with the Railway CLI it already uses (`railway variable list --service guard-db`)
  and writes it to `/root/.database_url`, mode 600; `scripts/railway_worker.sh` exports it as
  `DATABASE_URL`. It never passes through GitHub secrets or logs.

### Worker configuration

- New env: `GITHUB_APP_ID`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_APP_PRIVATE_KEY` (PEM text) or
  `GITHUB_APP_PRIVATE_KEY_PATH`, `DATABASE_URL`, `GUARD=1` to turn the feature on.
- On the Railway worker: the private key and webhook secret are GitHub repository **secrets**,
  the App ID a repository **variable**; the deploy workflow writes them to `/root` files (600)
  like the Railway token. Without `GUARD=1` (or with any of these missing) the webhook route
  answers 503 and nothing else changes — local dev and tests keep working with no database.

### Data model (Postgres)

- `installations` — GitHub installation id, account login, created/removed at.
- `repos` — repo full name (lower-cased), installation id, default branch.
- `guarded_exploits` — id, repo, app folder (the folder part of the run's
  `/tree/<branch>/<folder>` source URL, stored as the resolved repository-relative path the
  way `ingest.clone` resolves it: resolve the folder against the repo root, reject a path that
  escapes the root — the same containment check ingest applies — and store the resolved path
  with `/` separators, the empty string for the root. So `app`, `app/`, `app/.` and `./app` all
  store `app`, `app/../api` and `api` both store `api`, and `.` stores the root; the same
  normalization runs before every key lookup. The stored value is a repository-relative path,
  never an absolute path into the source revision: during a check it is resolved against the
  base tree and the head tree separately, with the same containment check on each, so a folder
  that was moved or removed on head is not silently replayed from the source revision's
  directory), source run id, finding id,
  route + method, vuln type, plan
  (`steps`, `marker`, sink kind), variants, active flag, guarded at. Unique on (repo, app
  folder, route + method, sink location) so a second run proving the same flaw updates instead
  of duplicating — the app folder is part of the key because two apps in one repo can each have
  a `POST /login` with a sink in the same relative file, and it is normalized so two URL spellings
  of the same folder cannot become two active guards replaying the same directory.
- `checks` — id, repo, PR number, head sha, base sha, GitHub check-run id, comment id,
  status (`queued`/`running`/`done`), conclusion, per-exploit results (JSON), started/finished,
  error. Unique on (repo, head sha, base sha): one check per commit pair.
- `base_results` — (repo, base sha, exploit id, plan hash) → verdict, so PRs on the same base
  reuse it. The plan hash covers `steps`, `marker` and the saved variants; an upsert that
  replaces an exploit's plan changes the hash and deletes that exploit's cached base results,
  so a verdict produced by the old plan can never be reused (and a plan that now works on the
  same base is not reported as a false regression).
- Schema changes are plain SQL files applied in order at worker start (a `schema_migrations`
  table); no ORM required.

### Flow

1. **Webhook** `POST /github/webhook`: verify `X-Hub-Signature-256` (HMAC-SHA256 with the
   webhook secret, constant-time compare) before parsing; reject otherwise. Handle:
   `installation` / `installation_repositories` (record repos; these arrive without
   subscribing), `pull_request` `opened` / `synchronize` / `reopened` / `closed` (closed drops
   queued checks for that PR), `push` to a base branch (re-queue the open PRs targeting it, see
   Limits), `check_run` `rerequested` (our own check only). Everything else: 204. Respond within
   GitHub's 10 s: record the job and return; the work happens on a background lane.
2. **Guarding:** when a full run finishes with a marker proof on a public GitHub repo, the worker
   looks the repo up in `repos`; if the App is installed there, it upserts the proven exploit
   into `guarded_exploits`; if that changes the plan, the exploit's cached `base_results` are
   deleted in the same transaction. `judged` proofs (no marker) are not guarded. The run page's "Guard
   this exploit" card changes from "not live yet" to the real state: *Guarded on PRs* (App
   installed) or *Install proofpatch-guard to guard this* (link to the App).
3. **Check:** create the check run as `in_progress` immediately (title "Re-firing N exploits").
   On a separate guard lane (one at a time; does not take the visitor run slot, since all
   building happens on remote sandboxes):
   - Get an installation token (App JWT signed RS256 with the private key → installation access
     token). Download the base and head trees as tarballs by the commit SHAs recorded on the
     event (`pull_request.base.sha` and `head.sha`; a tarball by SHA also covers forks). Never
     fetch `refs/pull/N/head`: a newer push can move that ref while an older check is still
     running, and the check would then report on code other than its recorded head SHA. The
     same rule applies to the base tree.
   - Merge head into base locally from the two recorded SHAs (`git merge-tree --write-tree`, no
     working checkout needed) to get the tree a merge would produce. A conflict makes every
     exploit inconclusive with "merge conflict" (neutral); nothing is built. Build the base tree
     and the merged tree — not the head tree — with the same sandbox rules as a normal run
     (base can be skipped when every exploit's base verdict is cached); fire each exploit's
     steps and saved variants at both; classify with the patch step's logic. Each side builds
     the exploit's app folder as resolved in that side's own tree; a folder that is missing on
     a side makes that side inconclusive rather than replaying the source revision's directory.
   - Complete the check with the table above; summary lists each exploit with its verdict,
     route, and base vs merged-tree status line (e.g. `main POST /login ← HTTP 401` /
     `feat/x POST /login ← HTTP 200 · marker in body`), plus a replay link to the source run.
   - Post or update one PR comment only when the conclusion is failure, or when it changes from
     failure to something else. Nothing on a quiet green PR.
4. **No guarded exploits on the repo:** neutral check, "No guarded exploits yet — run proofpatch
   on this repo" with a link to the site. No sandbox is created.
5. **Limits:** `GUARD_CHECKS_PER_HOUR` per installation (default 6) and `GUARD_CHECKS_PER_DAY`
   in total (default 40), plus `RUN_TIMEOUT_S` per check. Over a limit: neutral check saying so.
   A newer push to the same PR cancels a queued (not running) check for the older head.
   A `push` to a base branch (default branch or any PR base) re-queues the open PRs targeting
   it at the new base SHA: a check row is created for (head sha, new base sha), and when it
   finishes its conclusion supersedes the older check run on the same head SHA (the previous
   check run for that head is updated to the refreshed conclusion, so a stale neutral from
   before the base fix no longer stands). PRs whose base did not change are not re-checked.
   Values surface in `/health` under `limits`, set by repository variables like the existing caps.
6. **Crash safety:** on worker start, any `checks` row left `running`/`queued` is completed as
   neutral ("the worker restarted; press Re-run"), and the remote sandbox ledger sweep already
   destroys leftover VMs.

### Demo repo and judge docs

- A small public repo under Khalide-Technologies holding the vulnerable Express app
  (`targets/vuln-express`) at its root, plus a README: install the App, run it on the site,
  open the fix PR, revert it, and how to make `proofpatch / re-fire` a required check.
  Creating it is an outward action: done only with the user's OK.

### Docs and tracking

- README (PR Guard section), `docs/DEPLOY.md` (secrets, database, IaC), `docs/PARITY.md`
  (G1 partial → have for install + webhooks, G2, P3), `BUILD_LOG.md`. The landing keeps PR Guard
  labelled "proposed, not live" until the done-when passes on a real fork.

## Testing

- Offline unit tests (no network, no Docker): signature verification (valid, wrong, missing),
  event routing, verdict table and conclusion, guarding rules (marker vs judged, App installed
  vs not, dedupe), limits, crash recovery, comment create/update rules. GitHub API calls go
  through one small client that tests replace with a fake.
- Database tests run against a throwaway Postgres when `TEST_DATABASE_URL` is set and skip
  otherwise, so `uv run pytest` stays offline by default.
- End to end once, manually, on a fork of the demo repo: steps 1–5 of the judge's path.

## Left to the builder

- Module layout (suggested: `github_app.py` for JWT/tokens/API, `guard.py` for the lane and
  verdicts, `db.py` + `migrations/`), the Postgres driver (`psycopg` 3 suggested), JWT library
  (`PyJWT[crypto]` suggested), exact check and comment wording within the rules above.
- How to share the re-fire/classify code with `patch.py` without changing patch behaviour.

## Calls made without asking (check these)

- Exploits are guarded automatically once the App is installed; the button only reflects state.
- `judged` proofs are not guarded (nothing to re-fire against).
- Guard checks run on their own lane, one at a time, alongside visitor runs.
- Comment only on failure (and when a failure clears), never on quiet green PRs.
- Default limits: 6 checks/hour per installation, 40/day total.
- Secrets reach the worker as GitHub secrets → `/root` files; the DB URL is read from Railway by
  the deploy workflow, never stored in GitHub.
