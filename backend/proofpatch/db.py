"""PR Guard's Postgres store (Railway Postgres; DATABASE_URL).

Plain SQL over psycopg 3, one short connection per call: traffic is a few webhooks a minute, so
a pool buys nothing. Schema changes are the numbered files in migrations/, applied in order at
worker start and recorded in schema_migrations.
"""
import hashlib
import json
import os
import posixpath
from datetime import datetime, timedelta, timezone
from pathlib import Path

MIGRATIONS = Path(__file__).with_name("migrations")
JSON_COLS = {"plan", "variants", "results", "result"}


def normalize_app_folder(folder: str | None) -> str | None:
    """A repository-relative app folder as `ingest.clone` resolves it: `app`, `app/`, `app/.` and
    `./app` are all `app`; `app/../api` and `api` are both `api`; `.` or empty is the root ("").
    A path that escapes the repository root returns None (rejected)."""
    raw = (folder or "").replace("\\", "/").strip("/")
    if not raw:
        return ""
    norm = posixpath.normpath(raw)
    if norm in (".", ""):
        return ""
    if norm == ".." or norm.startswith("../") or norm.startswith("/"):
        return None
    return norm


def dsn() -> str | None:
    return os.environ.get("DATABASE_URL") or None


def _json_default(v):
    if isinstance(v, datetime):
        return v.isoformat()
    raise TypeError(f"not JSON serialisable: {type(v).__name__}")


class Store:
    def __init__(self, url: str | None = None):
        self.url = url or dsn()
        if not self.url:
            raise RuntimeError("DATABASE_URL is not set")

    # plumbing --------------------------------------------------------------------------------
    def _conn(self):
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(self.url, row_factory=dict_row, connect_timeout=10)

    @staticmethod
    def _out(row):
        if row is None:
            return None
        return {k: (json.loads(v) if k in JSON_COLS and isinstance(v, str) else v) for k, v in row.items()}

    def _one(self, sql: str, args=()):
        with self._conn() as c:
            return self._out(c.execute(sql, args).fetchone())

    def _all(self, sql: str, args=()):
        with self._conn() as c:
            return [self._out(r) for r in c.execute(sql, args).fetchall()]

    def _run(self, sql: str, args=()):
        with self._conn() as c:
            c.execute(sql, args)

    def migrate(self) -> list[str]:
        """Apply migrations not yet recorded. Returns the names applied this call."""
        applied: list[str] = []
        with self._conn() as c:
            c.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, "
                      "applied_at timestamptz NOT NULL DEFAULT now())")
            done = {r["name"] for r in c.execute("SELECT name FROM schema_migrations").fetchall()}
            for f in sorted(MIGRATIONS.glob("*.sql")):
                if f.name in done:
                    continue
                c.execute(f.read_text())
                c.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (f.name,))
                applied.append(f.name)
        return applied

    # installations and repos -------------------------------------------------------------
    def ensure_installation(self, installation_id: int, login: str, account_type: str = "") -> None:
        self._run("INSERT INTO installations (installation_id, account_login, account_type) "
                  "VALUES (%s, %s, %s) ON CONFLICT (installation_id) DO UPDATE SET "
                  "account_login = EXCLUDED.account_login, account_type = EXCLUDED.account_type, "
                  "removed_at = NULL", (installation_id, login, account_type))

    def remove_installation(self, installation_id: int) -> None:
        with self._conn() as c:
            c.execute("UPDATE installations SET removed_at = now() WHERE installation_id = %s", (installation_id,))
            c.execute("UPDATE repos SET removed_at = now() WHERE installation_id = %s", (installation_id,))

    def add_repos(self, installation_id: int, names: list[str]) -> None:
        for name in names:
            self._run("INSERT INTO repos (repo, installation_id) VALUES (%s, %s) ON CONFLICT (repo) "
                      "DO UPDATE SET installation_id = EXCLUDED.installation_id, removed_at = NULL",
                      (name.lower(), installation_id))

    def remove_repos(self, names: list[str]) -> None:
        for name in names:
            self._run("UPDATE repos SET removed_at = now() WHERE repo = %s", (name.lower(),))

    def repo(self, name: str) -> dict | None:
        """The active install for a repo, or None when the App is not installed there."""
        return self._one("SELECT r.*, i.account_login FROM repos r JOIN installations i USING (installation_id) "
                         "WHERE r.repo = %s AND r.removed_at IS NULL AND i.removed_at IS NULL", (name.lower(),))

    # guarded exploits ----------------------------------------------------------------------
    @staticmethod
    def plan_hash(plan: dict, variants: list[dict]) -> str:
        """Hash of what is replayed: steps, marker, the saved variants and the stack they run on. A
        changed plan gets a new hash, and the old plan's cached base results are deleted. Plans saved
        before the stack was recorded keep the hash they were stored with."""
        what = {"steps": plan.get("steps"), "marker": plan.get("marker"), "variants": variants}
        if plan.get("lang"):
            what["lang"] = plan["lang"]
        blob = json.dumps(what, sort_keys=True, default=_json_default)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]

    def guard_exploit(self, repo: str, app_folder: str, run_id: str, finding_id: str, route: str,
                      method: str, vuln_type: str, sink_kind: str, plan: dict, variants: list[dict]) -> None:
        norm = normalize_app_folder(app_folder)
        if norm is None:
            raise ValueError(f"app folder escapes the repository: {app_folder!r}")
        app_folder = norm
        gen = self.plan_hash(plan, variants)
        with self._conn() as c:
            row = self._out(c.execute(
                "INSERT INTO guarded_exploits (repo, app_folder, source_run_id, finding_id, route, method, "
                "vuln_type, sink_kind, plan, variants, generation) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (repo, app_folder, finding_id) DO UPDATE SET "
                "source_run_id = EXCLUDED.source_run_id, route = EXCLUDED.route, method = EXCLUDED.method, "
                "vuln_type = EXCLUDED.vuln_type, sink_kind = EXCLUDED.sink_kind, plan = EXCLUDED.plan, "
                "variants = EXCLUDED.variants, generation = EXCLUDED.generation, active = true, "
                "guarded_at = now() RETURNING id, generation",
                (repo.lower(), app_folder, run_id, finding_id, route, method, vuln_type, sink_kind,
                 json.dumps(plan, default=_json_default), json.dumps(variants, default=_json_default), gen)).fetchone())
            # cached base results were produced by the plan that was just replaced: delete them
            c.execute("DELETE FROM base_results WHERE exploit_id = %s AND generation <> %s", (row["id"], gen))

    def guarded(self, repo: str) -> list[dict]:
        return self._all("SELECT * FROM guarded_exploits WHERE repo = %s AND active ORDER BY id", (repo.lower(),))

    # checks --------------------------------------------------------------------------------
    def enqueue_check(self, repo: str, pr_number: int, head_sha: str, base_sha: str,
                      base_ref: str = "", head_ref: str = "", requeue: bool = False,
                      head_repo: str = "") -> tuple[dict, bool]:
        """Insert a queued check, or return the existing one for this commit pair. With `requeue`
        (a Re-run click) a finished or cancelled check goes back to queued; a queued or running
        one is left alone. Returns (row, newly_queued)."""
        repo = repo.lower()
        with self._conn() as c:
            row = self._out(c.execute(
                "SELECT * FROM checks WHERE repo = %s AND head_sha = %s AND base_sha = %s",
                (repo, head_sha, base_sha)).fetchone())
            if row is None:
                row = self._out(c.execute(
                    "INSERT INTO checks (repo, pr_number, head_sha, base_sha, base_ref, head_ref, head_repo) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *",
                    (repo, pr_number, head_sha, base_sha, base_ref, head_ref, head_repo)).fetchone())
                return row, True
            if requeue and row["status"] in ("done", "cancelled"):
                # atomic: of two concurrent rerequests only one moves the row back to preparing
                won = self._out(c.execute(
                    "UPDATE checks SET status = 'preparing', conclusion = NULL, title = NULL, summary = NULL, "
                    "results = NULL, error = NULL, published = false, queued_at = now(), started_at = NULL, "
                    "finished_at = NULL WHERE id = %s AND status IN ('done', 'cancelled') RETURNING *",
                    (row["id"],)).fetchone())
                if won is not None:
                    return won, True
                # lost the race: hand back the row as it is now
                row = self._out(c.execute("SELECT * FROM checks WHERE id = %s", (row["id"],)).fetchone())
                return row, False
            return row, False

    def mark_queued(self, check_id: int) -> bool:
        """Make a prepared check claimable, once its GitHub check run id is saved."""
        row = self._one("UPDATE checks SET status = 'queued' WHERE id = %s AND status = 'preparing' RETURNING id",
                        (check_id,))
        return row is not None

    def cancel_queued(self, repo: str, pr_number: int, except_head: str | None) -> list[dict]:
        """Queued checks for this PR are cancelled (running ones finish): those for other heads on a
        new push, or all of them when `except_head` is None (the PR was closed)."""
        sql = ("UPDATE checks SET status = 'cancelled', conclusion = 'cancelled', finished_at = now() "
               "WHERE repo = %s AND pr_number = %s AND status = 'queued'")
        args: list = [repo.lower(), pr_number]
        if except_head is not None:
            sql += " AND head_sha <> %s"
            args.append(except_head)
        return self._all(sql + " RETURNING *", args)

    def next_queued(self) -> dict | None:
        return self._one("SELECT * FROM checks WHERE status = 'queued' ORDER BY queued_at, id LIMIT 1")

    def claim(self, check_id: int) -> dict | None:
        return self._one("UPDATE checks SET status = 'running', started_at = now() WHERE id = %s "
                         "AND status = 'queued' RETURNING *", (check_id,))

    def finish(self, check_id: int, conclusion: str, title: str, summary: str, results: list | None = None,
               error: str | None = None) -> dict | None:
        """Complete a check. A check already done is left alone (None): a late error never replaces a result."""
        return self._one(
            "UPDATE checks SET status = 'done', conclusion = %s, title = %s, summary = %s, results = %s, "
            "error = %s, published = false, finished_at = now() WHERE id = %s AND status <> 'done' RETURNING *",
            (conclusion, title, summary, json.dumps(results, default=_json_default) if results is not None else None,
             error, check_id))

    def set_check_run(self, check_id: int, check_run_id: int) -> None:
        self._run("UPDATE checks SET check_run_id = %s WHERE id = %s", (check_run_id, check_id))

    def mark_published(self, check_id: int, check_run_id: int, conclusion: str) -> bool:
        """The conclusion has reached GitHub's check run. Only the attempt it was sent for is
        acknowledged: a rerequest reuses the row with a new check run, and an older publication
        must not mark the newer attempt as published."""
        row = self._one(
            "UPDATE checks SET published = true WHERE id = %s AND status = 'done' "
            "AND check_run_id IS NOT DISTINCT FROM %s AND conclusion IS NOT DISTINCT FROM %s RETURNING id",
            (check_id, check_run_id, conclusion))
        return row is not None

    def other_checks_for_head(self, repo: str, head_sha: str, except_id: int, pr_number: int,
                              base_ref: str) -> list[dict]:
        """Finished checks for the same head commit on the same PR and base branch, on an older base
        commit and queued before this one (refreshed when the base moves). Only a check newer than
        those it replaces supersedes them: an older-base check finishing late never touches a newer one."""
        return self._all(
            "SELECT * FROM checks WHERE repo = %s AND head_sha = %s AND id < %s AND status = 'done' "
            "AND check_run_id IS NOT NULL AND pr_number = %s AND base_ref = %s AND base_sha <> "
            "(SELECT base_sha FROM checks WHERE id = %s) ORDER BY id",
            (repo.lower(), head_sha, except_id, pr_number, base_ref, except_id))

    def supersede_check(self, check_id: int, check_run_id: int, conclusion: str, title: str, summary: str) -> dict | None:
        """Persist a superseding result on the older attempt that was selected, before it is
        published, so a pending publication retry publishes the refreshed conclusion. Only that
        attempt is touched: if a rerequest has replaced it (new check run id) or it is no longer
        done, nothing changes and None is returned."""
        return self._one("UPDATE checks SET conclusion = %s, title = %s, summary = %s, published = false "
                         "WHERE id = %s AND check_run_id = %s AND status = 'done' RETURNING *",
                         (conclusion, title, summary, check_id, check_run_id))

    def pending_publication(self) -> list[dict]:
        """Finished checks whose conclusion did not reach GitHub yet (a failed PATCH), to retry."""
        return self._all("SELECT * FROM checks WHERE status = 'done' AND check_run_id IS NOT NULL "
                         "AND NOT published ORDER BY id")

    def set_comment(self, check_id: int, comment_id: int) -> None:
        self._run("UPDATE checks SET comment_id = %s WHERE id = %s", (comment_id, check_id))

    def latest_comment(self, repo: str, pr_number: int) -> int | None:
        """The PR Guard comment on this PR, so a later push updates it instead of posting another."""
        r = self._one("SELECT comment_id FROM checks WHERE repo = %s AND pr_number = %s "
                      "AND comment_id IS NOT NULL ORDER BY id DESC LIMIT 1", (repo.lower(), pr_number))
        return r["comment_id"] if r else None

    def interrupted(self) -> list[dict]:
        """Checks a previous worker process left mid-preparation or running. Queued ones are simply
        picked up by the lane."""
        return self._all("SELECT * FROM checks WHERE status IN ('preparing', 'running') ORDER BY id")

    def record_execution(self, repo: str, installation_id: int) -> None:
        """One admitted check run (a rerun counts too), for the hourly and daily limits."""
        self._run("INSERT INTO executions (repo, installation_id) VALUES (%s, %s)", (repo.lower(), installation_id))

    def reserve_execution(self, repo: str, installation_id: int, hour_limit: int, day_limit: int) -> str | None:
        """Check both limits and record the execution in one transaction, serialized by an advisory
        lock so concurrent webhooks cannot both take the last slot. Returns why not, or None when
        the execution is reserved."""
        now = utcnow()
        with self._conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext('proofpatch.guard.executions'))")
            hour = int(c.execute("SELECT count(*) AS n FROM executions WHERE installation_id = %s AND at >= %s",
                                 (installation_id, now - timedelta(hours=1))).fetchone()["n"])
            day = int(c.execute("SELECT count(*) AS n FROM executions WHERE at >= %s",
                                (now - timedelta(days=1),)).fetchone()["n"])
            if hour >= hour_limit:
                return (f"This installation has reached its limit of {hour_limit} PR Guard checks an hour; "
                        "try again later.")
            if day >= day_limit:
                return f"PR Guard has reached its daily limit of {day_limit} checks; try again tomorrow."
            c.execute("INSERT INTO executions (repo, installation_id) VALUES (%s, %s)", (repo.lower(), installation_id))
        return None

    def checks_since(self, since: datetime, installation_id: int | None = None) -> int:
        sql = "SELECT count(*) AS n FROM executions WHERE at >= %s"
        args: list = [since]
        if installation_id is not None:
            sql += " AND installation_id = %s"
            args.append(installation_id)
        return int(self._one(sql, args)["n"])

    # pull requests (for base-branch pushes and closed PRs) ---------------------------------
    def upsert_pr(self, repo: str, number: int, head_sha: str, head_ref: str = "", base_ref: str = "",
                  is_open: bool = True, head_repo: str = "") -> None:
        self._run("INSERT INTO pull_requests (repo, number, head_sha, head_ref, base_ref, head_repo, is_open) "
                  "VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (repo, number) DO UPDATE SET "
                  "head_sha = EXCLUDED.head_sha, head_ref = EXCLUDED.head_ref, base_ref = EXCLUDED.base_ref, "
                  "head_repo = EXCLUDED.head_repo, is_open = EXCLUDED.is_open, updated_at = now()",
                  (repo.lower(), number, head_sha, head_ref, base_ref, head_repo, is_open))

    def close_pr(self, repo: str, number: int) -> None:
        self._run("UPDATE pull_requests SET is_open = false, updated_at = now() WHERE repo = %s AND number = %s",
                  (repo.lower(), number))

    def pr(self, repo: str, number: int) -> dict | None:
        return self._one("SELECT * FROM pull_requests WHERE repo = %s AND number = %s", (repo.lower(), number))

    def open_prs_for_base(self, repo: str, base_ref: str) -> list[dict]:
        """Open pull requests whose base branch is `base_ref` (a push to it re-checks them)."""
        return self._all("SELECT * FROM pull_requests WHERE repo = %s AND base_ref = %s AND is_open ORDER BY number",
                         (repo.lower(), base_ref))

    # base results --------------------------------------------------------------------------
    def base_result(self, repo: str, base_sha: str, exploit_id: int, generation: str) -> dict | None:
        """The cached base result, only when it was computed for the exploit's current generation."""
        r = self._one("SELECT result FROM base_results WHERE repo = %s AND base_sha = %s AND exploit_id = %s "
                      "AND generation = %s", (repo.lower(), base_sha, exploit_id, generation))
        return r["result"] if r else None

    def save_base_result(self, repo: str, base_sha: str, exploit_id: int, generation: str, result: dict) -> None:
        """Save a base result only if the exploit is still in that generation. The EXISTS guard
        rejects a stale runner (the exploit has moved on), and the current generation replaces an
        obsolete cache entry."""
        self._run(
            "INSERT INTO base_results (repo, base_sha, exploit_id, result, generation) "
            "SELECT %s, %s, %s, %s, %s WHERE EXISTS (SELECT 1 FROM guarded_exploits WHERE id = %s AND generation = %s) "
            "ON CONFLICT (repo, base_sha, exploit_id) DO UPDATE SET result = EXCLUDED.result, "
            "generation = EXCLUDED.generation, checked_at = now()",
            (repo.lower(), base_sha, exploit_id, json.dumps(result, default=_json_default), generation,
             exploit_id, generation))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
