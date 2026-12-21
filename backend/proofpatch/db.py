"""PR Guard's Postgres store (Railway Postgres; DATABASE_URL).

Plain SQL over psycopg 3, one short connection per call: traffic is a few webhooks a minute, so
a pool buys nothing. Schema changes are the numbered files in migrations/, applied in order at
worker start and recorded in schema_migrations.
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

MIGRATIONS = Path(__file__).with_name("migrations")
JSON_COLS = {"plan", "variants", "results", "result"}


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
    def guard_exploit(self, repo: str, app_folder: str, run_id: str, finding_id: str, route: str,
                      method: str, vuln_type: str, sink_kind: str, plan: dict, variants: list[dict]) -> None:
        self._run(
            "INSERT INTO guarded_exploits (repo, app_folder, source_run_id, finding_id, route, method, "
            "vuln_type, sink_kind, plan, variants) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (repo, finding_id) DO UPDATE SET app_folder = EXCLUDED.app_folder, "
            "source_run_id = EXCLUDED.source_run_id, route = EXCLUDED.route, method = EXCLUDED.method, "
            "vuln_type = EXCLUDED.vuln_type, sink_kind = EXCLUDED.sink_kind, plan = EXCLUDED.plan, "
            "variants = EXCLUDED.variants, active = true, guarded_at = now()",
            (repo.lower(), app_folder, run_id, finding_id, route, method, vuln_type, sink_kind,
             json.dumps(plan, default=_json_default), json.dumps(variants, default=_json_default)))

    def guarded(self, repo: str) -> list[dict]:
        return self._all("SELECT * FROM guarded_exploits WHERE repo = %s AND active ORDER BY id", (repo.lower(),))

    # checks --------------------------------------------------------------------------------
    def enqueue_check(self, repo: str, pr_number: int, head_sha: str, base_sha: str,
                      base_ref: str = "", head_ref: str = "", requeue: bool = False) -> tuple[dict, bool]:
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
                    "INSERT INTO checks (repo, pr_number, head_sha, base_sha, base_ref, head_ref) "
                    "VALUES (%s,%s,%s,%s,%s,%s) RETURNING *",
                    (repo, pr_number, head_sha, base_sha, base_ref, head_ref)).fetchone())
                return row, True
            if requeue and row["status"] in ("done", "cancelled"):
                row = self._out(c.execute(
                    "UPDATE checks SET status = 'queued', conclusion = NULL, title = NULL, summary = NULL, "
                    "results = NULL, error = NULL, queued_at = now(), started_at = NULL, finished_at = NULL "
                    "WHERE id = %s RETURNING *", (row["id"],)).fetchone())
                return row, True
            return row, False

    def cancel_queued(self, repo: str, pr_number: int, except_head: str) -> list[dict]:
        """A newer push to the PR: queued checks for older heads are cancelled (running ones finish)."""
        return self._all(
            "UPDATE checks SET status = 'cancelled', conclusion = 'cancelled', finished_at = now() "
            "WHERE repo = %s AND pr_number = %s AND head_sha <> %s AND status = 'queued' RETURNING *",
            (repo.lower(), pr_number, except_head))

    def next_queued(self) -> dict | None:
        return self._one("SELECT * FROM checks WHERE status = 'queued' ORDER BY queued_at, id LIMIT 1")

    def claim(self, check_id: int) -> dict | None:
        return self._one("UPDATE checks SET status = 'running', started_at = now() WHERE id = %s "
                         "AND status = 'queued' RETURNING *", (check_id,))

    def finish(self, check_id: int, conclusion: str, title: str, summary: str, results: list | None = None,
               error: str | None = None) -> dict | None:
        return self._one(
            "UPDATE checks SET status = 'done', conclusion = %s, title = %s, summary = %s, results = %s, "
            "error = %s, finished_at = now() WHERE id = %s RETURNING *",
            (conclusion, title, summary, json.dumps(results, default=_json_default) if results is not None else None,
             error, check_id))

    def set_check_run(self, check_id: int, check_run_id: int) -> None:
        self._run("UPDATE checks SET check_run_id = %s WHERE id = %s", (check_run_id, check_id))

    def set_comment(self, check_id: int, comment_id: int) -> None:
        self._run("UPDATE checks SET comment_id = %s WHERE id = %s", (comment_id, check_id))

    def latest_comment(self, repo: str, pr_number: int) -> int | None:
        """The PR Guard comment on this PR, so a later push updates it instead of posting another."""
        r = self._one("SELECT comment_id FROM checks WHERE repo = %s AND pr_number = %s "
                      "AND comment_id IS NOT NULL ORDER BY id DESC LIMIT 1", (repo.lower(), pr_number))
        return r["comment_id"] if r else None

    def interrupted(self) -> list[dict]:
        """Checks a previous worker process left running. Queued ones are simply picked up by the lane."""
        return self._all("SELECT * FROM checks WHERE status = 'running' ORDER BY id")

    def checks_since(self, since: datetime, installation_id: int | None = None) -> int:
        sql = "SELECT count(*) AS n FROM checks c JOIN repos r ON r.repo = c.repo "
        args: list = [since]
        if installation_id is not None:
            sql += "WHERE c.queued_at >= %s AND r.installation_id = %s"
            args.append(installation_id)
        else:
            sql += "WHERE c.queued_at >= %s"
        return int(self._one(sql, args)["n"])

    # base results --------------------------------------------------------------------------
    def base_result(self, repo: str, base_sha: str, exploit_id: int) -> dict | None:
        r = self._one("SELECT result FROM base_results WHERE repo = %s AND base_sha = %s AND exploit_id = %s",
                      (repo.lower(), base_sha, exploit_id))
        return r["result"] if r else None

    def save_base_result(self, repo: str, base_sha: str, exploit_id: int, result: dict) -> None:
        self._run("INSERT INTO base_results (repo, base_sha, exploit_id, result) VALUES (%s,%s,%s,%s) "
                  "ON CONFLICT (repo, base_sha, exploit_id) DO UPDATE SET result = EXCLUDED.result, "
                  "checked_at = now()",
                  (repo.lower(), base_sha, exploit_id, json.dumps(result, default=_json_default)))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
