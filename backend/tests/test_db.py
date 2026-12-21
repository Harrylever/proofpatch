"""The Postgres store against a real database: set TEST_DATABASE_URL to a throwaway Postgres to run
these; without it they are skipped, so `uv run pytest` stays offline."""
import os
import uuid
from datetime import timedelta

import pytest

from proofpatch import db

URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL is not set (database tests are opt-in)")


@pytest.fixture()
def store():
    s = db.Store(URL)
    s.migrate()
    yield s
    with s._conn() as c:  # noqa: SLF001 — leave the database as it was found
        for t in ("base_results", "checks", "guarded_exploits", "repos", "installations"):
            c.execute(f"DELETE FROM {t} WHERE true")


def test_migrate_is_idempotent(store):
    assert store.migrate() == []


def test_installations_and_repos(store):
    store.ensure_installation(7, "acme", "Organization")
    store.add_repos(7, ["Acme/Demo"])
    assert store.repo("acme/demo")["installation_id"] == 7
    store.remove_repos(["acme/demo"])
    assert store.repo("acme/demo") is None
    store.add_repos(7, ["acme/demo"])
    store.remove_installation(7)
    assert store.repo("acme/demo") is None


def test_guarded_exploits_upsert(store):
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    plan = {"steps": [{"method": "POST", "path": "/login"}], "marker": "admin"}
    store.guard_exploit("acme/demo", "app", "r1", "f1", "/login", "POST", "SQL Injection", "sql", plan, [{"name": "v"}])
    store.guard_exploit("acme/demo", "", "r2", "f1", "/login", "POST", "SQL Injection", "sql", plan, [])
    rows = store.guarded("acme/demo")
    assert len(rows) == 1 and rows[0]["source_run_id"] == "r2" and rows[0]["app_folder"] == ""
    assert rows[0]["plan"] == plan and rows[0]["variants"] == []


def test_checks_queue_cancel_and_finish(store):
    a, new_a = store.enqueue_check("acme/demo", 12, "aaa", "bbb", "main", "feat")
    assert new_a and a["status"] == "queued"
    _, new_again = store.enqueue_check("acme/demo", 12, "aaa", "bbb")
    assert new_again is False
    c, _ = store.enqueue_check("acme/demo", 12, "ccc", "bbb")
    assert [r["id"] for r in store.cancel_queued("acme/demo", 12, "ccc")] == [a["id"]]
    assert store.next_queued()["id"] == c["id"]
    assert store.claim(c["id"])["status"] == "running"
    assert store.claim(c["id"]) is None
    done = store.finish(c["id"], "failure", "t", "s", results=[{"verdict": "came_back"}], error=None)
    assert done["conclusion"] == "failure" and done["results"] == [{"verdict": "came_back"}]
    again, queued = store.enqueue_check("acme/demo", 12, "ccc", "bbb", requeue=True)
    assert queued and again["status"] == "queued" and again["results"] is None


def test_comment_follows_the_pr_and_counts_and_base_results(store):
    c, _ = store.enqueue_check("acme/demo", 12, "aaa", "bbb")
    store.set_check_run(c["id"], 99)
    store.set_comment(c["id"], 55)
    assert store.latest_comment("acme/demo", 12) == 55
    store.claim(c["id"])
    assert [r["id"] for r in store.interrupted()] == [c["id"]]
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    store.guard_exploit("acme/demo", "", "r1", "f1", "/login", "POST", "SQL Injection", "sql", {"steps": [], "marker": "m"}, [])
    eid = store.guarded("acme/demo")[0]["id"]
    store.save_base_result("acme/demo", "bbb", eid, {"works": False})
    assert store.base_result("acme/demo", "bbb", eid) == {"works": False}
    now = db.utcnow()
    assert store.checks_since(now - timedelta(hours=1)) >= 1
    assert store.checks_since(now - timedelta(days=1), installation_id=7) == 1
