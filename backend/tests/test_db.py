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
        for t in ("executions", "base_results", "checks", "guarded_exploits", "repos", "installations"):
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


def test_guarded_exploits_upsert_per_app_folder(store):
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    plan = {"steps": [{"method": "POST", "path": "/login"}], "marker": "admin"}
    store.guard_exploit("acme/demo", "app", "r1", "f1", "/login", "POST", "SQL Injection", "sql", plan, [{"name": "v"}])
    store.guard_exploit("acme/demo", "app", "r2", "f1", "/login", "POST", "SQL Injection", "sql", plan, [])
    rows = store.guarded("acme/demo")
    assert len(rows) == 1 and rows[0]["source_run_id"] == "r2"
    assert rows[0]["plan"] == plan and rows[0]["variants"] == []
    # the same finding id in another app folder is a different guard
    store.guard_exploit("acme/demo", "apps/b", "r3", "f1", "/login", "POST", "SQL Injection", "sql", plan, [])
    assert sorted(r["app_folder"] for r in store.guarded("acme/demo")) == ["app", "apps/b"]


def test_generation_changes_with_the_replay_inputs(store):
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    plan = {"steps": [{"method": "POST", "path": "/login"}], "marker": "admin"}
    store.guard_exploit("acme/demo", "", "r1", "f1", "/login", "POST", "SQL", "sql", plan, [])
    e = store.guarded("acme/demo")[0]
    store.save_base_result("acme/demo", "bbb", e["id"], e["generation"], {"works": False})
    assert store.base_result("acme/demo", "bbb", e["id"], e["generation"]) == {"works": False}
    assert store.base_result("acme/demo", "bbb", e["id"], "other-generation") is None
    # a new run changes the saved payload: the old generation's cached base result is no longer served
    plan2 = {"steps": [{"method": "POST", "path": "/login"}], "marker": "root"}
    store.guard_exploit("acme/demo", "", "r2", "f1", "/login", "POST", "SQL", "sql", plan2, [])
    e2 = store.guarded("acme/demo")[0]
    assert e2["generation"] != e["generation"]
    assert store.base_result("acme/demo", "bbb", e2["id"], e2["generation"]) is None
    # an in-flight check from the old generation cannot save over the new one
    store.save_base_result("acme/demo", "bbb", e["id"], e["generation"], {"works": True})
    assert store.base_result("acme/demo", "bbb", e["id"], e2["generation"]) is None
    # the current generation replaces the obsolete entry and is then served from cache
    store.save_base_result("acme/demo", "bbb", e2["id"], e2["generation"], {"works": False})
    assert store.base_result("acme/demo", "bbb", e2["id"], e2["generation"]) == {"works": False}


def test_checks_queue_cancel_and_finish(store):
    a, new_a = store.enqueue_check("acme/demo", 12, "aaa", "bbb", "main", "feat")
    assert new_a and a["status"] == "preparing" and store.next_queued() is None  # not claimable yet
    assert store.mark_queued(a["id"]) is True and store.mark_queued(a["id"]) is False
    _, new_again = store.enqueue_check("acme/demo", 12, "aaa", "bbb")
    assert new_again is False
    c, _ = store.enqueue_check("acme/demo", 12, "ccc", "bbb")
    store.mark_queued(c["id"])
    assert [r["id"] for r in store.cancel_queued("acme/demo", 12, "ccc")] == [a["id"]]
    assert store.next_queued()["id"] == c["id"]
    assert store.claim(c["id"])["status"] == "running"
    assert store.claim(c["id"]) is None
    done = store.finish(c["id"], "failure", "t", "s", results=[{"verdict": "came_back"}], error=None)
    assert done["conclusion"] == "failure" and done["results"] == [{"verdict": "came_back"}]
    assert store.finish(c["id"], "neutral", "late", "late") is None  # a done check is never overwritten
    again, queued = store.enqueue_check("acme/demo", 12, "ccc", "bbb", requeue=True)
    assert queued and again["status"] == "preparing" and again["results"] is None
    again2, queued2 = store.enqueue_check("acme/demo", 12, "ccc", "bbb", requeue=True)
    assert queued2 is False  # already being prepared: one rerequest wins


def test_comment_follows_the_pr_and_counts_and_base_results(store):
    c, _ = store.enqueue_check("acme/demo", 12, "aaa", "bbb")
    store.set_check_run(c["id"], 99)
    store.set_comment(c["id"], 55)
    assert store.latest_comment("acme/demo", 12) == 55
    assert [r["id"] for r in store.interrupted()] == [c["id"]]  # preparing is recovered too
    store.mark_queued(c["id"])
    store.claim(c["id"])
    assert [r["id"] for r in store.interrupted()] == [c["id"]]
    now = db.utcnow()
    store.record_execution("acme/demo", 7)
    store.record_execution("acme/demo", 7)  # a rerun counts too
    store.record_execution("acme/demo", 8)
    assert store.checks_since(now - timedelta(hours=1)) == 3
    assert store.checks_since(now - timedelta(days=1), installation_id=7) == 2


def test_reserve_execution_is_exact_and_counts_both_scopes(store):
    store.record_execution("acme/demo", 7)
    assert store.reserve_execution("acme/demo", 7, 2, 10) is None  # 2nd of 2 in the hour
    assert "an hour" in store.reserve_execution("acme/demo", 7, 2, 10)
    assert store.reserve_execution("acme/demo", 8, 2, 10) is None  # hourly is per installation: 1st for 8
    assert store.reserve_execution("acme/demo", 8, 2, 10) is None  # 2nd for 8
    assert "an hour" in store.reserve_execution("acme/demo", 8, 2, 10)  # 3rd refused
    assert store.checks_since(db.utcnow() - timedelta(hours=1)) == 4  # refused reservations are not recorded
    assert "daily limit" in store.reserve_execution("acme/demo", 9, 10, 3)  # daily is across all installations


def test_publication_tracking(store):
    c, _ = store.enqueue_check("acme/demo", 12, "aaa", "bbb")
    store.set_check_run(c["id"], 99)
    store.mark_queued(c["id"])
    store.claim(c["id"])
    store.finish(c["id"], "failure", "t", "s")
    assert [r["id"] for r in store.pending_publication()] == [c["id"]]
    assert store.mark_published(c["id"], 98, "failure") is False  # another attempt's check run
    assert store.mark_published(c["id"], 99, "neutral") is False  # another verdict
    assert store.pending_publication() != []
    assert store.mark_published(c["id"], 99, "failure") is True
    assert store.pending_publication() == []


def test_app_folder_is_normalized_and_escapes_are_rejected(store):
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    plan = {"steps": [{"method": "POST", "path": "/login"}], "marker": "admin"}
    store.guard_exploit("acme/demo", "./app/", "r1", "f1", "/login", "POST", "SQL", "sql", plan, [])
    store.guard_exploit("acme/demo", "app", "r2", "f1", "/login", "POST", "SQL", "sql", plan, [])
    assert [r["app_folder"] for r in store.guarded("acme/demo")] == ["app"]  # one guard, not two
    with pytest.raises(ValueError):
        store.guard_exploit("acme/demo", "../outside", "r3", "f2", "/x", "GET", "SQL", "sql", plan, [])


def test_a_changed_plan_deletes_its_cached_base_results(store):
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    plan = {"steps": [{"method": "POST", "path": "/login"}], "marker": "admin"}
    store.guard_exploit("acme/demo", "", "r1", "f1", "/login", "POST", "SQL", "sql", plan, [])
    e = store.guarded("acme/demo")[0]
    store.save_base_result("acme/demo", "bbb", e["id"], e["generation"], {"works": False})
    store.guard_exploit("acme/demo", "", "r2", "f1", "/login", "POST", "SQL", "sql", {**plan, "marker": "root"}, [])
    with store._conn() as c:  # noqa: SLF001
        assert c.execute("SELECT count(*) AS n FROM base_results WHERE exploit_id = %s", (e["id"],)).fetchone()["n"] == 0


def test_pull_requests_and_same_head_checks(store):
    store.upsert_pr("acme/demo", 12, "aaa", "feat/x", "main", head_repo="fork/demo")
    store.upsert_pr("acme/demo", 13, "bbb", "feat/y", "main")
    assert [p["number"] for p in store.open_prs_for_base("acme/demo", "main")] == [12, 13]
    assert store.pr("acme/demo", 12)["head_repo"] == "fork/demo"
    store.close_pr("acme/demo", 12)
    assert [p["number"] for p in store.open_prs_for_base("acme/demo", "main")] == [13]
    a, _ = store.enqueue_check("acme/demo", 12, "aaa", "base1", "main", "feat/x", head_repo="fork/demo")
    store.set_check_run(a["id"], 501)
    store.mark_queued(a["id"])
    store.claim(a["id"])
    store.finish(a["id"], "neutral", "t", "s")
    b, _ = store.enqueue_check("acme/demo", 12, "aaa", "base2", "main", "feat/x")
    store.set_check_run(b["id"], 502)
    assert [r["id"] for r in store.other_checks_for_head("acme/demo", "aaa", b["id"], 12, "main")] == [a["id"]]
    assert store.other_checks_for_head("acme/demo", "aaa", b["id"], 99, "main") == []  # another PR
    assert store.other_checks_for_head("acme/demo", "aaa", a["id"], 12, "main") == []  # a newer check never supersedes an older one
    assert a["head_repo"] == "fork/demo"
