"""PR Guard: verdict table, check conclusions, webhook routing and the lane, against a fake store,
a fake GitHub App and a fake sandbox runner (no network, no Docker, no database)."""
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from proofpatch import guard as G
from proofpatch.guard import CAME_BACK, FIXED, INCONCLUSIVE, STILL_BLOCKED, STILL_OPEN

NOW = datetime.now(timezone.utc)


# ---------------------------------------------------------------------------------------------
# fakes

class MemoryStore:
    def __init__(self):
        self.installations, self.repos, self.exploits, self.checks, self.base = {}, {}, [], {}, {}
        self._id = 0

    def ensure_installation(self, iid, login, account_type=""):
        self.installations[iid] = {"installation_id": iid, "account_login": login, "removed_at": None}

    def remove_installation(self, iid):
        self.installations[iid]["removed_at"] = NOW
        for r in self.repos.values():
            if r["installation_id"] == iid:
                r["removed_at"] = NOW

    def add_repos(self, iid, names):
        for n in names:
            self.repos[n.lower()] = {"repo": n.lower(), "installation_id": iid, "removed_at": None}

    def remove_repos(self, names):
        for n in names:
            self.repos[n.lower()]["removed_at"] = NOW

    def repo(self, name):
        r = self.repos.get(name.lower())
        if not r or r["removed_at"] or self.installations.get(r["installation_id"], {}).get("removed_at"):
            return None
        return r

    def guard_exploit(self, repo, app_folder, run_id, finding_id, route, method, vuln_type, sink_kind, plan, variants):
        for e in self.exploits:
            if e["repo"] == repo and e["finding_id"] == finding_id:
                e.update(plan=plan, variants=variants, active=True, source_run_id=run_id, app_folder=app_folder)
                return
        self._id += 1
        self.exploits.append({"id": self._id, "repo": repo, "app_folder": app_folder, "source_run_id": run_id,
                              "finding_id": finding_id, "route": route, "method": method, "vuln_type": vuln_type,
                              "sink_kind": sink_kind, "plan": plan, "variants": variants, "active": True})

    def guarded(self, repo):
        return [e for e in self.exploits if e["repo"] == repo and e["active"]]

    def enqueue_check(self, repo, pr_number, head_sha, base_sha, base_ref="", head_ref="", requeue=False):
        for c in self.checks.values():
            if c["repo"] == repo and c["head_sha"] == head_sha and c["base_sha"] == base_sha:
                if requeue and c["status"] in ("done", "cancelled"):
                    c.update(status="queued", conclusion=None, results=None, error=None, queued_at=NOW)
                    return c, True
                return c, False
        self._id += 1
        c = {"id": self._id, "repo": repo, "pr_number": pr_number, "head_sha": head_sha, "base_sha": base_sha,
             "base_ref": base_ref, "head_ref": head_ref, "check_run_id": None, "comment_id": None,
             "status": "queued", "conclusion": None, "title": None, "summary": None, "results": None,
             "error": None, "queued_at": NOW}
        self.checks[c["id"]] = c
        return c, True

    def cancel_queued(self, repo, pr_number, except_head):
        out = []
        for c in self.checks.values():
            if c["repo"] == repo and c["pr_number"] == pr_number and c["head_sha"] != except_head \
                    and c["status"] == "queued":
                c["status"] = "cancelled"
                out.append(c)
        return out

    def next_queued(self):
        q = [c for c in self.checks.values() if c["status"] == "queued"]
        return sorted(q, key=lambda c: c["id"])[0] if q else None

    def claim(self, cid):
        c = self.checks.get(cid)
        if c and c["status"] == "queued":
            c["status"] = "running"
            return c
        return None

    def finish(self, cid, conclusion, title, summary, results=None, error=None):
        c = self.checks[cid]
        c.update(status="done", conclusion=conclusion, title=title, summary=summary, results=results, error=error)
        return c

    def set_check_run(self, cid, rid):
        self.checks[cid]["check_run_id"] = rid

    def set_comment(self, cid, comment_id):
        self.checks[cid]["comment_id"] = comment_id

    def latest_comment(self, repo, pr_number):
        rows = [c for c in self.checks.values() if c["repo"] == repo and c["pr_number"] == pr_number
                and c.get("comment_id")]
        return sorted(rows, key=lambda c: c["id"])[-1]["comment_id"] if rows else None

    def interrupted(self):
        return [c for c in self.checks.values() if c["status"] == "running"]

    def checks_since(self, since, installation_id=None):
        n = 0
        for c in self.checks.values():
            if installation_id is not None and self.repos.get(c["repo"], {}).get("installation_id") != installation_id:
                continue
            if c["queued_at"] >= since:
                n += 1
        return n

    def base_result(self, repo, base_sha, exploit_id):
        return self.base.get((repo, base_sha, exploit_id))

    def save_base_result(self, repo, base_sha, exploit_id, result):
        self.base[(repo, base_sha, exploit_id)] = result


class FakeApp:
    app_id = "6327833"

    def __init__(self):
        self.checks, self.comments, self.updated, self.edited = [], [], [], []
        self._id = 500

    def create_check(self, install, repo, sha, title, summary, status="in_progress", conclusion=None, **kw):
        self._id += 1
        self.checks.append({"id": self._id, "repo": repo, "sha": sha, "title": title, "summary": summary,
                            "status": status, "conclusion": conclusion})
        return {"id": self._id}

    def update_check(self, install, repo, run_id, title, summary, status="completed", conclusion=None, **kw):
        self.updated.append({"id": run_id, "title": title, "summary": summary, "conclusion": conclusion})
        return {"id": run_id}

    def create_comment(self, install, repo, pr, body):
        self._id += 1
        self.comments.append({"id": self._id, "pr": pr, "body": body})
        return {"id": self._id}

    def update_comment(self, install, repo, comment_id, body):
        self.edited.append({"id": comment_id, "body": body})
        return {"id": comment_id}


class FakeRunner:
    def __init__(self, base=None, head=None, error=None, delay=0.0):
        self.base, self.head, self.error, self.delay = base or {}, head or {}, error, delay
        self.calls = []

    def run(self, check, exploits, base_sha, cached):
        self.calls.append({"check": check, "cached": dict(cached)})
        if self.delay:
            time.sleep(self.delay)
        if self.error:
            raise RuntimeError(self.error)
        return dict(self.base), dict(self.head)


WORKS = {"works": True, "responses": [{"status": 200, "body": "admin"}]}
BLOCKED = {"works": False, "responses": [{"status": 401, "body": "denied"}], "variants": []}
UNKNOWN = {"works": None, "responses": [{"status": None, "error": "timeout"}]}


def last(store):
    return sorted(store.checks.values(), key=lambda c: c["id"])[-1]


def make(store=None, runner=None):
    store = store or MemoryStore()
    app = FakeApp()
    g = G.Guard(store, app, runner or FakeRunner(), site_url="https://proofpatch.example.com")
    return store, app, g


def seed(store, exploit_id=1, finding_id="POST /login:server.js:22:0"):
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    store.guard_exploit("acme/demo", "", "20261215-153057-4432", finding_id, "/login", "POST", "SQL Injection", "sql",
                        {"steps": [{"method": "POST", "path": "/login"}], "marker": "admin"}, [])
    return store.guarded("acme/demo")[0]


# ---------------------------------------------------------------------------------------------
# verdicts

@pytest.mark.parametrize("base,head,want", [
    (BLOCKED, WORKS, CAME_BACK),
    (WORKS, BLOCKED, FIXED),
    (WORKS, WORKS, STILL_OPEN),
    (BLOCKED, BLOCKED, STILL_BLOCKED),
    (UNKNOWN, WORKS, INCONCLUSIVE),
    (BLOCKED, UNKNOWN, INCONCLUSIVE),
    (WORKS, UNKNOWN, INCONCLUSIVE),
    (None, WORKS, INCONCLUSIVE),
    (BLOCKED, None, INCONCLUSIVE),
])
def test_verdict_table(base, head, want):
    assert G.verdict(base, head) == want


def test_a_working_variant_counts_as_working():
    variant = {"works": False, "responses": [{"status": 401}], "variants": [{"name": "v", "found": True, "blocked": False}]}
    assert G.verdict(BLOCKED, variant) == CAME_BACK
    assert G.verdict(variant, BLOCKED) == FIXED


def test_conclusion_is_the_worst_verdict():
    assert G.conclusion([STILL_BLOCKED, FIXED]) == "success"
    assert G.conclusion([FIXED, CAME_BACK]) == "failure"
    assert G.conclusion([FIXED, STILL_OPEN]) == "neutral"
    assert G.conclusion([STILL_BLOCKED, INCONCLUSIVE]) == "neutral"
    assert G.conclusion([STILL_OPEN, CAME_BACK]) == "failure"
    assert G.conclusion([]) == "neutral"


def test_titles():
    assert G.title_for("failure", [CAME_BACK, STILL_BLOCKED]) == "1 of 2 guarded exploits came back"
    assert G.title_for("success", [FIXED, STILL_BLOCKED]) == "1 exploit fixed by this PR"
    assert G.title_for("success", [STILL_BLOCKED, STILL_BLOCKED]) == "All 2 guarded exploits still failing"
    assert G.title_for("neutral", [STILL_OPEN]) == "1 guarded exploit still open on the base branch"
    assert G.title_for("neutral", [INCONCLUSIVE]) == "Re-fire could not finish"


def test_summary_shows_both_sides():
    results = [{"method": "POST", "route": "/login", "vuln_type": "SQL Injection", "verdict": CAME_BACK,
                "base": BLOCKED, "head": WORKS}]
    s = G.summary_markdown(results, "main", "feat/fast-login")
    assert "SQL Injection on POST /login" in s and "came back" in s
    assert "HTTP 401" in s and "HTTP 200 · marker in body" in s
    assert "| main | feat/fast-login |" in s


def test_comment_names_the_regression_and_the_run():
    results = [{"method": "POST", "route": "/login", "vuln_type": "SQL Injection", "verdict": CAME_BACK,
                "base": BLOCKED, "head": WORKS, "source_run_id": "20261215-153057-4432"},
               {"method": "GET", "route": "/ping", "vuln_type": "Shell Injection", "verdict": STILL_BLOCKED,
                "base": BLOCKED, "head": BLOCKED, "source_run_id": "20261215-153057-4432"}]
    c = G.comment_markdown(results, "main", "feat/x", "20261215-153057-4432", "https://proofpatch.example.com")
    assert "1 of 2 guarded exploits came back" in c
    assert "POST /login" in c and "GET /ping" not in c  # only the regressions
    assert "20261215-153057-4432" in c


# ---------------------------------------------------------------------------------------------
# webhooks

def pr_event(action="opened", repo="acme/demo", number=12, head="aaa111", base="bbb222"):
    return {"action": action, "installation": {"id": 7},
            "repository": {"full_name": repo},
            "pull_request": {"number": number, "head": {"sha": head, "ref": "feat/fast-login"},
                             "base": {"sha": base, "ref": "main"}}}


def test_installation_created_and_deleted():
    store, app, g = make()
    out = G.handle_event("installation", {"action": "created", "installation": {"id": 7, "account": {"login": "acme", "type": "Organization"}},
                                         "repositories": [{"full_name": "acme/demo"}]}, store, g, app)
    assert out["repos"] == 1 and store.repo("acme/demo")["installation_id"] == 7
    G.handle_event("installation", {"action": "deleted", "installation": {"id": 7}}, store, g, app)
    assert store.repo("acme/demo") is None


def test_installation_repositories_added_and_removed():
    store, app, g = make()
    store.ensure_installation(7, "acme")
    G.handle_event("installation_repositories", {"action": "added", "installation": {"id": 7},
                                                 "repositories_added": [{"full_name": "Acme/Demo"}],
                                                 "repositories_removed": []}, store, g, app)
    assert store.repo("acme/demo")
    G.handle_event("installation_repositories", {"action": "removed", "installation": {"id": 7},
                                                 "repositories_added": [],
                                                 "repositories_removed": [{"full_name": "acme/demo"}]}, store, g, app)
    assert store.repo("acme/demo") is None


def test_pull_request_opened_creates_an_in_progress_check_and_queues_it():
    store, app, g = make()
    seed(store)
    out = G.handle_event("pull_request", pr_event(), store, g, app)
    assert out["queued"] is True
    assert app.checks[0]["status"] == "in_progress" and app.checks[0]["sha"] == "aaa111"
    assert store.checks[out["check_id"]]["check_run_id"] == app.checks[0]["id"]
    assert store.checks[out["check_id"]]["status"] == "queued"


def test_pull_request_on_a_repo_without_the_app_is_ignored():
    store, app, g = make()
    out = G.handle_event("pull_request", pr_event(), store, g, app)
    assert out["ignored"] == "not installed" and not store.checks


def test_a_repo_with_no_guarded_exploits_gets_a_neutral_check_and_no_sandbox():
    store, app, g = make(runner=FakeRunner())
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    out = G.handle_event("pull_request", pr_event(), store, g, app)
    assert out["queued"] is False and out["reason"] == "no guarded exploits"
    assert app.checks[0]["conclusion"] == "neutral" and app.checks[0]["status"] == "completed"
    assert not g.runner.calls


def test_a_new_push_cancels_the_queued_check_for_the_old_head():
    store, app, g = make()
    seed(store)
    first = G.handle_event("pull_request", pr_event(head="aaa111"), store, g, app)
    second = G.handle_event("pull_request", pr_event(action="synchronize", head="ccc333"), store, g, app)
    assert store.checks[first["check_id"]]["status"] == "cancelled"
    assert store.checks[second["check_id"]]["status"] == "queued"
    assert any(u["title"] == "Superseded" for u in app.updated)


def test_a_rerequested_check_requeues_a_finished_one():
    store, app, g = make()
    seed(store)
    out = G.handle_event("pull_request", pr_event(), store, g, app)
    store.claim(out["check_id"])
    store.finish(out["check_id"], "neutral", "t", "s")
    payload = {"action": "rerequested", "installation": {"id": 7}, "repository": {"full_name": "acme/demo"},
               "check_run": {"name": G.CHECK_NAME, "app": {"id": 6327833}, "head_sha": "aaa111",
                             "pull_requests": [{"number": 12, "head": {"sha": "aaa111", "ref": "feat/fast-login"},
                                                "base": {"sha": "bbb222", "ref": "main"}}]}}
    out = G.handle_event("check_run", payload, store, g, app)
    assert out["queued"] is True and store.checks[out["check_id"]]["status"] == "queued"


def test_other_check_runs_and_events_are_ignored():
    store, app, g = make()
    seed(store)
    payload = {"action": "rerequested", "installation": {"id": 7}, "repository": {"full_name": "acme/demo"},
               "check_run": {"name": "ci / test", "app": {"id": 6327833}, "head_sha": "aaa111",
                             "pull_requests": [{"number": 12, "base": {"sha": "bbb222"}}]}}
    assert G.handle_event("check_run", payload, store, g, app)["ignored"] is True
    assert G.handle_event("push", {"ref": "refs/heads/main"}, store, g, app)["ignored"] is True


# ---------------------------------------------------------------------------------------------
# the lane: one check

def run_one(store, g, runner_results):
    """Enqueue a check and run it synchronously."""
    store, app, g = store
    g.runner.base, g.runner.head = runner_results
    row, _ = store.enqueue_check("acme/demo", 12, "aaa111", "bbb222", "main", "feat/x")
    store.set_check_run(row["id"], 501)
    store.claim(row["id"])
    return g.run_check(dict(row, check_run_id=501))


def test_regression_fails_the_check_and_comments():
    store, app, g = make()
    e = seed(store)
    out = run_one((store, app, g), g, ({e["id"]: BLOCKED}, {e["id"]: WORKS}))
    assert out["conclusion"] == "failure"
    assert last(store)["conclusion"] == "failure"
    assert app.updated[-1]["conclusion"] == "failure"
    assert len(app.comments) == 1 and "POST /login" in app.comments[0]["body"]
    assert store.base[("acme/demo", "bbb222", e["id"])] == BLOCKED  # base side remembered


def test_fix_pr_passes_without_a_comment():
    store, app, g = make()
    e = seed(store)
    out = run_one((store, app, g), g, ({e["id"]: WORKS}, {e["id"]: BLOCKED}))
    assert out["conclusion"] == "success" and out["title"] == "1 exploit fixed by this PR"
    assert not app.comments and not app.edited


def test_still_open_on_base_is_neutral_not_a_failure():
    store, app, g = make()
    e = seed(store)
    out = run_one((store, app, g), g, ({e["id"]: WORKS}, {e["id"]: WORKS}))
    assert out["conclusion"] == "neutral" and "still open on the base branch" in out["title"]
    assert not app.comments


def test_an_inconclusive_side_is_neutral_with_the_reason():
    store, app, g = make()
    e = seed(store)
    out = run_one((store, app, g), g, ({e["id"]: BLOCKED}, {e["id"]: UNKNOWN}))
    assert out["conclusion"] == "neutral"
    assert out["results"][0]["verdict"] == INCONCLUSIVE
    assert "no answer (inconclusive)" in last(store)["summary"]


def test_a_runner_error_is_neutral_never_a_pass():
    store, app, g = make(runner=FakeRunner(error="SandboxError: build failed"))
    e = seed(store)
    out = run_one((store, app, g), g, ({}, {}))
    assert out["conclusion"] == "neutral" and "build failed" in out["summary"]


def test_a_timed_out_check_is_neutral():
    store, app, g = make(runner=FakeRunner(delay=1.0))
    g.timeout_s = 0.05
    e = seed(store)
    out = run_one((store, app, g), g, ({}, {}))
    assert out["conclusion"] == "neutral" and "timed out" in out["title"].lower() or "did not finish" in out["summary"]


def test_cached_base_results_are_reused():
    store, app, g = make()
    e = seed(store)
    store.save_base_result("acme/demo", "bbb222", e["id"], BLOCKED)
    run_one((store, app, g), g, ({}, {e["id"]: WORKS}))
    assert g.runner.calls[-1]["cached"] == {e["id"]: BLOCKED}
    assert g.runner.base == {}


def test_a_failing_comment_is_updated_when_a_later_push_clears_it():
    store, app, g = make()
    e = seed(store)
    run_one((store, app, g), g, ({e["id"]: BLOCKED}, {e["id"]: WORKS}))
    assert len(app.comments) == 1
    g.runner.base, g.runner.head = {e["id"]: BLOCKED}, {e["id"]: BLOCKED}
    row, _ = store.enqueue_check("acme/demo", 12, "ccc333", "bbb222", "main", "feat/x")
    store.claim(row["id"])
    g.run_check(row)
    assert len(app.comments) == 1  # no second comment
    assert app.edited and "no longer brings back" in app.edited[0]["body"]


def test_rate_limit_gives_a_neutral_check_and_no_queue():
    store, app, g = make()
    seed(store)
    for i in range(G.GUARD_CHECKS_PER_HOUR):
        store.enqueue_check("acme/demo", 12, f"sha{i}", "bbb222")
    out = G.handle_event("pull_request", pr_event(head="newsha"), store, g, app)
    assert out["queued"] is False and out["reason"] == "limit"
    assert app.checks[-1]["conclusion"] == "neutral" and "limit" in app.checks[-1]["title"]


def test_interrupted_checks_are_finished_neutral_on_start():
    store, app, g = make()
    seed(store)
    row, _ = store.enqueue_check("acme/demo", 12, "aaa111", "bbb222", "main", "feat/x")
    store.claim(row["id"])
    app.create_check(7, "acme/demo", "aaa111", "Re-firing", "…")
    store.set_check_run(row["id"], 501)
    g.start()
    try:
        assert store.checks[row["id"]]["conclusion"] == "neutral"
        assert any(u["id"] == 501 and u["conclusion"] == "neutral" for u in app.updated)
    finally:
        g.stop()


def test_the_lane_thread_runs_a_queued_check():
    store, app, g = make()
    e = seed(store)
    g.runner.base, g.runner.head = {e["id"]: BLOCKED}, {e["id"]: WORKS}
    G.handle_event("pull_request", pr_event(), store, g, app)
    cid = next(iter(store.checks))
    g.start()
    try:
        for _ in range(100):
            if store.checks[cid]["status"] == "done":
                break
            time.sleep(0.05)
        assert store.checks[cid]["conclusion"] == "failure"
    finally:
        g.stop()


# ---------------------------------------------------------------------------------------------
# auto-guard

def run_result(source, proof="marker", with_patch=True):
    plan = {"steps": [{"method": "POST", "path": "/login", "headers": {}, "body": {"u": "' OR 1=1 --"}, "form": False}],
            "marker": "admin"}
    finding = {"path": {"id": "POST /login:server.js:22:0", "route": "/login", "method": "POST",
                        "sink": {"kind": "sql"}}, "vuln_type": "SQL Injection"}
    ex = {"proven": {"finding_id": "POST /login:server.js:22:0", "proof": proof, "plan": plan,
                     "attempts": [{"marker_found_in_steps": [0]}]}}
    if with_patch:
        ex["patch"] = {"fixed": True, "payload_variants_unsupported": ["sql-variant-2"]}
    return {"source": source, "findings": [finding], "exploit": ex}


def test_auto_guard_stores_the_proven_exploit_when_the_app_is_installed():
    store = MemoryStore()
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    res = run_result("https://github.com/acme/demo/tree/main/app")
    assert G.auto_guard(res, "20261221-101010-abcd", store) is True
    e = store.guarded("acme/demo")[0]
    assert e["app_folder"] == "app" and e["route"] == "/login" and e["method"] == "POST"
    assert e["sink_kind"] == "sql" and e["plan"]["marker"] == "admin"
    assert all(v["name"] != "sql-variant-2" for v in e["variants"])  # unsupported variants are not kept


def test_auto_guard_does_nothing_without_the_app_or_for_a_judged_proof():
    store = MemoryStore()
    assert G.auto_guard(run_result("https://github.com/acme/demo"), "r1", store) is False
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    assert G.auto_guard(run_result("https://github.com/acme/demo", proof="judged"), "r2", store) is False
    assert G.auto_guard(run_result("https://github.com/other/repo"), "r3", store) is False
    assert store.guarded("acme/demo") == []


def test_auto_guard_upserts_a_flaw_proven_twice():
    store = MemoryStore()
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    G.auto_guard(run_result("https://github.com/acme/demo"), "r1", store)
    G.auto_guard(run_result("https://github.com/acme/demo"), "r2", store)
    assert len(store.guarded("acme/demo")) == 1 and store.guarded("acme/demo")[0]["source_run_id"] == "r2"
