"""PR Guard: verdict table, check conclusions, webhook routing and the lane, against a fake store,
a fake GitHub App and a fake sandbox runner (no network, no Docker, no database)."""
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from proofpatch import db, guard as G
from proofpatch.guard import CAME_BACK, FIXED, INCONCLUSIVE, STILL_BLOCKED, STILL_OPEN

NOW = datetime.now(timezone.utc)


# ---------------------------------------------------------------------------------------------
# fakes

class MemoryStore:
    def __init__(self):
        self.installations, self.repos, self.exploits, self.checks, self.base = {}, {}, [], {}, {}
        self.prs = {}
        self.executions = []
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
        gen = db.Store.plan_hash(plan, variants)
        app_folder = db.normalize_app_folder(app_folder)
        for e in self.exploits:
            if e["repo"] == repo and e["finding_id"] == finding_id and e["app_folder"] == app_folder:
                e.update(plan=plan, variants=variants, active=True, source_run_id=run_id, generation=gen)
                for key in [k for k, v in self.base.items() if k[2] == e["id"] and v["generation"] != gen]:
                    del self.base[key]  # cached base results of the replaced plan are deleted
                return
        self._id += 1
        self.exploits.append({"id": self._id, "repo": repo, "app_folder": app_folder, "source_run_id": run_id,
                              "finding_id": finding_id, "route": route, "method": method, "vuln_type": vuln_type,
                              "sink_kind": sink_kind, "plan": plan, "variants": variants, "generation": gen,
                              "active": True})

    def guarded(self, repo):
        return [e for e in self.exploits if e["repo"] == repo and e["active"]]

    def enqueue_check(self, repo, pr_number, head_sha, base_sha, base_ref="", head_ref="", requeue=False,
                      head_repo=""):
        for c in self.checks.values():
            if c["repo"] == repo and c["head_sha"] == head_sha and c["base_sha"] == base_sha:
                if requeue and c["status"] in ("done", "cancelled"):
                    c.update(status="preparing", conclusion=None, results=None, error=None, published=False,
                             queued_at=NOW)
                    return c, True
                return c, False
        self._id += 1
        c = {"id": self._id, "repo": repo, "pr_number": pr_number, "head_sha": head_sha, "base_sha": base_sha,
             "base_ref": base_ref, "head_ref": head_ref, "head_repo": head_repo,
             "check_run_id": None, "comment_id": None,
             "status": "preparing", "conclusion": None, "title": None, "summary": None, "results": None,
             "error": None, "published": False, "queued_at": NOW}
        self.checks[c["id"]] = c
        return c, True

    def mark_queued(self, cid):
        c = self.checks.get(cid)
        if c and c["status"] == "preparing":
            c["status"] = "queued"
            return True
        return False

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
        if c["status"] == "done":
            return None
        c.update(status="done", conclusion=conclusion, title=title, summary=summary, results=results, error=error,
                 published=False)
        return c

    def upsert_pr(self, repo, number, head_sha, head_ref="", base_ref="", is_open=True, head_repo=""):
        self.prs[(repo, number)] = {"repo": repo, "number": number, "head_sha": head_sha, "head_ref": head_ref,
                                    "base_ref": base_ref, "head_repo": head_repo, "is_open": is_open}

    def close_pr(self, repo, number):
        if (repo, number) in self.prs:
            self.prs[(repo, number)]["is_open"] = False

    def pr(self, repo, number):
        return self.prs.get((repo, number))

    def open_prs_for_base(self, repo, base_ref):
        return sorted((p for p in self.prs.values() if p["repo"] == repo and p["base_ref"] == base_ref
                       and p["is_open"]), key=lambda p: p["number"])

    def other_checks_for_head(self, repo, head_sha, except_id, pr_number, base_ref):
        me = self.checks.get(except_id, {})
        return [c for c in self.checks.values() if c["repo"] == repo and c["head_sha"] == head_sha
                and c["id"] < except_id and c["status"] == "done" and c["check_run_id"]
                and c["pr_number"] == pr_number and c["base_ref"] == base_ref
                and c["base_sha"] != me.get("base_sha")]

    def supersede_check(self, cid, check_run_id, conclusion, title, summary):
        c = self.checks.get(cid)
        if not c or c["status"] != "done" or c["check_run_id"] != check_run_id:
            return None
        c.update(conclusion=conclusion, title=title, summary=summary, published=False)
        return c

    def mark_published(self, cid, check_run_id, conclusion):
        c = self.checks.get(cid)
        if not c or c["status"] != "done":
            return False
        if c["check_run_id"] != check_run_id or c["conclusion"] != conclusion:
            return False
        c["published"] = True
        return True

    def pending_publication(self):
        return [c for c in self.checks.values() if c["status"] == "done" and c["check_run_id"] and not c["published"]]

    def set_check_run(self, cid, rid):
        self.checks[cid]["check_run_id"] = rid

    def set_comment(self, cid, comment_id):
        self.checks[cid]["comment_id"] = comment_id

    def latest_comment(self, repo, pr_number):
        rows = [c for c in self.checks.values() if c["repo"] == repo and c["pr_number"] == pr_number
                and c.get("comment_id")]
        return sorted(rows, key=lambda c: c["id"])[-1]["comment_id"] if rows else None

    def interrupted(self):
        return [c for c in self.checks.values() if c["status"] in ("preparing", "running")]

    def record_execution(self, repo, installation_id):
        self.executions.append({"repo": repo, "installation_id": installation_id, "at": datetime.now(timezone.utc)})

    def reserve_execution(self, repo, installation_id, hour_limit, day_limit):
        now = datetime.now(timezone.utc)
        hour = sum(1 for x in self.executions if x["installation_id"] == installation_id
                   and x["at"] >= now - timedelta(hours=1))
        day = sum(1 for x in self.executions if x["at"] >= now - timedelta(days=1))
        if hour >= hour_limit:
            return (f"This installation has reached its limit of {hour_limit} PR Guard checks an hour; "
                    "try again later.")
        if day >= day_limit:
            return f"PR Guard has reached its daily limit of {day_limit} checks; try again tomorrow."
        self.record_execution(repo, installation_id)
        return None

    def checks_since(self, since, installation_id=None):
        return sum(1 for x in self.executions if x["at"] >= since and
                   (installation_id is None or x["installation_id"] == installation_id))

    def base_result(self, repo, base_sha, exploit_id, generation):
        hit = self.base.get((repo, base_sha, exploit_id))
        return hit["result"] if hit and hit["generation"] == generation else None

    def save_base_result(self, repo, base_sha, exploit_id, generation, result):
        e = next((x for x in self.exploits if x["id"] == exploit_id), None)
        if e is None or e["generation"] != generation:
            return
        self.base[(repo, base_sha, exploit_id)] = {"result": result, "generation": generation}


class FakeApp:
    app_id = "6327833"

    def __init__(self, fail_comment=False, fail_update=False):
        self.checks, self.comments, self.updated, self.edited = [], [], [], []
        self.fail_comment = fail_comment
        self.fail_update = fail_update
        self._id = 500

    def create_check(self, install, repo, sha, title, summary, status="in_progress", conclusion=None, **kw):
        self._id += 1
        self.checks.append({"id": self._id, "repo": repo, "sha": sha, "title": title, "summary": summary,
                            "status": status, "conclusion": conclusion})
        return {"id": self._id}

    def update_check(self, install, repo, run_id, title, summary, status="completed", conclusion=None, **kw):
        if self.fail_update:
            from proofpatch.github_app import GitHubError
            raise GitHubError("check update timed out")
        self.updated.append({"id": run_id, "title": title, "summary": summary, "conclusion": conclusion})
        return {"id": run_id}

    def create_comment(self, install, repo, pr, body):
        if self.fail_comment:
            from proofpatch.github_app import GitHubError
            raise GitHubError("comments are down")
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

    def run(self, check, exploits, base_sha, cached, cancel=None):
        self.calls.append({"check": check, "cached": dict(cached), "cancel": cancel})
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


def make(store=None, runner=None, fail_comment=False):
    store = store or MemoryStore()
    app = FakeApp(fail_comment=fail_comment)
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
    assert "| main | feat/fast-login merged into main |" in s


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
    assert G.handle_event("push", {"ref": "refs/heads/main"}, store, g, app)["ignored"] == "not a branch update"
    assert G.handle_event("issues", {"action": "opened"}, store, g, app)["ignored"] is True


# ---------------------------------------------------------------------------------------------
# the lane: one check

def run_one(store, g, runner_results):
    """Enqueue a check and run it synchronously."""
    store, app, g = store
    g.runner.base, g.runner.head = runner_results
    row, _ = store.enqueue_check("acme/demo", 12, "aaa111", "bbb222", "main", "feat/x")
    store.set_check_run(row["id"], 501)
    store.mark_queued(row["id"])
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
    assert store.base[("acme/demo", "bbb222", e["id"])]["result"] == BLOCKED  # base side remembered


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
    assert out["conclusion"] == "neutral" and out["title"] == "Re-fire timed out"


def test_cached_base_results_are_reused():
    store, app, g = make()
    e = seed(store)
    store.save_base_result("acme/demo", "bbb222", e["id"], e["generation"], BLOCKED)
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
        store.record_execution("acme/demo", 7)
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
                     "attempts": [{"marker_found_in_steps": [1]}]}}
    if with_patch:
        ex["patch"] = {"fixed": True, "payload_variants_supported": ["sql-variant-1"]}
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
    assert [v["name"] for v in e["variants"]] == ["sql-variant-1"]  # only variants that reproduced are kept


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


# ---------------------------------------------------------------------------------------------
# review follow-ups

def test_an_unfinished_variant_probe_leaves_the_side_inconclusive():
    variant_unknown = {"works": False, "responses": [{"status": 401}],
                       "variants": [{"name": "v", "found": False, "conclusive": False, "blocked": False}]}
    assert G.side_state(variant_unknown) == "inconclusive"
    assert G.verdict(BLOCKED, variant_unknown) == INCONCLUSIVE
    assert G.verdict(variant_unknown, BLOCKED) == INCONCLUSIVE
    # a completed variant probe with no hit is blocked
    variant_done = {"works": False, "responses": [{"status": 401}],
                    "variants": [{"name": "v", "found": False, "conclusive": True, "blocked": True}]}
    assert G.side_state(variant_done) == "blocked"


def test_extract_tarball_returns_the_repo_root_for_any_layout():
    import io
    import tarfile
    from proofpatch.guard import extract_tarball

    def tarball(entries):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in entries:
                info = tarfile.TarInfo(name)
                if data is None:
                    info.type = tarfile.DIRTYPE
                    tf.addfile(info)
                else:
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        r = extract_tarball(tarball([("repo-sha/", None), ("repo-sha/package.json", b"{}"), ("repo-sha/server.js", b"x")]), Path(d) / "a")
        assert (r / "package.json").exists() and (r / "server.js").exists() and r.name == "a"
        r2 = extract_tarball(tarball([("repo-sha/", None), ("repo-sha/src/", None), ("repo-sha/src/a.js", b"x"),
                                      ("repo-sha/test/", None), ("repo-sha/test/b.js", b"y")]), Path(d) / "b")
        assert (r2 / "src" / "a.js").exists() and (r2 / "test" / "b.js").exists()


def test_a_comment_failure_does_not_overwrite_the_failure():
    store, app, g = make(fail_comment=True)
    e = seed(store)
    out = run_one((store, app, g), g, ({e["id"]: BLOCKED}, {e["id"]: WORKS}))
    assert out["conclusion"] == "failure"
    assert last(store)["conclusion"] == "failure"
    assert any(u["conclusion"] == "failure" for u in app.updated)


def test_an_inconclusive_check_does_not_clear_the_comment():
    store, app, g = make()
    e = seed(store)
    run_one((store, app, g), g, ({e["id"]: BLOCKED}, {e["id"]: WORKS}))
    assert len(app.comments) == 1
    g.runner.base, g.runner.head = {e["id"]: BLOCKED}, {e["id"]: UNKNOWN}
    row, _ = store.enqueue_check("acme/demo", 12, "ccc333", "bbb222", "main", "feat/x")
    store.set_check_run(row["id"], 502)
    store.mark_queued(row["id"])
    store.claim(row["id"])
    g.run_check(dict(row, check_run_id=502))
    assert app.edited and "could not determine" in app.edited[0]["body"]
    assert "no longer brings back" not in app.edited[0]["body"]


def test_a_draining_worker_does_not_queue_and_says_so():
    store, app, g = make()
    seed(store)
    g.paused = lambda: True
    out = G.handle_event("pull_request", pr_event(), store, g, app)
    assert out["queued"] is False and out["reason"] == "draining"
    assert app.checks[-1]["conclusion"] == "neutral" and app.checks[-1]["title"] == "Worker updating"
    assert not store.executions


def test_the_limit_admits_exactly_the_cap_and_counts_reruns():
    store, app, g = make()
    seed(store)
    for i in range(G.GUARD_CHECKS_PER_HOUR - 1):
        store.record_execution("acme/demo", 7)
    first = G.handle_event("pull_request", pr_event(head="h1"), store, g, app)
    assert first["queued"] is True and len(store.executions) == G.GUARD_CHECKS_PER_HOUR
    store.claim(first["check_id"])
    store.finish(first["check_id"], "neutral", "t", "s")
    payload = {"action": "rerequested", "installation": {"id": 7}, "repository": {"full_name": "acme/demo"},
               "check_run": {"name": G.CHECK_NAME, "app": {"id": 6327833}, "head_sha": "h1",
                             "pull_requests": [{"number": 12, "head": {"sha": "h1", "ref": "feat/x"},
                                                "base": {"sha": "bbb222", "ref": "main"}}]}}
    again = G.handle_event("check_run", payload, store, g, app)
    assert again["queued"] is False and again["reason"] == "limit"  # a rerun counts too
    assert app.checks[-1]["conclusion"] == "neutral" and "limit" in app.checks[-1]["title"]


def test_a_timed_out_runner_keeps_the_single_check_lane():
    store, app, g = make(runner=FakeRunner(delay=0.6))
    g.timeout_s = 0.05
    e = seed(store)
    row, _ = store.enqueue_check("acme/demo", 12, "aaa111", "bbb222", "main", "feat/x")
    store.set_check_run(row["id"], 501)
    store.mark_queued(row["id"])
    store.claim(row["id"])
    out = g.run_check(dict(row, check_run_id=501))
    assert out["conclusion"] == "neutral"
    assert g.busy() is True  # the abandoned runner still owns the lane until it exits
    time.sleep(0.8)
    assert g.busy() is False


def test_the_lane_survives_a_database_error():
    store, app, g = make()
    e = seed(store)
    g.runner.base, g.runner.head = {e["id"]: BLOCKED}, {e["id"]: WORKS}
    real = store.next_queued
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("connection reset")
        return real()

    store.next_queued = flaky
    G.handle_event("pull_request", pr_event(), store, g, app)
    g.start()
    try:
        for _ in range(150):
            if calls["n"] > 1 and last(store)["status"] == "done":
                break
            time.sleep(0.05)
        assert last(store)["conclusion"] == "failure"
    finally:
        g.stop()


# ---------------------------------------------------------------------------------------------
# second review pass

def test_a_failed_check_update_is_retried_with_the_saved_verdict():
    store, app, g = make()
    app.fail_update = True
    e = seed(store)
    run_one((store, app, g), g, ({e["id"]: BLOCKED}, {e["id"]: WORKS}))
    assert last(store)["conclusion"] == "failure" and last(store)["published"] is False
    assert app.updated == []
    app.fail_update = False
    g._publish_pending()  # noqa: SLF001
    assert app.updated[-1]["conclusion"] == "failure" and last(store)["published"] is True
    g._publish_pending()  # noqa: SLF001
    assert len(app.updated) == 1  # published once, then nothing left to retry


def test_an_inconclusive_base_replay_is_not_cached():
    store, app, g = make()
    e = seed(store)
    variant_unknown = {"works": False, "responses": [{"status": 401}],
                       "variants": [{"name": "v", "found": False, "conclusive": False, "blocked": False}]}
    run_one((store, app, g), g, ({e["id"]: variant_unknown}, {e["id"]: WORKS}))
    assert (("acme/demo", "bbb222", e["id"]) not in store.base)  # a transient timeout is retried next time
    assert last(store)["conclusion"] == "neutral"


def test_a_failed_preparation_is_released_for_a_rerun():
    store, app, g = make()
    seed(store)

    def boom(*a, **k):
        from proofpatch.github_app import GitHubError
        raise GitHubError("api down")

    app.create_check = boom
    out = G.handle_event("pull_request", pr_event(), store, g, app)
    assert out["queued"] is False and out["reason"] == "github error"
    row = store.checks[out["check_id"]]
    assert row["status"] == "done" and row["conclusion"] == "neutral" and "could not start" in row["title"]
    # a Re-run can now requeue it (done rows are requeueable); it is never stuck in preparing
    again, fresh = store.enqueue_check("acme/demo", 12, "aaa111", "bbb222", "main", "feat/fast-login", requeue=True)
    assert fresh is True and again["status"] == "preparing"


def test_an_older_publication_does_not_acknowledge_a_newer_attempt():
    store, app, g = make()
    app.fail_update = True
    e = seed(store)
    run_one((store, app, g), g, ({e["id"]: BLOCKED}, {e["id"]: WORKS}))
    old = dict(last(store))
    # a re-run starts a new attempt on the same row with a new check run
    store.enqueue_check("acme/demo", 12, "aaa111", "bbb222", "main", "feat/x", requeue=True)
    store.set_check_run(old["id"], 777)
    store.mark_queued(old["id"])
    store.claim(old["id"])
    store.finish(old["id"], "success", "fixed", "ok")
    # the old publication's acknowledgement arrives late: it must not mark the new attempt published
    assert store.mark_published(old["id"], 501, "failure") is False
    assert last(store)["published"] is False


# ---------------------------------------------------------------------------------------------
# updated design: merge-result comparison, base pushes, closed PRs, folder normalization

def _tree(tmp_path, name, files):
    root = tmp_path / name
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    root.mkdir(parents=True, exist_ok=True)
    return root


def test_merge_trees_keeps_the_base_fix_and_the_branch_feature(tmp_path):
    from proofpatch.guard import merge_trees
    ancestor = _tree(tmp_path, "ancestor", {"app.js": "line1\n", "readme.md": "doc\n"})
    base = _tree(tmp_path, "base", {"app.js": "line1\nfixed\n", "readme.md": "doc\n"})
    head = _tree(tmp_path, "head", {"app.js": "line1\n", "readme.md": "doc\n", "feature.txt": "new\n"})
    merged = merge_trees(ancestor, base, head, tmp_path / "merge")
    assert merged is not None
    assert (merged / "app.js").read_text() == "line1\nfixed\n"  # the base's fix survives
    assert (merged / "feature.txt").read_text() == "new\n"       # the branch's change is there


def test_merge_trees_reports_a_conflict(tmp_path):
    from proofpatch.guard import merge_trees
    ancestor = _tree(tmp_path, "ancestor", {"app.js": "line1\n"})
    base = _tree(tmp_path, "base", {"app.js": "line1\nbase change\n"})
    head = _tree(tmp_path, "head", {"app.js": "line1\nhead change\n"})
    assert merge_trees(ancestor, base, head, tmp_path / "merge") is None


def test_app_folder_is_normalized_and_paths_escaping_the_repo_are_rejected():
    assert db.normalize_app_folder("app") == "app"
    assert db.normalize_app_folder("app/") == "app"
    assert db.normalize_app_folder("app/.") == "app"
    assert db.normalize_app_folder("./app") == "app"
    assert db.normalize_app_folder("app/../api") == "api"
    assert db.normalize_app_folder(".") == "" and db.normalize_app_folder("") == ""
    assert db.normalize_app_folder("../outside") is None
    assert db.normalize_app_folder("app/../../outside") is None
    assert G.app_folder_of("https://github.com/acme/demo/tree/main/./app/") == "app"
    assert G.app_folder_of("https://github.com/acme/demo/tree/main/../x") is None


def test_auto_guard_does_not_store_a_folder_that_escapes_the_repo():
    store = MemoryStore()
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    assert G.auto_guard(run_result("https://github.com/acme/demo/tree/main/../x"), "r1", store) is False
    assert store.guarded("acme/demo") == []


def test_a_new_plan_deletes_the_old_plans_cached_base_results():
    store = MemoryStore()
    store.ensure_installation(7, "acme")
    store.add_repos(7, ["acme/demo"])
    plan = {"steps": [{"method": "POST", "path": "/login"}], "marker": "admin"}
    store.guard_exploit("acme/demo", "", "r1", "f1", "/login", "POST", "SQL", "sql", plan, [])
    e = store.guarded("acme/demo")[0]
    old_gen = e["generation"]
    store.save_base_result("acme/demo", "bbb", e["id"], old_gen, BLOCKED)
    store.guard_exploit("acme/demo", "", "r2", "f1", "/login", "POST", "SQL", "sql", {**plan, "marker": "root"}, [])
    e2 = store.guarded("acme/demo")[0]
    assert e2["generation"] != old_gen
    assert store.base_result("acme/demo", "bbb", e["id"], old_gen) is None  # deleted with the old plan


def test_a_push_to_the_base_branch_rechecks_open_prs_targeting_it():
    store, app, g = make()
    seed(store)
    G.handle_event("pull_request", pr_event(head="aaa111", base="bbb222"), store, g, app)
    G.handle_event("pull_request", pr_event(number=13, head="ddd444", base="bbb222"), store, g, app)
    # a PR on another branch is not affected
    other = pr_event(number=14, head="eee555")
    other["pull_request"]["base"]["ref"] = "release"
    G.handle_event("pull_request", other, store, g, app)
    out = G.handle_event("push", {"ref": "refs/heads/main", "after": "fff666", "installation": {"id": 7},
                                  "repository": {"full_name": "acme/demo"}}, store, g, app)
    assert out["prs"] == 2 and out["queued"] == 2
    assert any(c["base_sha"] == "fff666" and c["head_sha"] == "aaa111" for c in store.checks.values())
    assert not any(c["head_sha"] == "eee555" and c["base_sha"] == "fff666" for c in store.checks.values())
    # a push to another branch, or a branch deletion, does nothing
    assert G.handle_event("push", {"ref": "refs/heads/release", "after": "111", "installation": {"id": 7},
                                   "repository": {"full_name": "acme/demo"}}, store, g, app)["prs"] == 1
    assert G.handle_event("push", {"ref": "refs/heads/main", "after": "0000000", "deleted": True,
                                   "installation": {"id": 7}, "repository": {"full_name": "acme/demo"}},
                          store, g, app)["ignored"] == "not a branch update"


def test_closing_a_pr_drops_its_queued_checks():
    store, app, g = make()
    seed(store)
    first = G.handle_event("pull_request", pr_event(), store, g, app)
    assert store.checks[first["check_id"]]["status"] == "queued"
    out = G.handle_event("pull_request", pr_event(action="closed"), store, g, app)
    assert out["cancelled"] == 1
    assert store.checks[first["check_id"]]["status"] == "cancelled"
    assert any(u["title"] == "Pull request closed" for u in app.updated)
    # a later push to the base does not re-check the closed PR
    assert G.handle_event("push", {"ref": "refs/heads/main", "after": "fff", "installation": {"id": 7},
                                   "repository": {"full_name": "acme/demo"}}, store, g, app)["prs"] == 0


def test_a_refreshed_check_supersedes_the_older_check_run_on_the_same_head():
    store, app, g = make()
    e = seed(store)
    # first check: head aaa111 on old base bbb222, still open on base (neutral)
    g.runner.base, g.runner.head = {e["id"]: WORKS}, {e["id"]: WORKS}
    row, _ = store.enqueue_check("acme/demo", 12, "aaa111", "bbb222", "main", "feat/x")
    store.set_check_run(row["id"], 501)
    store.mark_queued(row["id"])
    store.claim(row["id"])
    g.run_check(dict(row, check_run_id=501))
    assert app.updated[-1]["conclusion"] == "neutral"
    # base moved and now fixes the flaw: re-check same head on the new base -> fixed
    g.runner.base, g.runner.head = {e["id"]: WORKS}, {e["id"]: BLOCKED}
    row2, _ = store.enqueue_check("acme/demo", 12, "aaa111", "fff666", "main", "feat/x")
    store.set_check_run(row2["id"], 502)
    store.mark_queued(row2["id"])
    store.claim(row2["id"])
    g.run_check(dict(row2, check_run_id=502))
    refreshed = [u for u in app.updated if u["id"] == 501][-1]
    assert refreshed["conclusion"] == "success" and refreshed["title"].startswith("Refreshed:")


def _fake_remote(monkeypatch):
    from proofpatch import remote

    class FakeRemote:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return {}

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(remote, "RemoteDocker", FakeRemote)


def test_the_runner_builds_base_and_the_merged_tree_not_the_head_tree(monkeypatch, tmp_path):
    from proofpatch import guard as G
    from proofpatch.guard import SandboxRunner
    _fake_remote(monkeypatch)
    app = FakeApp()
    app.merge_base = lambda install, repo, base, head, head_repo="", head_ref="": "mb123"
    runner = SandboxRunner(app, tmp_path)
    trees, fired = [], []
    monkeypatch.setattr(runner, "_tree", lambda repo, install, sha, dest: (trees.append(sha), dest)[1])

    def fake_merge(anc, base, head, dest):
        trees.append(("merge", anc.name, base.name, head.name))
        return dest / "merged"

    monkeypatch.setattr(G, "merge_trees", fake_merge)
    monkeypatch.setattr(runner, "_fire_side",
                        lambda root, exps, env, out, work, cancel=None: fired.append(root.name))
    e = {"id": 1, "plan": {"steps": [], "marker": "m"}, "variants": [], "sink_kind": "sql", "app_folder": ""}
    check = {"id": 9, "repo": "acme/demo", "installation_id": 7, "head_sha": "head1", "base_sha": "base1",
             "head_repo": "fork/demo", "head_ref": "feat/x"}
    runner.run(check, [e], "base1", {})
    assert trees == ["base1", "head1", "mb123", ("merge", "ancestor", "base", "head")]
    assert fired == ["base", "merged"]  # base side and the merge result; never the head tree alone


def test_a_merge_conflict_makes_every_exploit_inconclusive_and_builds_nothing(monkeypatch, tmp_path):
    from proofpatch import guard as G
    from proofpatch.guard import SandboxRunner
    _fake_remote(monkeypatch)
    app = FakeApp()
    app.merge_base = lambda *a, **k: "mb123"
    runner = SandboxRunner(app, tmp_path)
    monkeypatch.setattr(runner, "_tree", lambda repo, install, sha, dest: dest)
    monkeypatch.setattr(G, "merge_trees", lambda *a: None)
    fired = []
    monkeypatch.setattr(runner, "_fire_side", lambda *a, **k: fired.append(1))
    e = {"id": 1, "plan": {"steps": [], "marker": "m"}, "variants": [], "sink_kind": "sql", "app_folder": ""}
    check = {"id": 9, "repo": "acme/demo", "installation_id": 7, "head_sha": "h", "base_sha": "b"}
    base_out, head_out = runner.run(check, [e], "b", {})
    assert fired == [] and base_out == {}
    assert "merge conflict" in head_out[1]["error"] and head_out[1]["works"] is None
    assert G.verdict(BLOCKED, head_out[1]) == INCONCLUSIVE


def test_an_older_base_check_finishing_late_does_not_supersede_a_newer_one():
    store, app, g = make()
    e = seed(store)
    # newer-base check (id smaller is not guaranteed; here the old-base check is queued first)
    old, _ = store.enqueue_check("acme/demo", 12, "aaa111", "oldbase", "main", "feat/x")
    new, _ = store.enqueue_check("acme/demo", 12, "aaa111", "newbase", "main", "feat/x")
    for row, run_id in ((old, 501), (new, 502)):
        store.set_check_run(row["id"], run_id)
        store.mark_queued(row["id"])
        store.claim(row["id"])
    # the newer-base check completes first with a failure
    g.runner.base, g.runner.head = {e["id"]: BLOCKED}, {e["id"]: WORKS}
    g.run_check(dict(new, check_run_id=502))
    assert app.updated[-1]["id"] == 502 and app.updated[-1]["conclusion"] == "failure"
    # the older-base check finishes late as neutral: it must not touch the newer failure
    g.runner.base, g.runner.head = {e["id"]: WORKS}, {e["id"]: WORKS}
    g.run_check(dict(old, check_run_id=501))
    refreshed = [u for u in app.updated if u["id"] == 502]
    assert all(u["conclusion"] == "failure" for u in refreshed)  # never overwritten by the late neutral


def test_a_superseded_check_publishes_the_refreshed_conclusion_on_retry():
    store, app, g = make()
    e = seed(store)
    old, _ = store.enqueue_check("acme/demo", 12, "aaa111", "oldbase", "main", "feat/x")
    store.set_check_run(old["id"], 501)
    store.mark_queued(old["id"])
    store.claim(old["id"])
    app.fail_update = True  # the old check's neutral result never reached GitHub
    g.runner.base, g.runner.head = {e["id"]: WORKS}, {e["id"]: WORKS}
    g.run_check(dict(old, check_run_id=501))
    assert last(store)["conclusion"] == "neutral" and last(store)["published"] is False
    app.fail_update = False
    new, _ = store.enqueue_check("acme/demo", 12, "aaa111", "newbase", "main", "feat/x")
    store.set_check_run(new["id"], 502)
    store.mark_queued(new["id"])
    store.claim(new["id"])
    g.runner.base, g.runner.head = {e["id"]: BLOCKED}, {e["id"]: WORKS}
    g.run_check(dict(new, check_run_id=502))
    # the supersession was persisted: the retry publishes the refreshed failure, not the old neutral
    assert store.checks[old["id"]]["conclusion"] == "failure" and store.checks[old["id"]]["published"] is True
    assert any(u["id"] == 501 and u["conclusion"] == "failure" for u in app.updated)


def test_reopening_a_pr_requeues_the_check_closing_it_cancelled():
    store, app, g = make()
    seed(store)
    first = G.handle_event("pull_request", pr_event(), store, g, app)
    G.handle_event("pull_request", pr_event(action="closed"), store, g, app)
    assert store.checks[first["check_id"]]["status"] == "cancelled"
    again = G.handle_event("pull_request", pr_event(action="reopened"), store, g, app)
    assert again["queued"] is True and store.checks[first["check_id"]]["status"] == "queued"
    # a duplicate delivery while it is queued does not start a second one
    dup = G.handle_event("pull_request", pr_event(action="reopened"), store, g, app)
    assert dup["queued"] is False and dup["reason"] == "already queued"


def test_merge_trees_keeps_tracked_files_that_match_gitignore(tmp_path):
    from proofpatch.guard import merge_trees
    files = {".gitignore": "dist/\n", "app.js": "x\n", "dist/bundle.js": "tracked build output\n"}
    ancestor = _tree(tmp_path, "ancestor", files)
    base = _tree(tmp_path, "base", {**files, "app.js": "x\nfix\n"})
    head = _tree(tmp_path, "head", {**files, "feature.txt": "new\n"})
    merged = merge_trees(ancestor, base, head, tmp_path / "merge")
    assert merged is not None
    assert (merged / "dist" / "bundle.js").read_text() == "tracked build output\n"
    assert (merged / "feature.txt").read_text() == "new\n"


def test_supersession_skips_an_attempt_a_rerequest_replaced():
    store, app, g = make()
    e = seed(store)
    old, _ = store.enqueue_check("acme/demo", 12, "aaa111", "oldbase", "main", "feat/x")
    store.set_check_run(old["id"], 501)
    store.mark_queued(old["id"])
    store.claim(old["id"])
    g.runner.base, g.runner.head = {e["id"]: WORKS}, {e["id"]: WORKS}
    g.run_check(dict(old, check_run_id=501))
    # a rerequest replaces the attempt (new check run) and it is preparing again
    store.enqueue_check("acme/demo", 12, "aaa111", "oldbase", "main", "feat/x", requeue=True)
    store.set_check_run(old["id"], 777)
    store.mark_queued(old["id"])
    # a newer-base check completes while the replacement is queued: it must not touch check run 777
    new, _ = store.enqueue_check("acme/demo", 12, "aaa111", "newbase", "main", "feat/x")
    store.set_check_run(new["id"], 502)
    store.mark_queued(new["id"])
    store.claim(new["id"])
    g.runner.base, g.runner.head = {e["id"]: BLOCKED}, {e["id"]: WORKS}
    g.run_check(dict(new, check_run_id=502))
    assert not any(u["id"] == 777 for u in app.updated)
    assert store.checks[old["id"]]["status"] == "queued"


def _fire(monkeypatch, tmp_path, exploits):
    """Run the real _fire_side with a fake sandbox; returns (results, the languages replayed)."""
    from proofpatch import guard as G
    from proofpatch import sandbox as sbx
    langs = []

    class FakeSandbox:
        def __init__(self, src, spec):
            langs.append(spec.lang)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(sbx, "Sandbox", FakeSandbox)
    monkeypatch.setattr(G, "refire", lambda sb, plan, kind, variants: dict(BLOCKED))
    out: dict = {}
    G.SandboxRunner(FakeApp(), tmp_path)._fire_side(tmp_path / "tree", exploits, {}, out, tmp_path / "work")
    return out, langs


def _ex(id_, folder="", lang=None):
    plan = {"steps": [], "marker": "m"} | ({"lang": lang} if lang else {})
    return {"id": id_, "plan": plan, "variants": [], "sink_kind": "sql", "app_folder": folder}


def _write_tree(root, files):
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)


GO_MAIN = "package main\nfunc main() {}\n"


def test_one_folder_without_a_profile_does_not_lose_the_others(monkeypatch, tmp_path):
    # `svc` only has a Go module below it, so no Go profile can be made for `svc` itself
    _write_tree(tmp_path / "tree", {"svc/inner/go.mod": "module x\n", "svc/inner/main.go": GO_MAIN,
                              "web/package.json": '{"dependencies": {"express": "4"}}'})
    out, langs = _fire(monkeypatch, tmp_path, [_ex(1, "svc", "go"), _ex(2, "web")])
    assert out[1]["works"] is None and "go.mod" in out[1]["error"]
    assert out[2] == BLOCKED and langs == ["js"]


def test_an_exploit_is_replayed_on_the_stack_it_was_proven_on(monkeypatch, tmp_path):
    _write_tree(tmp_path / "tree", {"go.mod": "module x\n", "main.go": GO_MAIN,
                              "package.json": '{"dependencies": {"express": "4"}}'})
    # 3 was guarded before the stack was recorded
    out, langs = _fire(monkeypatch, tmp_path, [_ex(1, lang="js"), _ex(2, lang="go"), _ex(3)])
    assert langs == ["js", "go", "js"] and all(r == BLOCKED for r in out.values())


@pytest.mark.parametrize("other", [
    {"go.mod": "module x\n", "main.go": GO_MAIN}, {"package.json": '{"dependencies": {"fastify": "4"}}'}])
def test_newly_supported_stacks_do_not_take_over_older_exploits(monkeypatch, tmp_path, other):
    # guarded on Python before the stack was recorded, next to an app proofpatch did not support then
    _write_tree(tmp_path / "tree", {"requirements.txt": "flask\n", "app.py": "from flask import Flask\napp = Flask(__name__)\n"} | other)
    out, langs = _fire(monkeypatch, tmp_path, [_ex(1)])
    assert langs == ["python"] and out[1] == BLOCKED


def test_a_replaced_app_is_inconclusive_not_fixed(monkeypatch, tmp_path):
    _write_tree(tmp_path / "tree", {"go.mod": "module x\n", "main.go": GO_MAIN})
    out, langs = _fire(monkeypatch, tmp_path, [_ex(1, lang="js")])
    assert langs == [] and out[1]["works"] is None
    from proofpatch import guard as G
    assert G.verdict(WORKS, out[1]) == INCONCLUSIVE


def test_a_pr_that_changes_the_go_main_package_is_inconclusive(tmp_path):
    from proofpatch.guard import _go_entry_moved
    _write_tree(tmp_path / "a", {"go.mod": "module x\n", "cmd/web/main.go": GO_MAIN})
    _write_tree(tmp_path / "b", {"go.mod": "module x\n", "cmd/web/main.go": GO_MAIN, "cmd/admin/main.go": GO_MAIN})
    assert _go_entry_moved(_ex(1, lang="go"), tmp_path / "a", tmp_path / "b")
    assert not _go_entry_moved(_ex(1, lang="go"), tmp_path / "a", tmp_path / "a")
    assert not _go_entry_moved(_ex(1, lang="js"), tmp_path / "a", tmp_path / "b")


def test_an_unrelated_go_main_does_not_move_a_dockerfile_entry(tmp_path):
    from proofpatch.gobuild import go_packages
    from proofpatch.guard import _go_entry_moved
    df = ("FROM golang:1.22\nCOPY . .\n# go build ./cmd/old\n"
          "RUN go mod download && CGO_ENABLED=0 go build -ldflags=-s \\\n  -o /app/web ./cmd/web\nCMD [\"/app/web\"]\n")
    base = {"go.mod": "module x\n", "cmd/web/main.go": GO_MAIN, "Dockerfile": df}
    _write_tree(tmp_path / "a", base)
    _write_tree(tmp_path / "b", base | {"cmd/admin/main.go": GO_MAIN})
    _write_tree(tmp_path / "c", base | {"Dockerfile": df.replace("./cmd/web", "./cmd/admin"),
                                        "cmd/admin/main.go": GO_MAIN})
    assert go_packages(tmp_path / "a") == ("cmd/web",)
    assert not _go_entry_moved(_ex(1, lang="go"), tmp_path / "a", tmp_path / "b")
    assert _go_entry_moved(_ex(1, lang="go"), tmp_path / "a", tmp_path / "c")


def test_the_replay_stack_is_part_of_the_cache_generation():
    from proofpatch.db import Store
    plan = {"steps": [{"path": "/"}], "marker": "m"}
    legacy = Store.plan_hash(plan, [])
    assert legacy == Store.plan_hash(plan | {"lang": ""}, [])  # stored generations stay valid
    js, go = Store.plan_hash(plan | {"lang": "js"}, []), Store.plan_hash(plan | {"lang": "go"}, [])
    assert len({legacy, js, go}) == 3 and js == Store.plan_hash(plan | {"lang": "js"}, [])


@pytest.mark.parametrize("dockerfile, want", [
    ("FROM golang\nWORKDIR /app\nCOPY . .\nRUN cd cmd/web && go build -o /app/server .", ("cmd/web",)),
    ("FROM golang\nWORKDIR /app\nCOPY . .\nWORKDIR cmd/web\nRUN go build -o /server", ("cmd/web",)),
    ("FROM golang\nWORKDIR /app\nCOPY . .\nRUN (cd cmd/admin && go vet .) && go build ./cmd/web", ("cmd/web",)),
    ("FROM golang\nWORKDIR /app\nCOPY cmd/web .\nRUN go build -C /app -o /server .", ("cmd/web",)),
    ("FROM golang\nCOPY *.go go.mod ./\nRUN go build -o /server main.go", ("main.go",)),
    ("FROM golang AS src\nWORKDIR /app\nCOPY . .\nFROM src AS b\nRUN go build ./cmd/web\n"
     "FROM alpine\nCOPY --from=b /app/web /web", ("cmd/web",)),
    # values of other flags are not packages
    ("FROM golang\nCOPY . .\nRUN go build -modfile ./old.mod -overlay ./o.json -ldflags '-s -w -X a=./b' "
     "-o ./bin/x ./cmd/web > ./build.log", ("cmd/web",)),
    ("FROM golang\nCOPY . .\nRUN go install example.com/tool@v1 && GOOS=$(go env GOOS) go build ./cmd/web", ("cmd/web",)),
    ("FROM golang\nCOPY . .\nCMD [\"go\", \"run\", \"./cmd/web\", \"./config.yml\"]", ("cmd/web",)),
    ("FROM golang\nCOPY . .\nRUN [\"sh\", \"-c\", \"cd cmd/web && go build .\"]", ("cmd/web",)),
])
def test_go_packages_are_resolved_to_repository_paths(tmp_path, dockerfile, want):
    from proofpatch.gobuild import go_packages
    _write_tree(tmp_path / "a", {"go.mod": "module x\n", "cmd/web/main.go": GO_MAIN, "Dockerfile": dockerfile + "\n"})
    assert go_packages(tmp_path / "a") == want


@pytest.mark.parametrize("step", [
    "ARG SVC=web\nRUN go build ./cmd/$SVC",
    "ARG SVC=web\nRUN cd cmd/$SVC && go build .",
    "RUN sh -c 'cd cmd/web && go build .'",
    "RUN if true; then cd cmd/web; fi; go build .",
    "RUN go build -o $(pwd)/web ./cmd/web",
    "RUN cd /elsewhere && go build .",
    "RUN make web",
    "RUN echo 'unbalanced && go build ./cmd/web",
])
def test_an_unresolved_go_build_is_the_same_only_while_the_dockerfile_is(tmp_path, step):
    from proofpatch.guard import _go_entry_moved
    df = f"FROM golang\nWORKDIR /app\nCOPY . .\n{step}\n"
    base = {"go.mod": "module x\n", "cmd/web/main.go": GO_MAIN, "Dockerfile": df}
    _write_tree(tmp_path / "a", base)
    _write_tree(tmp_path / "b", base | {"cmd/admin/main.go": GO_MAIN, "Dockerfile": "# a comment\n" + df})
    _write_tree(tmp_path / "c", base | {"Dockerfile": df.replace("web", "admin").replace("/elsewhere", "/other")})
    assert not _go_entry_moved(_ex(1, lang="go"), tmp_path / "a", tmp_path / "b")
    assert _go_entry_moved(_ex(1, lang="go"), tmp_path / "a", tmp_path / "c")


@pytest.mark.parametrize("before, after, moved", [
    ("cd cmd/web && go build .", "cd cmd/admin && go build .", True),
    ("go build -modfile ./old.mod ./cmd/web", "go build -modfile ./new.mod ./cmd/web", False),
    ("cd cmd/web && go build .", "go build ./cmd/web", False),
])
def test_a_go_entry_moves_with_its_directory_not_its_flags(tmp_path, before, after, moved):
    from proofpatch.guard import _go_entry_moved
    for side, cmd in (("a", before), ("b", after)):
        _write_tree(tmp_path / side, {"go.mod": "module x\n", "cmd/web/main.go": GO_MAIN, "cmd/admin/main.go": GO_MAIN,
                                      "Dockerfile": f"FROM golang\nCOPY . .\nRUN {cmd}\n"})
    assert _go_entry_moved(_ex(1, lang="go"), tmp_path / "a", tmp_path / "b") is moved


@pytest.mark.parametrize("step", ["RUN go build //x", "CMD [1, 2]\nRUN go build .", "COPY\nRUN go build .", "FROM",
                                  "COPY [\nRUN go build .", "WORKDIR //a\nRUN go build .", "RUN --mount=x"])
def test_a_malformed_dockerfile_is_unresolved(tmp_path, step):
    from proofpatch.gobuild import go_packages
    _write_tree(tmp_path / "a", {"go.mod": "module x\n", "Dockerfile": f"FROM golang\nCOPY . /src\n{step}\n"})
    assert go_packages(tmp_path / "a")[0] == "unresolved"


@pytest.mark.parametrize("copies", [
    "COPY cmd/web/main.go ./\nCOPY cmd/admin/main.go ./",
    "COPY cmd/web/main.go /app/main.go\nCOPY cmd/admin/ ./",
    "COPY cmd/web/ ./\nCOPY cmd/admin/ ./",
    "COPY . .\nCOPY cmd/admin/main.go ./",
    "COPY cmd/web/main.go ./\nCOPY --from=other /out ./",
    "COPY cmd/web/main.go ./\nADD https://example.com/main.go ./",
])
def test_a_go_source_overwritten_by_a_later_copy_is_unresolved(tmp_path, copies):
    from proofpatch.gobuild import go_packages
    _write_tree(tmp_path / "a", {"go.mod": "module x\n", "cmd/web/main.go": GO_MAIN, "cmd/admin/main.go": GO_MAIN,
                                 "main.go": GO_MAIN,
                                 "Dockerfile": f"FROM golang\nWORKDIR /app\n{copies}\nRUN go build -o /s ./main.go\n"})
    assert go_packages(tmp_path / "a")[0] == "unresolved"


@pytest.mark.parametrize("copies", [
    "COPY go.mod ./\nCOPY cmd ./cmd\nCOPY internal ./internal\nCOPY *.go ./",
    "COPY cmd ./cmd\nCOPY . .",
    "COPY . .\nCOPY cmd ./cmd\nCOPY --from=css /out ./static",
])
def test_copies_that_agree_are_still_resolved(tmp_path, copies):
    from proofpatch.gobuild import go_packages
    _write_tree(tmp_path / "a", {"go.mod": "module x\n", "doc.go": "package x\n", "cmd/web/main.go": GO_MAIN,
                                 "internal/a.go": "package internal\n",
                                 "Dockerfile": f"FROM golang\nWORKDIR /app\n{copies}\nRUN go build ./cmd/web\n"})
    assert go_packages(tmp_path / "a") == ("cmd/web",)


@pytest.mark.parametrize("tail", ["", " # compile web", " # go build ./cmd/admin", " 2>&1", " 2> build.log", " > log 2>&1",
                                  " -ldflags='-X a=b#c'", " && echo '# done' && ls", " -p 2 > log", " -p '2'>log"])
def test_comments_and_redirections_are_not_go_packages(tmp_path, tail):
    from proofpatch.gobuild import go_packages
    cmd = f"go build{tail} ./cmd/web" if tail.startswith(" -") else f"go build ./cmd/web{tail}"
    _write_tree(tmp_path / "a", {"go.mod": "module x\n", "cmd/web/main.go": GO_MAIN,
                                 "Dockerfile": f"FROM golang\nCOPY . .\nRUN {cmd}\n"})
    assert go_packages(tmp_path / "a") == ("cmd/web",)


def test_guard_and_sandbox_pick_the_same_go_package(tmp_path):
    # `dist` and the like are not copied into the sandbox, so a main package there is never the one built
    from proofpatch.gobuild import go_packages
    from proofpatch.guard import _go_entry_moved
    from proofpatch.sandbox import copy_source
    skipped = {f"dist/cmd/f{i:03}.go": "package main\n" for i in range(401)}  # must not use up the scan either
    base = {"go.mod": "module x\n", "dist/cmd/aaa/main.go": GO_MAIN, **skipped}
    _write_tree(tmp_path / "a", base | {"service/web/main.go": GO_MAIN})
    _write_tree(tmp_path / "b", base | {"service/admin/main.go": GO_MAIN})
    assert go_packages(tmp_path / "a") == go_packages(copy_source(tmp_path / "a", tmp_path / "copy")) == ("service/web",)
    assert _go_entry_moved(_ex(1, lang="go"), tmp_path / "a", tmp_path / "b")
