"""Offline tests for the web worker: request rules, one run at a time, public-mode limits, the SSE
stream (live and replayed), and the gallery. The pipeline is faked: no Docker, no Nexus credits."""
import json
import shutil
import threading
import time

import pytest
from fastapi.testclient import TestClient

from proofpatch.config import Settings
from proofpatch.pull_request import PullRequestError
from proofpatch.server import create_app

FINDING = {"path": {"id": "P1", "file": "server.js", "route": "/login", "method": "POST", "handler_line": 18,
                    "sources": [{"expr": "req.body.username", "line": 19}], "via": "", "lines": [22],
                    "sink": {"kind": "sql", "call": "db.prepare", "line": 22, "dynamic": True, "file": ""}},
           "exploitable": True, "parsed": True, "score": 10, "vuln_type": "SQL injection", "reason": "string SQL"}


def fake_audit(gate: threading.Event | None = None, fail: bool = False, calls: list | None = None):
    def audit(src, settings, *, code=None, mode="full", exploit=True, patch=True, run_dir=None, emit=None,
              label=None, prebuilt=None, remote=False, **_):
        if calls is not None:
            calls.append({"src": src, "code": code, "mode": mode, "label": label, "prebuilt": prebuilt,
                          "remote": remote})
        emit("step", step="ingest", status="start")
        emit("model", step="triage", model="fake-model-1", latency_s=0.1)
        if gate:
            gate.wait(5)
        if fail:
            raise RuntimeError("boom")
        result = {"source": label or src or "pasted code", "mode": mode, "files": 1, "truncated": False, "candidates": 1,
                  "triaged": 1, "findings": [FINDING], "run_dir": str(run_dir),
                  "exploit": {"proven": {"finding_id": "P1", "proof": "marker"}, "patch": {"fixed": True}},
                  "report": {"prose": {"summary": "fixed it"}, "path": str(run_dir / "report.md")}}
        (run_dir / "result.json").write_text(json.dumps(result))
        (run_dir / "report.md").write_text("# report")
        return result
    return audit


@pytest.fixture
def make(tmp_path, monkeypatch):
    def _make(public=False, sandbox=True, remote_sandbox=False, **kw):
        s = Settings("k", "https://x.test/v1", "auto", 200, tmp_path / "runs")
        s.runs_dir.mkdir(exist_ok=True)
        return TestClient(create_app(s, audit=fake_audit(**kw), sandbox_available=lambda: sandbox, public=public,
                                     remote_sandbox=remote_sandbox))
    return _make


def events(client, run_id, last_id=None):
    headers = {"Last-Event-ID": str(last_id)} if last_id is not None else {}
    with client.stream("GET", f"/runs/{run_id}/events", headers=headers) as r:
        assert r.status_code == 200
        text = "".join(r.iter_text())
    out = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(":"))
        if "event" in fields:
            out.append((fields["event"], json.loads(fields["data"]), int(fields["id"])))
    return out


def test_full_run_streams_steps_models_and_done(make, tmp_path):
    c = make()
    r = c.post("/runs", json={"source": str(tmp_path)})
    assert r.status_code == 202 and r.json()["mode"] == "full"
    rid = r.json()["run_id"]
    evs = events(c, rid)
    names = [e[0] for e in evs]
    assert names == ["run", "step", "model", "done"]
    assert evs[2][1]["model"] == "fake-model-1"
    done = evs[-1][1]
    assert done["fixed"] and done["proof"] == "marker" and done["proven"]["tags"]["cwe"]["id"] == "CWE-89"
    # replay after a reconnect skips what the page already has
    assert [e[0] for e in events(c, rid, last_id=1)] == ["model", "done"]


def test_finished_run_replays_from_disk_and_shows_in_gallery(make, tmp_path):
    c = make()
    rid = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    events(c, rid)
    fresh = make()  # a new worker process: nothing in memory
    assert [e[0] for e in events(fresh, rid)] == ["run", "step", "model", "done"]
    got = fresh.get(f"/runs/{rid}").json()
    assert got["report_markdown"] == "# report" and "run_dir" not in got["result"]
    assert "path" not in got["result"]["report"]
    gallery = fresh.get("/runs").json()
    assert gallery[0]["run_id"] == rid and gallery[0]["summary"] == "fixed it"
    assert gallery[0]["replayable"] is True


def test_paste_is_always_reason_mode(make):
    calls = []
    c = make(calls=calls)
    r = c.post("/runs", json={"code": "app.get('/x', (req, res) => eval(req.query.a))", "mode": "full"})
    assert r.json()["mode"] == "reason"
    events(c, r.json()["run_id"])
    assert calls[0]["mode"] == "reason" and calls[0]["src"] is None


def test_input_rules(make, tmp_path):
    c = make()
    assert c.post("/runs", json={}).status_code == 422
    assert c.post("/runs", json={"source": "x", "code": "y"}).status_code == 422
    assert c.post("/runs", json={"code": "   "}).status_code == 422
    assert c.post("/runs", json={"source": "https://gitlab.com/a/b"}).status_code == 400
    assert c.post("/runs", json={"source": str(tmp_path / "missing")}).status_code == 400
    assert c.get("/runs/../../etc/passwd").status_code == 404
    assert c.get("/runs/not-a-run").status_code == 404


def test_github_urls_accepted(make):
    calls = []
    c = make(calls=calls)
    for url in ("https://github.com/OWASP/NodeGoat", "https://github.com/OWASP/NodeGoat.git",
                "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express"):
        r = c.post("/runs", json={"source": url})
        assert r.status_code == 202, (url, r.text)
        events(c, r.json()["run_id"])


def test_every_event_carries_the_worker_clock(make, tmp_path):
    c = make()
    rid = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    events(c, rid)
    before = time.time()
    replayed = events(c, rid)  # `t` stays when it happened; `now` is when it was sent
    assert replayed and all(d["t"] <= before <= d["now"] <= time.time() for _, d, _ in replayed)


def test_one_run_at_a_time(make, tmp_path):
    gate = threading.Event()
    c = make(gate=gate)
    first = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    busy = c.post("/runs", json={"source": str(tmp_path)})
    assert busy.status_code == 409 and busy.json()["detail"]["run_id"] == first
    assert c.get(f"/runs/{first}").status_code == 425  # not finished yet
    gate.set()
    events(c, first)
    assert c.post("/runs", json={"source": str(tmp_path)}).status_code == 202


def test_public_worker_never_gives_out_the_active_run_id(make, tmp_path):
    gate = threading.Event()
    c = make(gate=gate, public=True)
    url = "https://github.com/OWASP/NodeGoat"
    first = c.post("/runs", json={"source": url}).json()["run_id"]
    try:
        health, refused = c.get("/health"), c.post("/runs", json={"source": url})
        assert health.json()["busy"] == "run" and first not in health.text
        assert refused.status_code == 409 and first not in refused.text
        assert refused.json()["detail"]["message"] == "a run is already in progress"
        assert len(first.rsplit("-", 1)[1]) == 32  # too long to guess from the start time
    finally:
        gate.set()
    assert events(c, first)[-1][0] == "done"  # whoever has the link can still open it


def test_pipeline_error_becomes_error_event_and_frees_the_worker(make, tmp_path):
    c = make(fail=True)
    rid = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    evs = events(c, rid)
    assert evs[-1][0] == "error" and "RuntimeError: boom" in evs[-1][1]["message"]
    assert c.get("/health").json()["busy"] is None


def test_health_reports_the_active_run_limits(make, monkeypatch):
    assert make().get("/health").json()["limits"] == {"runs_per_hour": 5, "full_runs_per_hour": 2, "full_runs_per_day": 30,
                                                       "guard_checks_per_hour": 6, "guard_checks_per_day": 40}
    monkeypatch.setattr("proofpatch.server.RUNS_PER_HOUR", 10)
    monkeypatch.setattr("proofpatch.server.FULL_RUNS_PER_HOUR", 10)
    monkeypatch.setattr("proofpatch.server.FULL_RUNS_PER_DAY", 100)
    h = make(public=True).get("/health").json()
    assert h["limits"] == {"runs_per_hour": 10, "full_runs_per_hour": 10, "full_runs_per_day": 100,
                           "guard_checks_per_hour": 6, "guard_checks_per_day": 40}


def test_full_mode_needs_docker(make, tmp_path):
    c = make(sandbox=False)
    assert c.post("/runs", json={"source": str(tmp_path)}).status_code == 503
    assert c.post("/runs", json={"source": str(tmp_path), "mode": "reason"}).status_code == 202


@pytest.fixture
def prepared(tmp_path, monkeypatch):
    """One prepared target on this 'server', standing in for the real allowlist."""
    from proofpatch import targets
    path = tmp_path / "prepared" / "demo"
    path.mkdir(parents=True)
    (path / "package.json").write_text("{}")
    t = targets.AllowedTarget("demo", "Demo app", ("https://github.com/acme/demo/tree/main/app",), path, "/app")
    monkeypatch.setattr(targets, "ALLOWED", (t,))
    monkeypatch.setattr(targets, "image_ready", lambda _t: True)  # its image is built on this "server"
    return t


def test_public_mode_reasons_only_github_only_and_rate_limited(make, tmp_path, monkeypatch, prepared):
    monkeypatch.setattr("proofpatch.server.RUNS_PER_HOUR", 2)
    calls = []
    c = make(public=True, calls=calls)
    h = c.get("/health").json()
    assert h["public"] and h["sandbox"] and h["full_sources"] == [
        {"label": "Demo app", "url": "https://github.com/acme/demo/tree/main/app"}]
    assert c.post("/runs", json={"source": str(tmp_path)}).status_code == 400  # no local paths
    for _ in range(2):  # a repo that is not prepared is reasoning only, even when full is asked for
        r = c.post("/runs", json={"source": "https://github.com/OWASP/NodeGoat", "mode": "full"})
        assert r.status_code == 202 and r.json()["mode"] == "reason"
        events(c, r.json()["run_id"])
    assert c.post("/runs", json={"source": "https://github.com/OWASP/NodeGoat"}).status_code == 429
    assert {x["mode"] for x in calls} == {"reason"}


def test_public_mode_runs_only_prepared_targets_in_the_sandbox(make, prepared, monkeypatch):
    monkeypatch.setattr("proofpatch.server.FULL_RUNS_PER_HOUR", 1)
    calls = []
    c = make(public=True, calls=calls)
    # case, a trailing slash and .git don't matter
    r = c.post("/runs", json={"source": "https://GitHub.com/acme/demo/tree/main/app/", "mode": "full"})
    assert r.status_code == 202 and r.json()["mode"] == "full"
    evs = events(c, r.json()["run_id"])
    # built from the prepared copy on the server, but labelled with the public URL
    assert calls[-1] == {"src": str(prepared.path), "code": None, "mode": "full",
                         "label": "https://github.com/acme/demo/tree/main/app",
                         "prebuilt": {"image": "proofpatch/cache:demo", "workdir": "/app", "user": "node"},
                         "remote": False}
    assert "prepared" not in json.dumps([e[1] for e in evs])  # the server path is never shown
    # second sandbox run this hour is refused; reasoning about the same repo is still allowed
    again = c.post("/runs", json={"source": "https://github.com/acme/demo/tree/main/app", "mode": "full"})
    assert again.status_code == 429 and "sandbox runs" in again.json()["detail"]
    r = c.post("/runs", json={"source": "https://github.com/acme/demo/tree/main/app", "mode": "reason"})
    assert r.status_code == 202 and r.json()["mode"] == "reason"


def test_public_daily_sandbox_cap_covers_all_visitors(make, prepared, monkeypatch):
    monkeypatch.setattr("proofpatch.server.FULL_RUNS_PER_DAY", 1)
    c = make(public=True)
    r = c.post("/runs", json={"source": prepared.urls[0], "mode": "full"})
    events(c, r.json()["run_id"])
    r = c.post("/runs", json={"source": prepared.urls[0], "mode": "full"})
    assert r.status_code == 429 and "used up" in r.json()["detail"]


def test_public_without_docker_or_preparation_reasons_only(make, prepared, monkeypatch):
    calls = []
    assert make(public=True, sandbox=False).get("/health").json()["sandbox"] is False
    c = make(public=True, sandbox=False, calls=calls)
    r = c.post("/runs", json={"source": prepared.urls[0], "mode": "full"})
    assert r.json()["mode"] == "reason"
    monkeypatch.setattr("proofpatch.targets.image_ready", lambda _t: False)  # image not built here
    c = make(public=True, calls=calls)
    assert c.get("/health").json()["full_sources"] == []
    assert c.post("/runs", json={"source": prepared.urls[0], "mode": "full"}).json()["mode"] == "reason"


def test_run_time_limit_stops_the_run_and_frees_the_worker(make, tmp_path, monkeypatch):
    monkeypatch.setattr("proofpatch.server.RUN_TIMEOUT_S", 1)
    monkeypatch.setattr("proofpatch.server.time.time", iter([0, 0, 0, 0, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5]).__next__)
    c = make()
    rid = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    evs = events(c, rid)
    assert evs[-1][0] == "error" and "limit" in evs[-1][1]["message"]
    assert c.get("/health").json()["busy"] is None


class FakePullRequests:
    def __init__(self):
        self.calls = []

    def open(self, run_id, result, session_token, title=None, base=None):
        self.calls.append({"run_id": run_id, "result": result, "token": session_token, "title": title, "base": base})
        if session_token != "good-token":
            raise PullRequestError(401, "sign in again")
        exploit = result.get("exploit") or {}
        patch = exploit.get("patch") or {}
        if result.get("source") == "pasted code" or (exploit.get("proven") or {}).get("proof") != "marker" \
                or patch.get("fixed") is not True or not str(patch.get("diff") or "").strip():
            raise PullRequestError(400, "run is not eligible")
        if result.get("stale"):
            raise PullRequestError(409, "stale context")
        if result.get("outage"):
            raise RuntimeError("private upstream detail")
        return {"url": "https://github.com/acme/demo/pull/12", "number": 12,
                "branch": f"proofpatch/{run_id}", "base": base or "main"}


@pytest.fixture
def pr_worker(tmp_path):
    run_id = "20261222-010203-abcd"
    run_dir = tmp_path / "runs" / run_id
    run_dir.mkdir(parents=True)
    result = {"source": "https://github.com/acme/demo", "mode": "full", "files": 1, "findings": [FINDING],
              "run_dir": "/private/worker/path", "exploit": {"proven": {"finding_id": "P1", "proof": "marker"},
              "patch": {"fixed": True, "diff": "--- a/server.js\n+++ b/server.js\n@@ -1 +1 @@\n-old\n+new\n",
                        "files": ["server.js"]}}}
    path = run_dir / "result.json"
    path.write_text(json.dumps(result))
    service = FakePullRequests()
    settings = Settings("k", "https://x.test/v1", "auto", 200, tmp_path / "runs")
    client = TestClient(create_app(settings, audit=fake_audit(), sandbox_available=lambda: True,
                                   guard_setup=None, pull_request_service=service))

    def update(**changes):
        path.write_text(json.dumps(result | changes))

    return client, service, run_id, update


def test_pull_request_requires_bearer_token(pr_worker):
    client, _, run_id, _ = pr_worker
    assert client.post(f"/runs/{run_id}/pull-request", json={}).status_code == 401
    assert client.post(f"/runs/{run_id}/pull-request", json={},
                       headers={"Authorization": "Basic nope"}).status_code == 401
    assert client.post(f"/runs/{run_id}/pull-request", json={},
                       headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_pull_request_requires_configuration(tmp_path):
    settings = Settings("k", "https://x.test/v1", "auto", 200, tmp_path / "runs")
    client = TestClient(create_app(settings, audit=fake_audit(), sandbox_available=lambda: True, guard_setup=None))
    assert client.post("/runs/20261222-010203-abcd/pull-request", json={},
                       headers={"Authorization": "Bearer good-token"}).status_code == 503


def test_pull_request_opens_for_authenticated_collaborator(pr_worker):
    client, service, run_id, _ = pr_worker
    response = client.post(f"/runs/{run_id}/pull-request", json={"title": "fix(security): sql", "base": "main"},
                           headers={"Authorization": "Bearer good-token"})
    assert response.status_code == 201 and response.json()["number"] == 12
    assert service.calls[0]["token"] == "good-token" and service.calls[0]["title"] == "fix(security): sql"
    assert "run_dir" not in service.calls[0]["result"]


def test_pull_request_rejects_ineligible_run_and_missing_run(pr_worker):
    client, _, run_id, update = pr_worker
    headers = {"Authorization": "Bearer good-token"}
    for change in ({"source": "pasted code"},
                   {"exploit": {"proven": {"finding_id": "P1", "proof": "judged"},
                                "patch": {"fixed": True, "diff": "x"}}},
                   {"exploit": {"proven": {"finding_id": "P1", "proof": "marker"},
                                "patch": {"fixed": False, "diff": "x"}}}):
        update(**change)
        assert client.post(f"/runs/{run_id}/pull-request", json={}, headers=headers).status_code == 400
    assert client.post("/runs/20261222-999999-abcd/pull-request", json={}, headers=headers).status_code == 404


def test_pull_request_maps_stale_context_to_409(pr_worker):
    client, _, run_id, update = pr_worker
    update(stale=True)
    response = client.post(f"/runs/{run_id}/pull-request", json={}, headers={"Authorization": "Bearer good-token"})
    assert response.status_code == 409 and response.json()["detail"] == "stale context"
    update(stale=False, outage=True)
    response = client.post(f"/runs/{run_id}/pull-request", json={}, headers={"Authorization": "Bearer good-token"})
    assert response.status_code == 502 and "private upstream detail" not in response.text


def test_cors_preflight_allows_authorization_from_the_frontend(pr_worker):
    client, _, _, _ = pr_worker
    response = client.options("/runs/20261222-010203-abcd/pull-request", headers={
        "Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "Authorization"})
    assert response.status_code == 200
    assert "authorization" in response.headers["access-control-allow-headers"].lower()


def test_health_reports_pull_request_capability(pr_worker, tmp_path):
    client, _, _, _ = pr_worker
    assert client.get("/health").json()["pull_requests"] is True
    settings = Settings("k", "https://x.test/v1", "auto", 200, tmp_path / "other-runs")
    unconfigured = TestClient(create_app(settings, audit=fake_audit(), sandbox_available=lambda: True, guard_setup=None))
    assert unconfigured.get("/health").json()["pull_requests"] is False


def test_featured_gallery_runs_listed_first_and_only_ones_public(make, tmp_path):
    # a run made locally, then copied into the committed gallery folder
    local = make()
    rid = local.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    events(local, rid)
    other = local.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    events(local, other)
    gallery = tmp_path / "gallery"
    (gallery / rid).mkdir(parents=True)
    for name in ("events.jsonl", "result.json", "report.md"):
        (gallery / rid / name).write_bytes((tmp_path / "runs" / rid / name).read_bytes())
    shutil.rmtree(tmp_path / "runs" / rid)

    def worker(public):
        s = Settings("k", "https://x.test/v1", "auto", 200, tmp_path / "runs", gallery_dir=gallery)
        return TestClient(create_app(s, audit=fake_audit(), sandbox_available=lambda: True, public=public))

    listed = worker(False).get("/runs").json()
    assert [(r["run_id"], r["featured"]) for r in listed] == [(rid, True), (other, False)]
    pub = worker(True)
    assert [r["run_id"] for r in pub.get("/runs").json()] == [rid]  # visitors never see local runs
    assert [e[0] for e in events(pub, rid)] == ["run", "step", "model", "done"]  # replays from gallery/
    assert pub.get(f"/runs/{rid}").json()["report_markdown"] == "# report"


def test_remote_sandboxes_let_the_public_worker_prove_any_public_repo(make, prepared, monkeypatch):
    calls = []
    c = make(public=True, remote_sandbox=True, calls=calls)
    h = c.get("/health").json()
    assert h["remote_sandbox"] is True and h["sandbox"] is True
    # any other public repo: full run on a throwaway sandbox, from its URL
    r = c.post("/runs", json={"source": "https://github.com/OWASP/NodeGoat", "mode": "full"})
    assert r.json()["mode"] == "full"
    events(c, r.json()["run_id"])
    assert calls[-1] == {"src": "https://github.com/OWASP/NodeGoat", "code": None, "mode": "full",
                         "label": None, "prebuilt": None, "remote": True}
    # a prepared example still runs on the worker, from its prepared image
    r = c.post("/runs", json={"source": prepared.urls[0], "mode": "full"})
    events(c, r.json()["run_id"])
    assert calls[-1]["remote"] is False and calls[-1]["prebuilt"]
    # sandbox runs share the per-visitor limit (2 an hour by default)
    r = c.post("/runs", json={"source": "https://github.com/OWASP/NodeGoat", "mode": "full"})
    assert r.status_code == 429


def test_remote_sandboxes_never_run_pasted_code(make):
    calls = []
    c = make(public=True, remote_sandbox=True, calls=calls)
    r = c.post("/runs", json={"code": "app.get('/x', (req, res) => eval(req.query.q));", "mode": "full"})
    events(c, r.json()["run_id"])
    assert r.json()["mode"] == "reason" and calls[-1]["remote"] is False


def test_remote_sandboxes_are_off_unless_public(make, tmp_path):
    h = make(public=False, remote_sandbox=True).get("/health").json()
    assert h["remote_sandbox"] is False


# --- draining: a deploy holds new runs without killing the ones in progress --------------------
def test_draining_flag_reports_in_health_and_refuses_new_runs(make, tmp_path, monkeypatch):
    drain = tmp_path / "draining"
    drain.write_text("deploy 2026-12-16T00:00:00Z")
    monkeypatch.setenv("DRAIN_FILE", str(drain))
    c = make()
    h = c.get("/health").json()
    assert h["draining"] == "deploy 2026-12-16T00:00:00Z" and h["ok"]
    r = c.post("/runs", json={"source": str(tmp_path)})
    assert r.status_code == 503 and "updating" in r.json()["detail"].lower()
    drain.unlink()
    assert c.get("/health").json()["draining"] is None
    gate = threading.Event()
    c2 = make(gate=gate)
    r2 = c2.post("/runs", json={"source": str(tmp_path)})
    assert r2.status_code == 202  # runs work again once the flag is gone
    gate.set()
    events(c2, r2.json()["run_id"])


def test_gallery_lists_model_spend_from_routing_log(make, tmp_path):
    c = make()
    rid = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    events(c, rid)
    log = tmp_path / "runs" / rid / "routing.jsonl"
    log.write_text("\n".join(json.dumps(r) for r in [
        {"step": "triage", "model": "m1", "usage": {"cost": 0.001}},
        {"step": "exploit", "model": "m2", "usage": {"cost": 0.0025}},
        {"step": "patch", "model": "m2", "usage": None},     # no usage: counted as a call, no cost
        {"step": "report", "model": "m3"},
    ]) + "\n\nnot json\n")                                    # blank and broken lines are skipped
    run = next(r for r in c.get("/runs").json() if r["run_id"] == rid)
    assert run["spend"] == {"calls": 4, "cost_usd": 0.0035}


def test_gallery_spend_is_null_without_a_routing_log(make, tmp_path):
    c = make()
    rid = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    events(c, rid)
    run = next(r for r in c.get("/runs").json() if r["run_id"] == rid)
    assert run["spend"] is None


def test_gallery_spend_survives_a_bad_routing_log_and_odd_usage(make, tmp_path):
    c = make()
    bad = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    events(c, bad)
    (tmp_path / "runs" / bad / "routing.jsonl").write_bytes(b"\xff\xfe not utf-8\n")
    odd = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
    events(c, odd)
    (tmp_path / "runs" / odd / "routing.jsonl").write_text(json.dumps({"step": "triage", "usage": "oops"}) + "\n")
    listed = {r["run_id"]: r for r in c.get("/runs").json()}
    assert bad in listed and listed[bad]["spend"] is None        # listed, spend unavailable
    assert odd in listed and listed[odd]["spend"] == {"calls": 1, "cost_usd": 0.0}


def test_gallery_spend_is_only_read_for_returned_runs(make, tmp_path, monkeypatch):
    import proofpatch.server as server
    c = make()
    for _ in range(3):
        rid = c.post("/runs", json={"source": str(tmp_path)}).json()["run_id"]
        events(c, rid)
        (tmp_path / "runs" / rid / "routing.jsonl").write_text(json.dumps({"usage": {"cost": 0.01}}) + "\n")
    seen = []
    real = server.model_spend
    monkeypatch.setattr(server, "model_spend", lambda d: seen.append(d.name) or real(d))
    page = c.get("/runs?limit=1").json()
    assert len(page) == 1 and page[0]["spend"] == {"calls": 1, "cost_usd": 0.01}
    assert seen == [page[0]["run_id"]]  # the routing log is read only for the run on the page
