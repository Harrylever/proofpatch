"""Task 11: nonce-bound markers, patch verification bundle (payload variants, regression, diff
review), outcome classification separating blocked_original_payload from root_cause_verified, and
distinguishing sandbox failure from exploit failure."""
import json
import shutil

import pytest

from proofpatch import exploit as exploit_mod
from proofpatch import patch as patch_mod
from proofpatch import pipeline
from proofpatch.exploit import prove
from proofpatch.ingest import IngestResult
from proofpatch.patch import patch_and_reprove
from proofpatch.sandbox import SandboxError, TargetSpec
from proofpatch.verification import classify_outcome, payload_variants
from test_exploit import FINDING, SQLI_PLAN, FakeSandbox, scripted_nexus

ADMIN = '{"ok":true,"users":[{"id":2,"username":"admin","role":"admin"}]}'
ALICE = '{"ok":true,"users":[{"id":1,"username":"alice","role":"user"}]}'
DENIED = '{"error":"invalid credentials"}'

TARGET = __import__("pathlib").Path(__file__).resolve().parents[2] / "targets" / "vuln-express"
VULN = "const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;\n  try {\n    const rows = db.prepare(sql).all();"
FIXED = "const sql = 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';\n  try {\n    const rows = db.prepare(sql).all(username, password);"
CHECK = {"steps": [{"method": "POST", "path": "/login", "body": {"username": "alice", "password": "correct-horse"}}],
         "marker": '"role":"user"'}
GOOD_FIX = {"edits": [{"file": "server.js", "find": VULN, "replace": FIXED}],
            "explanation": "parameterized query", "check": CHECK}
PLAN = {**SQLI_PLAN, "steps": [{"method": "POST", "path": "/login", "headers": {},
                                "body": {"username": "admin' --", "password": "x"}, "form": False}]}
PROVEN = {"finding_id": FINDING["path"]["id"], "plan": PLAN}


@pytest.fixture
def src(tmp_path):
    d = tmp_path / "src"
    shutil.copytree(TARGET, d, ignore=shutil.ignore_patterns("node_modules"))
    return d


class App:
    spec = TargetSpec(label="t", port=3000)

    def __init__(self, vulnerable=True, works=True):
        self.vulnerable, self.works = vulnerable, works

    def fire(self, steps):
        out = []
        for s in steps:
            u = (s.get("body") or {}).get("username", "")
            body = (ADMIN if self.vulnerable else DENIED) if "'" in u else (ALICE if self.works else DENIED)
            out.append({"method": s["method"], "path": s["path"], "status": 200, "body": body})
        return out

    def running(self): return True
    def restart(self): pass
    def logs(self, tail=60): return ""
    def __enter__(self): return self
    def __exit__(self, *a): pass


class PartialBlockApp(App):
    """Blocks the original payload but is still vulnerable to the SQL variants."""

    def fire(self, steps):
        out = []
        for s in steps:
            u = (s.get("body") or {}).get("username", "")
            if u == "admin' --":
                body = DENIED
            elif "'" in u or '"' in u:
                body = ADMIN
            else:
                body = ALICE
            out.append({"method": s["method"], "path": s["path"], "status": 200, "body": body})
        return out


def use_patched(monkeypatch, app):
    monkeypatch.setattr(patch_mod, "Sandbox", lambda path, spec: app)


# ---------- payload variants ----------

def test_sql_payload_variants_mutate_the_attack_value_and_keep_the_marker():
    variants = payload_variants(PLAN, "sql", [1])
    assert len(variants) == 5
    for v in variants:
        assert v["marker"] == PLAN["marker"]
        body = v["steps"][0]["body"]
        assert body["username"] != "admin' --" and body["password"] == "x"
        assert v["steps"][0]["path"] == "/login"


def test_eval_shell_and_path_variants_have_their_own_markers():
    ev = payload_variants({"steps": [{"method": "POST", "path": "/calc", "headers": {}, "body": {"expr": "7*191"}, "form": False}],
                           "marker": "1337"}, "eval", [1])
    assert [v["marker"] for v in ev] == ["1337", "1158", "2048", "1337"]
    assert ev[1]["steps"][0]["body"]["expr"] == "6*193"
    sh = payload_variants({"steps": [{"method": "GET", "path": "/ping?host=;id", "headers": {}, "body": None, "form": False}],
                           "marker": "uid="}, "shell", [1])
    assert len(sh) == 4 and all(v["marker"] in {"1337", "1158", "2048"} for v in sh)
    pa = payload_variants({"steps": [{"method": "GET", "path": "/files?f=../../etc/passwd", "headers": {}, "body": None, "form": False}],
                           "marker": "root:"}, "path", [1])
    assert len(pa) == 5 and all(any(tok in v["steps"][0]["path"] for tok in ("..%2f", "....//", "..\\", "%2e%2e"))
                                for v in pa)
    assert payload_variants(PLAN, "env_route", [1]) == []


def test_classify_outcome_separates_original_block_from_root_cause():
    review = {"route_usable": True, "diff_nonempty": True}
    assert classify_outcome({"exploit_blocked": True, "still_works": True, "payload_variants_blocked": True,
                             "diff_review": review}) == "root_cause_verified"
    assert classify_outcome({"exploit_blocked": True, "still_works": True, "payload_variants_blocked": False,
                             "diff_review": review}) == "blocked_original_payload"
    assert classify_outcome({"exploit_blocked": True, "still_works": False}) == "functional_regression_failed"
    assert classify_outcome({"exploit_blocked": False, "still_works": True}) == "exploit_still_reproduces"
    assert classify_outcome({"problem": "patched app did not run: image build failed"}) == "patch_build_failed"
    assert classify_outcome({"problem": "normal-use check fails on the original app"}) == "verification_inconclusive"


# ---------- patch verification bundle ----------

def test_patch_verified_at_root_cause_records_variants_regression_and_diff_review(tmp_path, src, monkeypatch):
    use_patched(monkeypatch, App(vulnerable=False, works=True))
    nx = scripted_nexus(tmp_path, [json.dumps(GOOD_FIX)])
    rec = patch_and_reprove(FINDING, PROVEN, App(), nx, src, ["server.js"], tmp_path / "work")
    assert rec["fixed"] and rec["outcome"] == "root_cause_verified" and rec["root_cause_verified"]
    assert rec["payload_variants_blocked"] and len(rec["payload_variants"]) == 5
    assert all(v["blocked"] for v in rec["payload_variants"])
    assert rec["regression"]["normal_use_passed"] and rec["regression"]["related_routes_tested"] is False
    assert rec["diff_review"]["route_usable"] and rec["diff_review"]["diff_nonempty"]
    assert rec["diff_review"]["files"] == ["server.js"]
    assert rec["not_tested"]


def test_patch_blocking_only_the_original_payload_is_not_root_cause_verified(tmp_path, src, monkeypatch):
    use_patched(monkeypatch, PartialBlockApp())
    nx = scripted_nexus(tmp_path / "x", [json.dumps(GOOD_FIX)])
    rec = patch_and_reprove(FINDING, PROVEN, App(), nx, src, ["server.js"], tmp_path / "work")
    assert rec["fixed"]  # the original payload is blocked and normal use works
    assert rec["outcome"] == "blocked_original_payload" and not rec["root_cause_verified"]
    assert not rec["payload_variants_blocked"]
    assert any(not v["blocked"] for v in rec["payload_variants"])


def test_patch_that_breaks_normal_use_is_functional_regression_failed(tmp_path, src, monkeypatch):
    use_patched(monkeypatch, App(vulnerable=False, works=False))
    nx = scripted_nexus(tmp_path, [json.dumps(GOOD_FIX)] * 2)
    rec = patch_and_reprove(FINDING, PROVEN, App(), nx, src, ["server.js"], tmp_path / "work")
    assert not rec["fixed"] and rec["outcome"] == "functional_regression_failed" and not rec["root_cause_verified"]


def test_patch_build_failure_is_patch_build_failed(tmp_path, src, monkeypatch):
    def broken(path, spec):
        raise SandboxError("image build failed: syntax error")
    monkeypatch.setattr(patch_mod, "Sandbox", broken)
    nx = scripted_nexus(tmp_path, [json.dumps(GOOD_FIX)] * 2)
    rec = patch_and_reprove(FINDING, PROVEN, App(), nx, src, ["server.js"], tmp_path / "work")
    assert not rec["fixed"] and rec["outcome"] == "patch_build_failed"


def test_report_renders_verification_outcome_and_not_tested(tmp_path):
    from proofpatch.report import build_report
    from test_report import RESULT
    result = json.loads(json.dumps(RESULT))
    result["exploit"]["patch"].update({"outcome": "root_cause_verified", "root_cause_verified": True,
                                       "payload_variants_blocked": True,
                                       "regression": {"normal_use_passed": True, "related_routes_tested": False},
                                       "diff_review": {"route_usable": True, "diff_nonempty": True},
                                       "not_tested": ["related routes/handlers sharing the root cause"]})
    result["verification"] = {"outcome": "root_cause_verified", "root_cause_verified": True,
                              "original_payload_blocked": True, "payload_variants_blocked": True,
                              "normal_use_passed": True, "route_still_usable": True,
                              "related_routes_tested": False,
                              "not_tested": ["related routes/handlers sharing the root cause"]}
    r = build_report(result, None)
    md = r["markdown"]
    assert "## Verification" in md and "root_cause_verified" in md
    assert "payload variants blocked: yes" in md and "Not tested: related routes" in md
    assert "- **Evidence state:** `fix_verified`" in md and "- **Fingerprint:** `" in md


# ---------- nonce-bound marker ----------

def test_nonce_bound_marker_is_recorded_when_marker_is_the_harness_result(tmp_path, monkeypatch):
    monkeypatch.setattr(exploit_mod, "nonce_challenge", lambda: {"a": 123, "b": 456, "result": "56088"})
    plan = {"steps": [{"method": "POST", "path": "/calc", "headers": {}, "body": {"expr": "123*456"}, "form": False}],
            "marker": "result=56088", "explanation": "server computes the challenge"}
    nx = scripted_nexus(tmp_path, [json.dumps(plan)])
    sb = FakeSandbox(["result=56088", "no marker"])  # attack response, then fresh baseline without the payload
    rec = prove(FINDING, sb, nx, TARGET, ["server.js"])
    assert rec["confirmed"] and rec["proof"] == "marker"
    assert rec["nonce_bound"] is True and rec["proof_binding"] == "nonce"
    assert rec["attempts"][0]["nonce_bound"] is True


def test_legacy_model_chosen_marker_is_labelled_marker_baseline(tmp_path):
    nx = scripted_nexus(tmp_path, [json.dumps(SQLI_PLAN)])
    sb = FakeSandbox(['{"users":[{"role":"admin"}]}', '{"error":"invalid credentials"}'])
    rec = prove(FINDING, sb, nx, TARGET, ["server.js"])
    assert rec["confirmed"] and rec["nonce_bound"] is False and rec["proof_binding"] == "marker_baseline"


def test_nonce_result_put_in_the_request_is_not_nonce_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(exploit_mod, "nonce_challenge", lambda: {"a": 123, "b": 456, "result": "56088"})
    spoof = {"steps": [{"method": "POST", "path": "/calc", "headers": {}, "body": {"expr": "56088"}, "form": False}],
             "marker": "result=56088", "explanation": "spoof"}
    nx = scripted_nexus(tmp_path, [json.dumps(spoof)])
    sb = FakeSandbox(["result=56088", "no marker"])
    rec = prove(FINDING, sb, nx, TARGET, ["server.js"])
    assert rec["nonce_bound"] is False and rec["proof_binding"] == "marker_baseline"


# ---------- sandbox failure vs exploit failure ----------

class ErrorSandbox(FakeSandbox):
    def fire(self, steps):
        return [{"error": "probe timed out after 60s"} for _ in steps]


def test_probe_timeout_is_a_sandbox_failure_not_an_exploit_result(tmp_path):
    nx = scripted_nexus(tmp_path, [json.dumps(SQLI_PLAN), json.dumps(SQLI_PLAN)])
    rec = prove(FINDING, ErrorSandbox([]), nx, TARGET, ["server.js"], attempts=1)
    assert not rec["confirmed"] and rec["failure_kind"] == "sandbox"
    assert rec["attempts"][0]["sandbox_failure"]


def test_exploit_not_working_is_distinguished_from_sandbox_failure(tmp_path):
    nx = scripted_nexus(tmp_path, [json.dumps(SQLI_PLAN), json.dumps({"confirmed": False, "reason": "401"})])
    rec = prove(FINDING, FakeSandbox(["invalid"]), nx, TARGET, ["server.js"], attempts=1)
    assert not rec["confirmed"] and rec["failure_kind"] == "exploit_not_proven"
    assert "sandbox_failure" not in rec["attempts"][0]


def test_pipeline_marks_sandbox_error_kind_on_build_failure(tmp_path, monkeypatch):
    class FailingSandbox:
        def __init__(self, *a, **k): ...
        def __enter__(self): raise SandboxError("image build failed: boom")
        def __exit__(self, *a): ...
    monkeypatch.setattr(pipeline, "Sandbox", FailingSandbox)
    ing = IngestResult(root=tmp_path, files=["app.js"], truncated=False)
    (tmp_path / "app.js").write_text("app.get('/x', (req,res)=>res.sendFile(req.query.f));")
    finding = {"parsed": True, "exploitable": True, "path": {"id": "P1", "file": "app.js", "route": "/x",
               "method": "GET", "handler_line": 1, "sources": [], "via": "",
               "sink": {"kind": "path", "call": "res.sendFile", "line": 1, "dynamic": True, "file": ""}}}
    out = pipeline.run_exploits([finding], ing, object(), tmp_path / "run", 1, patch=True)
    assert out["error_kind"] == "sandbox" and out["failure_kind"] is None


# ---------- related-route regression tests (open Task 11 item) ----------

class RouteStatusApp(App):
    def __init__(self, related_status=200, **kw):
        super().__init__(**kw)
        self.related_status = related_status

    def fire(self, steps):
        out = []
        for s in steps:
            if s["path"].startswith("/users/"):
                out.append({"method": s["method"], "path": s["path"], "status": self.related_status, "body": "ok"})
            else:
                out.extend(super().fire([s]))
        return out


def test_related_routes_sharing_the_root_cause_are_tested_and_pass(tmp_path, src, monkeypatch):
    use_patched(monkeypatch, RouteStatusApp(vulnerable=False, works=True))
    nx = scripted_nexus(tmp_path, [json.dumps(GOOD_FIX)])
    rec = patch_and_reprove(FINDING, PROVEN, App(), nx, src, ["server.js"], tmp_path / "work",
                            related_routes=[{"method": "GET", "route": "/users/:id"}])
    assert rec["outcome"] == "root_cause_verified" and rec["root_cause_verified"]
    assert rec["regression"]["related_routes_tested"] is True
    rel = rec["regression"]["related_routes"][0]
    assert rel["route"] == "GET /users/:id" and rel["probe"] == "/users/1" and rel["reachable"] is True
    assert rec["not_tested"] == []


def test_a_related_route_broken_by_the_patch_is_a_functional_regression(tmp_path, src, monkeypatch):
    use_patched(monkeypatch, RouteStatusApp(related_status=404, vulnerable=False, works=True))
    nx = scripted_nexus(tmp_path, [json.dumps(GOOD_FIX)])
    rec = patch_and_reprove(FINDING, PROVEN, App(), nx, src, ["server.js"], tmp_path / "work",
                            related_routes=[{"method": "GET", "route": "/users/{id}"}])
    assert rec["outcome"] == "functional_regression_failed" and not rec["root_cause_verified"]
    assert rec["regression"]["related_routes"][0]["reachable"] is False


def test_related_routes_are_derived_from_shared_handler_or_sink_files():
    from proofpatch.pipeline import _related_routes
    proven = {"id": "A", "file": "users.controller.ts", "route": "/users/:id", "method": "GET",
              "sink": {"file": "users.repository.ts", "kind": "sql", "call": "db.query"}}
    findings = [
        {"path": proven},
        {"path": {"id": "B", "file": "users.controller.ts", "route": "/users", "method": "POST",
                  "sink": {"file": "other.ts", "kind": "sql", "call": "db.query"}}},
        {"path": {"id": "C", "file": "other.controller.ts", "route": "/other", "method": "GET",
                  "sink": {"file": "users.repository.ts", "kind": "sql", "call": "db.query"}}},
        {"path": {"id": "D", "file": "unrelated.ts", "route": "/unrelated", "method": "GET",
                  "sink": {"file": "unrelated.ts", "kind": "sql", "call": "db.query"}}},
    ]
    assert [(r["method"], r["route"]) for r in _related_routes(findings, proven)] == [
        ("POST", "/users"), ("GET", "/other")]


# ---------- expanded variants ----------

def test_variant_fallback_mutates_an_opaque_value():
    plan = {"steps": [{"method": "POST", "path": "/item", "headers": {}, "body": {"id": "12345"}, "form": False}],
            "marker": "admin"}
    vs = payload_variants(plan, "sql", [1])
    assert vs and all(v["steps"][0]["body"]["id"] != "12345" for v in vs)


# ---------- strict nonce binding for code execution ----------

def test_code_execution_requires_nonce_bound_marker(tmp_path, monkeypatch):
    monkeypatch.setattr(exploit_mod, "nonce_challenge", lambda: {"a": 123, "b": 456, "result": "56088"})
    eval_finding = {"vuln_type": "eval injection", "reason": "eval",
                    "path": {**FINDING["path"], "sink": {**FINDING["path"]["sink"], "kind": "eval", "call": "eval"}}}
    legacy = {"steps": [{"method": "POST", "path": "/calc", "headers": {}, "body": {"expr": "7*191"}, "form": False}],
              "marker": "pp1337", "explanation": "server computes 1337"}
    bound = {"steps": [{"method": "POST", "path": "/calc", "headers": {}, "body": {"expr": "123*456"}, "form": False}],
             "marker": "pp56088", "explanation": "server computes the nonce"}
    nx = scripted_nexus(tmp_path, [json.dumps(legacy), json.dumps(bound)])
    sb = FakeSandbox(["pp56088", "nothing"])
    rec = prove(eval_finding, sb, nx, TARGET, ["server.js"])
    assert rec["confirmed"] and rec["proof_binding"] == "nonce" and rec["nonce_bound"] is True
    assert len(rec["attempts"]) == 2
    assert "nonce" in (rec["attempts"][0]["problem"] or "")
    assert len(sb.fired) == 1  # the non-nonce-bound plan was never fired


def test_data_injection_families_keep_marker_baseline_fallback(tmp_path):
    nx = scripted_nexus(tmp_path, [json.dumps(SQLI_PLAN)])
    sb = FakeSandbox(['{"users":[{"role":"admin"}]}', '{"error":"invalid credentials"}'])
    rec = prove(FINDING, sb, nx, TARGET, ["server.js"])
    assert rec["confirmed"] and rec["proof_binding"] == "marker_baseline"
