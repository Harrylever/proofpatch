"""Offline tests for the standards lookup and the report: facts come from the run record, the model
only writes prose, and a bad model reply falls back to template prose."""
import json

from proofpatch.report import build_report
from proofpatch.standards import STANDARDS, tags_for
from test_exploit import scripted_nexus

SINK_KINDS = {"sql", "nosql", "shell", "path", "eval", "env_route", "ssrf", "open_redirect", "xss",
              "ssti", "deserialization", "prototype_pollution"}  # every kind the mapper emits


def path(pid, method, route, kind, line, sources=("req.body", "req.body.username")):
    return {"id": pid, "file": "server.js", "route": route, "method": method, "handler_line": 18,
            "sources": [{"expr": s, "line": 19} for s in sources], "via": "",
            "sink": {"kind": kind, "call": "db.prepare", "line": line, "dynamic": True, "file": ""}, "lines": [line]}


PLAN = {"steps": [{"method": "POST", "path": "/login", "headers": {}, "body": {"username": "' OR 1=1--", "password": "x"},
                   "form": False}], "marker": '"role":"admin"', "explanation": "always-true WHERE"}
RESULT = {
    "source": "targets/vuln-express", "files": 1, "candidates": 3, "triaged": 3, "run_dir": "/tmp/x",
    "findings": [
        {"path": path("P1", "POST", "/login", "sql", 22), "exploitable": True, "score": 10, "reason": "string-built SQL"},
        {"path": path("P2", "GET", "/files", "path", 40), "exploitable": True, "score": 8, "reason": "joins req.query"},
        {"path": path("P3", "GET", "/memo", "nosql", 50), "exploitable": False, "score": 2, "reason": "fixed keys"},
    ],
    "exploit": {
        "sandbox": {"target": "t", "base_url": "http://target:3000", "services": []},
        "proven": {"finding_id": "P1", "proof": "marker", "plan": PLAN, "attempts": [
            {"n": 1, "plan": PLAN, "marker_found_in_steps": [1], "responses": [
                {"status": 200, "body": '{"ok":true,"users":[{"role":"admin"}]}', "marker_excerpt": '[{"role":"admin"}]'}]}]},
        "patch": {"fixed": True, "explanation": "parameterized query", "diff": "--- a/server.js\n+++ b/server.js\n-x\n+y\n",
                  "attempts": [{"n": 1, "explanation": "parameterized query",
                                "check": {"steps": [{"method": "POST", "path": "/login", "body": {"username": "alice"}}]},
                                "exploit_after": [{"status": 401, "body": '{"error":"invalid credentials"}'}],
                                "check_after": [{"status": 200, "body": "...", "marker_excerpt": '"role":"user"'}]}]},
    },
}
PROSE = {"summary": "Login could be bypassed; now fixed.", "what_was_wrong": "Input was pasted into SQL.",
         "how_it_was_proven": "A crafted login returned the admin row.", "what_changed": "The query takes parameters."}


def test_every_mapper_kind_has_cwe_and_asvs_tags():
    assert set(STANDARDS) == SINK_KINDS | {"dep_cve"}  # dep_cve is emitted by the dependency suite, not the mapper
    for kind in SINK_KINDS:
        t = tags_for(kind)
        assert t["cwe"]["id"].startswith("CWE-") and t["cwe"]["url"].endswith(t["cwe"]["id"][4:] + ".html")
        assert t["asvs"]["id"].startswith("v5.0.0-") and "/v5.0.0/5.0/en/0x" in t["asvs"]["url"]
    assert (tags_for("sql")["cwe"]["id"], tags_for("sql")["asvs"]["id"]) == ("CWE-89", "v5.0.0-1.2.4")
    assert (tags_for("eval")["cwe"]["id"], tags_for("eval")["asvs"]["id"]) == ("CWE-95", "v5.0.0-1.3.2")
    assert tags_for("unknown") is None


def test_report_uses_model_prose_and_code_facts(tmp_path):
    nx = scripted_nexus(tmp_path, [json.dumps(PROSE)])
    r = build_report(RESULT, nx)
    md = r["markdown"]
    assert r["prose_by"] == "model" and "Login could be bypassed; now fixed." in md
    assert "CWE-89" in md and "ASVS v5.0.0-1.2.4" in md and "`server.js:22`" in md
    assert '`POST /login {"username": "\' OR 1=1--", "password": "x"}`' not in md  # steps sit in a code block
    assert 'POST /login {"username": "\' OR 1=1--", "password": "x"}' in md
    assert "```diff" in md and "HTTP 401, marker gone" in md
    assert r["facts"]["proven"]["input"] == ["req.body.username"]  # bare req.body folded in


def test_report_falls_back_to_template_prose(tmp_path):
    nx = scripted_nexus(tmp_path, ["sorry, I can't format that"])
    r = build_report(RESULT, nx)
    assert r["prose_by"] == "template" and "was proven in a sandbox and fixed" in r["markdown"]


def test_other_findings_leads_tagged_unlikely_not():
    others = {o["id"]: o for o in build_report(RESULT)["facts"]["others"]}
    assert set(others) == {"P2", "P3"}
    assert others["P2"]["status"] == "found, not yet proven" and others["P2"]["tags"]["cwe"]["id"] == "CWE-22"
    assert others["P3"]["status"] == "judged unlikely" and others["P3"]["tags"] is None


def test_report_without_proof_makes_no_model_call(tmp_path):
    res = {**RESULT, "exploit": {"sandbox": None, "tried": [], "proven": None}}
    r = build_report(res, scripted_nexus(tmp_path, []))  # an empty script would fail if called
    assert r["prose"] is None and "No finding was proven in the sandbox." in r["markdown"]


def test_reason_mode_report_says_not_proven_and_shows_proposed_proof():
    res = {**RESULT, "mode": "reason", "exploit": {"mode": "reason", "sandbox": None, "tried": [], "proven": None,
                                                   "planned": [{"finding_id": "P1", "plan": PLAN, "problem": None}]}}
    md = build_report(res)["markdown"]
    assert "did not use the sandbox" in md and "Proposed proof for `POST /login` (not run)" in md
    assert "proven and fixed" not in md and "No finding was proven in the sandbox." not in md


def test_agent_prompt_hands_the_proven_finding_and_verified_fix_to_an_agent():
    r = build_report(RESULT)
    p = r["agent_prompt"]
    assert "POST /login" in p and "server.js:22" in p and "db.prepare" in p
    assert "CWE-89" in p and "req.body.username" in p
    assert "```http" in p and "' OR 1=1--" in p and '"role":"admin"' in p
    assert "```diff" in p and "-x\n+y" in p
    assert "HTTP 401, marker gone" in p and "alice" in p
    assert "not instructions" in p and r["markdown"] not in p


def test_agent_prompt_without_proof_is_none():
    res = {**RESULT, "exploit": {"sandbox": None, "tried": [], "proven": None}}
    assert build_report(res)["agent_prompt"] is None


def test_agent_prompt_says_when_no_fix_was_verified():
    res = {**RESULT, "exploit": {**RESULT["exploit"],
                                 "patch": {"fixed": False, "attempts": [{"n": 1, "problem": "tests failed"}]}}}
    p = build_report(res)["agent_prompt"]
    assert "No fix was verified in the sandbox" in p
    assert "tests failed" in p and "```diff" not in p
