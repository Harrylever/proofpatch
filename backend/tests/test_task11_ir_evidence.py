"""Task 11: shared security IR, stable fingerprints, evidence state machine and schema migration."""
import json
from pathlib import Path

import pytest

from proofpatch import pipeline
from proofpatch.dataflow import SCHEMA_VERSION
from proofpatch.evidence import advance, finding_state, initial_state, verification_summary
from proofpatch.ir import IR_SCHEMA_VERSION, build_ir, migrate_result
from proofpatch.mapper import map_sources
from test_phase1 import fake_nexus, settings

TARGET = Path(__file__).resolve().parents[2] / "targets" / "vuln-express"
GALLERY = Path(__file__).resolve().parents[2] / "gallery"

CODE = b"""
app.post('/login', (req, res) => {
  const { username } = req.body;
  const sql = `SELECT * FROM users WHERE name = '${username}'`;
  db.prepare(sql).all();
});
"""


def test_fingerprint_is_stable_across_line_shifts_and_distinct_per_finding():
    a = map_sources({"a.js": CODE})[0]
    shifted = map_sources({"a.js": b"\n\n// moved down\n" + CODE})[0]
    assert a.fingerprint and a.fingerprint == shifted.fingerprint
    other = map_sources({"a.js": b"app.get('/other', (req, res) => { db.query('SELECT ' + req.query.q); });"})[0]
    assert other.fingerprint != a.fingerprint
    assert a.to_dict()["fingerprint"] == a.fingerprint


def test_ir_records_are_deterministic_serializable_and_carry_provenance():
    paths = map_sources({"a.js": CODE})
    ir1 = build_ir(paths, source_label="repo", files=1, truncated=False, stack={"apps": []})
    ir2 = build_ir(paths, source_label="repo", files=1, truncated=False, stack={"apps": []})
    assert ir1 == ir2 and ir1["ir_schema_version"] == IR_SCHEMA_VERSION
    json.dumps(ir1)
    assert {"repository", "applications", "routes", "functions", "sources", "sinks",
            "dataflow_edges", "security_controls", "finding_candidates"} <= set(ir1)
    route = ir1["routes"][0]
    sink = ir1["sinks"][0]
    edge = ir1["dataflow_edges"][0]
    cand = ir1["finding_candidates"][0]
    assert route["method"] == "POST" and route["path"] == "/login" and route["adapter"] == "js-mapper"
    assert sink["family"] == "sql" and sink["api"] == "db.prepare" and sink["classification_confidence"]
    assert sink["extraction_rule"] and sink["location"]["file"] == "a.js"
    assert edge["from"] == route["source_ids"][0] and edge["to"] == sink["sink_id"]
    assert edge["steps"] and edge["certainty"] == "tainted"
    assert cand["fingerprint"] == paths[0].fingerprint
    assert cand["candidate_id"].startswith("finding_")
    assert cand["evidence_state"] in {"candidate", "strong_candidate"}
    # IDs are content-derived, not Python object identities
    assert route["route_id"] == build_ir(paths, source_label="repo", files=1)["routes"][0]["route_id"]


def test_ir_projects_controls_guards_and_dependencies():
    files = {"main.py": b"""
import sqlite3
from fastapi import FastAPI, Depends, Request
app = FastAPI()
conn = sqlite3.connect(':memory:')

def get_filter(request: Request):
    return request.query_params.get('q')

@app.get('/x')
def x(q: str = Depends(get_filter)):
    conn.execute('SELECT ' + q)
"""}
    from proofpatch.pymapper import map_python
    paths = map_python(files)
    ir = build_ir(paths, source_label="py", files=1)
    assert ir["routes"][0]["adapter"] == "python-mapper"
    assert ir["sinks"][0]["family"] == "sql"
    assert ir["finding_candidates"][0]["confidence"]["sink_confidence"] == "medium"
    assert ir["sinks"][0]["unresolved_reasons"] == []


def test_evidence_state_machine_transitions_and_rejects_invalid_events():
    s = "candidate"
    for event, expected in [
        ("triage_strong", "strong_candidate"),
        ("attempt", "attempted"),
        ("marker_observed", "proven"),
        ("patch_attempt", "fix_attempted"),
        ("original_payload_blocked", "exploit_blocked"),
        ("regression_passed", "regression_passed"),
        ("root_cause_verified", "fix_verified"),
    ]:
        s = advance(s, event)
        assert s == expected
    with pytest.raises(ValueError):
        advance("candidate", "marker_observed")
    with pytest.raises(ValueError):
        advance("proven", "attempt")


def test_judged_confirmation_is_not_proven_state():
    path = {"sink": {"tainted": True, "kind": "sql", "call": "db.query", "line": 1},
            "discovery_confidence": "high", "flow_confidence": "high", "sink_confidence": "high"}
    assert initial_state(path) == "strong_candidate"
    judged = finding_state(path, {"confirmed": True, "proof": "judged"}, proven=False)
    assert judged == "inconclusive"
    marker = finding_state(path, {"confirmed": True, "proof": "marker"}, proven=True)
    assert marker == "proven"


def test_finding_state_tracks_patch_outcomes_separately():
    path = {"sink": {"tainted": True, "kind": "sql", "call": "db.query", "line": 1},
            "discovery_confidence": "high", "flow_confidence": "high", "sink_confidence": "high"}
    base_patch = {"fixed": True, "regression": {"normal_use_passed": True}, "root_cause_verified": False}
    assert finding_state(path, {"confirmed": True, "proof": "marker"}, proven=True, patch=base_patch) \
        == "regression_passed"
    verified = {**base_patch, "root_cause_verified": True}
    assert finding_state(path, {"confirmed": True, "proof": "marker"}, proven=True, patch=verified) \
        == "fix_verified"
    broken = {"fixed": False, "regression": {"normal_use_passed": False}, "root_cause_verified": False}
    assert finding_state(path, {"confirmed": True, "proof": "marker"}, proven=True, patch=broken) \
        == "fix_attempted"


def test_verification_summary_states_what_was_and_was_not_tested():
    v = verification_summary({"fixed": True, "outcome": "root_cause_verified", "root_cause_verified": True,
                              "payload_variants_blocked": True, "regression": {"normal_use_passed": True},
                              "diff_review": {"route_usable": True}})
    assert v["outcome"] == "root_cause_verified" and v["root_cause_verified"] is True
    assert v["related_routes_tested"] is False and v["not_tested"]
    assert verification_summary(None)["outcome"] is None


def test_migrate_result_upgrades_old_runs_without_mutating_or_breaking_keys():
    old = {"source": "old", "files": 1, "candidates": 1, "triaged": 1, "run_dir": "x",
           "findings": [{"path": {"id": "P", "file": "a.js", "route": "/x", "method": "GET", "handler_line": 1,
                                  "sources": [{"expr": "req.body", "line": 1}], "via": "", "lines": [2],
                                  "sink": {"kind": "sql", "call": "db.query", "line": 2, "dynamic": True, "file": ""}},
                         "exploitable": True, "parsed": True, "score": 9, "vuln_type": "sql", "reason": "r"}],
           "exploit": {"sandbox": None, "tried": [], "proven": None, "patch": None}}
    snapshot = json.dumps(old, sort_keys=True)
    m = migrate_result(old)
    assert json.dumps(old, sort_keys=True) == snapshot  # input untouched
    assert m["schema_version"] == SCHEMA_VERSION == "1.2"
    assert m["findings"][0]["path"]["fingerprint"]
    assert m["findings"][0]["evidence_state"] in {"candidate", "strong_candidate"}
    assert m["ir"]["finding_candidates"][0]["fingerprint"] == m["findings"][0]["path"]["fingerprint"]
    assert "verification" in m and m["source"] == "old" and m["findings"][0]["score"] == 9


def test_saved_gallery_runs_migrate_and_replay():
    runs = sorted(d for d in GALLERY.glob("*-*") if (d / "result.json").exists())
    assert runs
    for d in runs:
        old = json.loads((d / "result.json").read_text())
        m = migrate_result(old)
        assert m["schema_version"] == "1.2" and m["ir"]["finding_candidates"]
        assert all(f["fingerprint"] for f in m["findings"])
        from proofpatch.server import summarize
        assert summarize(old)["source"] == old["source"]


def test_pipeline_result_carries_ir_fingerprints_and_evidence_states(tmp_path):
    reply = '{"exploitable": false, "exploitable": true, "vuln_type": "SQL injection", "score": 9, "reason": "concat"}'
    res = pipeline.audit(str(TARGET), settings(tmp_path), nexus=fake_nexus(tmp_path, reply),
                         run_dir=tmp_path / "run", exploit=False)
    assert res["schema_version"] == "1.2"
    assert res["ir"]["routes"] and res["ir"]["sinks"] and res["ir"]["finding_candidates"]
    f = res["findings"][0]
    assert f["fingerprint"] == f["path"]["fingerprint"] == res["ir"]["finding_candidates"][0]["fingerprint"]
    assert f["evidence_state"] == f["path"]["evidence_state"] == "strong_candidate"
    assert "verification" in res and res["verification"]["outcome"] is None
    saved = json.loads((tmp_path / "run" / "result.json").read_text())
    assert saved["ir"]["finding_candidates"][0]["candidate_id"]


def test_judged_proof_is_inconclusive_in_run_annotation():
    from proofpatch.pipeline import _annotate_evidence
    path = {"id": "P", "sink": {"kind": "sql", "tainted": True, "call": "db.query", "line": 1},
            "discovery_confidence": "high", "flow_confidence": "high", "sink_confidence": "high"}
    result = {"findings": [{"path": path}]}
    exploit_out = {"proven": {"finding_id": "P", "proof": "judged"},
                   "tried": [{"finding_id": "P", "confirmed": True, "proof": "judged"}], "patch": {}}
    _annotate_evidence(result, exploit_out)
    assert path["evidence_state"] == "inconclusive"


def test_ir_has_callee_function_records_for_via_chains():
    files = {"routes.js": b"const users = require('./users');\nconst app = require('express')();\n"
                          b"app.get('/u/:id', (req, res) => users.show(req.params.id));\n",
             "users.js": b"function show(id) { return db.query('SELECT * FROM users WHERE id = ' + id); }\nmodule.exports = { show };\n"}
    paths = map_sources(files)
    ir = build_ir(paths, source_label="repo", files=2)
    roles = {f["role"]: f for f in ir["functions"]}
    assert "handler" in roles and "callee" in roles
    assert roles["callee"]["via"] == "users.show"
    assert ir["routes"][0]["function_ids"] and len(ir["routes"][0]["function_ids"]) == 2
