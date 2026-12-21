import pytest
from proofpatch import evidence


def test_confirmed_branch_is_legal_and_terminal_for_suites():
    assert "confirmed" in evidence.STATES
    assert evidence.advance("attempted", "oracle_confirmed") == "confirmed"
    assert evidence.advance("confirmed", "patch_attempt") == "fix_attempted"
    with pytest.raises(ValueError):
        evidence.advance("candidate", "oracle_confirmed")


def test_suite_finding_state_tracks_confirmation_and_patch():
    f = {"evidence_state": "confirmed"}
    assert evidence.suite_finding_state(f) == "confirmed"
    assert evidence.suite_finding_state({"evidence_state": "candidate"}) == "candidate"
    assert evidence.suite_finding_state(f, {"fixed": True}) == "exploit_blocked"
    assert evidence.suite_finding_state(f, {"fixed": True, "root_cause_verified": True}) == "exploit_blocked"
    assert evidence.suite_finding_state(f, {"fixed": True, "regression": {"normal_use_passed": True}}) == "regression_passed"
    assert evidence.suite_finding_state(
        f, {"fixed": True, "regression": {"normal_use_passed": True}, "root_cause_verified": True}
    ) == "fix_verified"
    assert evidence.suite_finding_state(f, {"fixed": False}) == "inconclusive"


def test_migrate_result_adds_suite_defaults_to_old_1_2_runs():
    from proofpatch.dataflow import SCHEMA_VERSION
    from proofpatch.ir import migrate_result
    old = {"source": "old", "files": 1, "candidates": 1, "triaged": 1, "run_dir": "x",
           "schema_version": "1.2",
           "findings": [{"path": {"id": "P", "file": "a.js", "route": "/x", "method": "GET", "handler_line": 1,
                                  "sources": [{"expr": "req.body", "line": 1}], "via": "", "lines": [2],
                                  "sink": {"kind": "sql", "call": "db.query", "line": 2, "dynamic": True, "file": ""}},
                         "exploitable": True, "parsed": True, "score": 9, "vuln_type": "sql", "reason": "r"}],
           "exploit": {"sandbox": None, "tried": [], "proven": None, "patch": None}}
    out = migrate_result(old)
    assert SCHEMA_VERSION == "1.3"
    assert out["schema_version"] == "1.3"
    assert out["suite_findings"] == []
    assert out["suites"] == {}
    assert out["findings"][0]["type"] == "route-path"
    assert out["findings"][0]["score"] == 9
    assert "type" not in old["findings"][0]  # input not mutated
