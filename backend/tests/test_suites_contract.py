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


def _pkg_finding(**kw):
    from proofpatch import suites
    base = dict(type="package-advisory", family="dep_cve",
                subject={"package": "lodash", "version": "4.17.20"},
                title="t", detail="d", evidence_state="confirmed",
                oracle={"kind": "advisory"}, remediation="bump")
    base.update(kw)
    return suites.make_finding(**base)


def test_make_finding_contract_and_deterministic_id():
    f = _pkg_finding()
    assert f["id"] == "dep_cve:package-advisory:lodash@4.17.20"
    assert f["severity"] == "unknown" and f["reachability"] is None
    assert set(f) == {"id", "type", "family", "subject", "title", "detail", "evidence_state",
                      "oracle", "remediation", "severity", "reachability"}
    assert _pkg_finding()["id"] == f["id"]


def test_make_finding_id_keys_per_type():
    from proofpatch import suites
    kw = dict(family="authz", title="t", detail="d", evidence_state="candidate",
              oracle={"kind": "x"}, remediation="r")
    assert suites.make_finding(type="app-check", subject={"check": "csrf-off"}, **kw)["id"] == "authz:app-check:csrf-off"
    assert suites.make_finding(type="route-check", subject={"method": "GET", "route": "/a"}, **kw)["id"] == "authz:route-check:GET /a"
    assert suites.make_finding(type="route-path", subject={"fingerprint": "fp1"}, **kw)["id"] == "authz:route-path:fp1"


def test_make_finding_rejects_unknown_values():
    with pytest.raises(ValueError):
        _pkg_finding(type="bogus")
    with pytest.raises(ValueError):
        _pkg_finding(family="bogus")
    with pytest.raises(ValueError):
        _pkg_finding(evidence_state="proven")


def test_run_static_empty_then_dedupes_and_sorts(monkeypatch):
    from pathlib import Path
    from proofpatch import suites
    assert suites.run_static(Path("."), [], [], {}) == []
    a, b = _pkg_finding(), _pkg_finding(family="config", type="app-check", subject={"check": "z"})
    dup = dict(a, title="second")
    monkeypatch.setattr(suites, "SUITES", [
        suites.Suite("one", ("dep_cve",), lambda *_: [a, b]),
        suites.Suite("two", ("dep_cve",), lambda *_: [dup]),
    ])
    out = suites.run_static(Path("."), [], [], {})
    assert [f["id"] for f in out] == [b["id"], a["id"]]
    assert out[1]["title"] == "t"


def test_card_keeps_listed_fields():
    from proofpatch import suites
    f = _pkg_finding()
    c = suites.card(f)
    assert c == {"id": f["id"], "type": f["type"], "family": f["family"], "title": "t",
                 "subject": f["subject"], "severity": "unknown", "evidence_state": "confirmed",
                 "oracle_kind": "advisory", "detail": "d", "reachability": None}


def test_dep_cve_standards_entry():
    import re
    from proofpatch import standards
    tags = standards.tags_for("dep_cve")
    assert tags is not None
    assert tags["title"]
    assert tags["cwe"]["id"] == "CWE-1104"
    assert tags["cwe"]["name"] == "Use of Unmaintained Third Party Components"
    assert tags["cwe"]["url"] == "https://cwe.mitre.org/data/definitions/1104.html"
    assert re.fullmatch(r"v5\.0\.0-\d+\.\d+\.\d+", tags["asvs"]["id"])
    assert tags["asvs"]["text"]
    assert tags["asvs"]["url"].startswith("https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/")
    assert tags["explanation"]
