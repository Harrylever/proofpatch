"""Benchmark scoring of dep_cve flaws against suite_findings (advisory match, never a marker proof)."""
from proofpatch.benchmarks import NODEGOAT, score

BENCH = {"name": "T", "source": "s", "out_of_scope": [],
         "in_scope": [{"id": "vuln-deps", "title": "Using components with known vulnerabilities",
                       "route": None, "kind": "dep_cve", "packages": ["ejs", "marked"]}]}


def _adv(package, state="confirmed", type_="package-advisory"):
    return {"type": type_, "family": "dep_cve", "evidence_state": state,
            "subject": {"package": package, "version": "1.0.0", "ecosystem": "npm",
                        "advisories": ["GHSA-x"], "fixed": ["2.0.0"], "lockfile": "package-lock.json"}}


def test_confirmed_advisory_for_listed_package_is_proven_but_not_by_marker():
    s = score({"findings": [], "suite_findings": [_adv("ejs")]}, BENCH)
    assert s["in_scope"][0]["status"] == "confirmed (advisory match)"
    assert (s["proven"], s["found"], s["total"], s["proven_by_marker"], s["proven_judged"]) == (1, 1, 1, 0, 0)
    assert s["confirmed"] == 1
    assert "1 of 1" in s["summary"] and "1 confirmed by advisory match" in s["summary"]
    assert "0 proven in the sandbox" in s["summary"] and "1 proven in the sandbox" not in s["summary"]


def test_summary_separates_sandbox_proofs_from_advisory_confirmations():
    bench = {**BENCH, "in_scope": [
        {"id": "e", "title": "eval", "route": "POST /c", "kind": "eval"}, *BENCH["in_scope"]]}
    finding = {"path": {"id": "E", "method": "POST", "route": "/c", "file": "x.js",
                        "sink": {"kind": "eval", "call": "c", "line": 1, "file": "x.js"}}, "exploitable": True}
    s = score({"findings": [finding], "suite_findings": [_adv("marked")],
               "exploit": {"proven_all": ["E"], "tried": [{"finding_id": "E", "confirmed": True, "proof": "marker"}]}},
              bench)
    assert (s["proven"], s["proven_by_marker"], s["confirmed"]) == (2, 1, 1)
    assert "2 of 2" in s["summary"] and "1 proven in the sandbox: 1 by marker, 0 judged" in s["summary"]
    assert "1 confirmed by advisory match" in s["summary"]


def test_summary_without_advisory_flaws_keeps_sandbox_wording():
    s = score({"findings": []}, {**BENCH, "in_scope": []})
    assert "proven in the sandbox" in s["summary"] and "advisory" not in s["summary"]


def test_missing_unlisted_or_unconfirmed_advisory_is_missed():
    for sf in ([], [_adv("lodash")], [_adv("ejs", state="proven")], [_adv("ejs", type_="other")]):
        s = score({"findings": [], "suite_findings": sf}, BENCH)
        assert s["in_scope"][0]["status"] == "missed" and s["proven"] == 0
    assert score({"findings": []}, BENCH)["in_scope"][0]["status"] == "missed"


def test_nodegoat_dep_flaw_is_the_tutorials_marked_not_the_scanners_own_output():
    # NodeGoat's A9 tutorial names exactly one vulnerable component (Marked); the manifest must not
    # list what the scanner itself flagged, or the flaw could never be missed
    flaw = next(f for f in NODEGOAT["in_scope"] if f["id"] == "vuln-deps")
    assert flaw["kind"] == "dep_cve" and flaw["route"] is None and flaw["packages"] == ["marked"]
    hit = score({"findings": [], "suite_findings": [_adv("marked")]})
    assert {f["id"]: f["status"] for f in hit["in_scope"]}["vuln-deps"] == "confirmed (advisory match)"
    other = score({"findings": [], "suite_findings": [_adv("lodash"), _adv("debug")]})
    assert {f["id"]: f["status"] for f in other["in_scope"]}["vuln-deps"] == "missed"
    assert all(f["title"] != "Using components with known vulnerabilities" for f in NODEGOAT["out_of_scope"])
