import json
from pathlib import Path

from proofpatch.suites import SUITES, deps, lockfiles
from proofpatch.suites.osv import load_snapshot

FIX = Path(__file__).parent / "fixtures"
SNAP = load_snapshot(FIX / "osv_snapshot.json")


def _repo(tmp_path, src=None):
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash": "4.17.20", "express": "4.18.2"}},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/express": {"version": "4.18.2"},
        }}))
    files = []
    if src is not None:
        (tmp_path / "src").mkdir()
        (tmp_path / "src/a.js").write_text(src)
        files = ["src/a.js"]
    return files


def test_confirmed_finding_with_reachability(tmp_path):
    files = _repo(tmp_path, 'const _ = require("lodash")\n')
    out = deps.detect(tmp_path, files, [], {}, snapshot=SNAP)
    assert len(out) == 1
    f = out[0]
    assert f["type"] == "package-advisory" and f["family"] == "dep_cve"
    assert f["evidence_state"] == "confirmed" and f["severity"] == "high"
    assert f["title"] == "Vulnerable dependency: lodash@4.17.20"
    assert f["subject"]["advisories"] == ["GHSA-p6mc-m468-83gw"]
    assert f["subject"]["fixed"] == ["4.17.21"]
    assert f["oracle"]["kind"] == "advisory-match"
    assert f["reachability"] == {"imported": True, "import_sites": ["src/a.js:1"]}
    assert "4.17.21" in f["remediation"]


def test_not_imported_still_emitted(tmp_path):
    files = _repo(tmp_path, "console.log(1)\n")
    out = deps.detect(tmp_path, files, [], {}, snapshot=SNAP)
    assert len(out) == 1
    assert out[0]["reachability"] == {"imported": False, "import_sites": []}


def test_no_advisory_emits_nothing_and_summary(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3, "packages": {"": {}, "node_modules/express": {"version": "4.18.2"}}}))
    assert deps.detect(tmp_path, [], [], {}, snapshot=SNAP) == []
    s = deps.last_summary()
    assert s["truncated"] is False and s["packages"] == 1 and s["advisories"] == 0


def test_default_snapshot_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("OSV_SNAPSHOT", str(FIX / "osv_snapshot.json"))
    files = _repo(tmp_path, "")
    assert len(deps.detect(tmp_path, files, [], {})) == 1
    assert deps.last_summary()["advisories"] == 1


def test_truncation_flag(tmp_path, monkeypatch):
    def fake(root):
        return [], [lockfiles.LockParse("", [], "package cap 5000 reached")]
    monkeypatch.setattr(lockfiles, "resolve_packages", fake)
    deps.detect(tmp_path, [], [], {}, snapshot=SNAP)
    s = deps.last_summary()
    assert s["truncated"] is True


def test_real_cap_truncates(tmp_path, monkeypatch):
    pk = {"": {}}
    for i in range(5100):
        pk[f"node_modules/p{i}"] = {"version": "1.0.0"}
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": pk}))
    deps.detect(tmp_path, [], [], {}, snapshot=SNAP)
    assert deps.last_summary()["truncated"] is True


def test_reachability_patterns_and_never_raises(tmp_path):
    (tmp_path / "a.py").write_text("x=1\nimport my_pkg.sub\n")
    (tmp_path / "b.php").write_text("<?php\nuse Acme\\Widget\\Thing;\n")
    assert deps.reachability_for("My-Pkg", "PyPI", tmp_path, ["a.py"])["import_sites"] == ["a.py:2"]
    assert deps.reachability_for("acme/widget", "Packagist", tmp_path, ["b.php"])["imported"] is True
    r = deps.reachability_for("x", "npm", tmp_path, ["missing.js"])
    assert r == {"imported": False, "import_sites": []}


def test_registered():
    assert any(s.name == "deps" and s.families == ("dep_cve",) for s in SUITES)


# --- final-review fix wave: coverage, live lookup, severity fallback, ordering ---------------

def test_summary_counts_checked_unchecked_and_snapshot_date(tmp_path):
    _repo(tmp_path, "")  # lodash is in the fixture snapshot, express is not; OSV_OFFLINE=1 in tests
    deps.detect(tmp_path, [], [], {}, snapshot=SNAP)
    s = deps.last_summary()
    assert (s["packages"], s["checked"], s["unchecked"]) == (2, 1, 1)
    assert s["snapshot_generated_at"] == "2026-12-21T00:00:00+00:00"
    assert s["lockfiles"] == ["package-lock.json"] and s["live_checked"] == 0
    assert "OSV_OFFLINE=1" in s["unchecked_reason"]
    line = deps.coverage_line(s)
    assert line.startswith("2 packages from package-lock.json; 1 without advisory data (not checked); "
                           "snapshot 2026-12-21")


def test_clean_snapshot_entry_counts_as_checked(tmp_path):
    _repo(tmp_path, "")
    snap = {"generated_at": "2026-12-21T00:00:00+00:00",
            "entries": {**SNAP["entries"], "npm:express@4.18.2": []}}
    assert len(deps.detect(tmp_path, [], [], {}, snapshot=snap)) == 1
    s = deps.last_summary()
    assert (s["checked"], s["unchecked"], s["unchecked_reason"]) == (2, 0, "")
    assert "0 without advisory data (not checked)" in deps.coverage_line(s)


def _live(calls, vulns=None, fail=False):
    def fetch(url, body=None):
        calls.append((url, body))
        if fail:
            raise OSError("EOF occurred in violation of protocol")
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": v} for v in (vulns or {}).get(q["package"]["name"], [])]}
                                for q in body["queries"]]}
        return {"id": url.rsplit("/", 1)[1], "summary": "Spawn bug", "database_specific": {"severity": "CRITICAL"},
                "affected": [{"package": {"ecosystem": "npm", "name": "express"},
                              "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.19.2"}]}]}]}
    return fetch


def test_live_lookup_covers_packages_missing_from_snapshot(tmp_path):
    files = _repo(tmp_path, 'const e = require("express")\n')
    calls = []
    out = deps.detect(tmp_path, files, [], {}, snapshot=SNAP, fetch=_live(calls, {"express": ["GHSA-live"]}))
    assert [c[1]["queries"] for c in calls[:1]] == [[{"package": {"ecosystem": "npm", "name": "express"},
                                                     "version": "4.18.2"}]]
    by_pkg = {f["subject"]["package"]: f for f in out}
    live = by_pkg["express"]
    assert live["evidence_state"] == "confirmed" and live["subject"]["advisories"] == ["GHSA-live"]
    assert live["severity"] == "critical"  # no CVSS: the advisory's own label, never "unknown"
    assert live["subject"]["fixed"] == ["4.19.2"]
    s = deps.last_summary()
    assert (s["checked"], s["unchecked"], s["live_checked"]) == (2, 0, 1)
    assert "1 looked up live on OSV" in deps.coverage_line(s)


def test_live_failure_marks_unchecked_and_never_raises(tmp_path):
    _repo(tmp_path, "")
    out = deps.detect(tmp_path, [], [], {}, snapshot=SNAP, fetch=_live([], fail=True))
    assert [f["subject"]["package"] for f in out] == ["lodash"]  # the snapshot match still reports
    s = deps.last_summary()
    assert (s["checked"], s["unchecked"]) == (1, 1)
    assert s["live_error"].startswith("OSV query failed: OSError: EOF")
    assert "live OSV lookup failed" in s["unchecked_reason"]


def test_invalid_versions_are_never_queried(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3, "packages": {"": {}, "node_modules/odd": {"version": "1.2.3-x y"}}}))
    calls = []
    deps.detect(tmp_path, [], [], {}, snapshot={"entries": {}}, fetch=_live(calls))
    assert calls == []
    s = deps.last_summary()
    assert s["unchecked"] == 1 and "not plain release numbers" in s["unchecked_reason"]


def test_severity_label_fallback_and_cvss_in_subject(tmp_path):
    _repo(tmp_path, "")
    snap = {"generated_at": "", "entries": {"npm:lodash@4.17.20": [
        {"id": "GHSA-crit", "severity": "CRITICAL", "cvss": None, "fixed": None, "summary": "x"},
        {"id": "GHSA-low", "severity": "LOW", "cvss": 2.0, "fixed": None, "summary": "y"}]}}
    out = deps.detect(tmp_path, [], [], {}, snapshot=snap)
    sev = {f["subject"]["advisories"][0]: (f["severity"], f["subject"]["cvss"]) for f in out}
    assert sev == {"GHSA-crit": ("critical", None), "GHSA-low": ("low", 2.0)}


def test_run_static_orders_dependency_findings_by_severity_then_cvss(monkeypatch):
    from proofpatch import suites

    def f(pkg, sev, cvss):
        return {"id": f"dep_cve:package-advisory:{pkg}@1:{pkg}", "family": "dep_cve", "type": "package-advisory",
                "severity": sev, "subject": {"package": pkg, "cvss": cvss}}
    rows = [f("a-low", "low", 3.0), f("b-high", "high", 7.1), f("c-unknown", "unknown", None),
            f("d-crit-label", "critical", None), f("e-crit", "critical", 9.8), f("f-high", "high", 8.8)]
    monkeypatch.setattr(suites, "SUITES", [suites.Suite("x", ("dep_cve",), lambda *_: rows)])
    out = suites.run_static(Path("."), [], [], {})
    assert [r["subject"]["package"] for r in out] == ["e-crit", "d-crit-label", "f-high", "b-high", "a-low",
                                                      "c-unknown"]


def test_coverage_line_none_without_lockfiles_and_skipped_lines():
    assert deps.coverage_line(None) is None and deps.coverage_line(deps._blank()) is None
    s = {**deps._blank(), "lockfiles": ["bun.lockb"], "skipped": {"bun.lockb": lockfiles.BUN_LOCKB_REASON}}
    assert deps.coverage_line(s).startswith("0 packages from bun.lockb; 0 without advisory data (not checked); "
                                            "snapshot missing")
    assert deps.skipped_lines(s) == [f"skipped bun.lockb: {lockfiles.BUN_LOCKB_REASON}"]
    big = {**deps._blank(), "lockfiles": ["package-lock.json"], "packages": 1091, "checked": 1091,
           "snapshot_generated_at": "2026-12-21T06:12:26+00:00"}
    assert deps.coverage_line(big) == ("1,091 packages from package-lock.json; 0 without advisory data "
                                       "(not checked); snapshot 2026-12-21")


def test_malformed_live_record_leaves_packages_unchecked_with_reason(tmp_path):
    _repo(tmp_path, "")

    def fetch(url, body=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": "GHSA-bad"}]} for _ in body["queries"]]}
        return {"id": "GHSA-bad", "affected": [{"package": {"ecosystem": "npm", "name": "express"},
                                                "ranges": ["oops"]}]}
    out = deps.detect(tmp_path, [], [], {}, snapshot=SNAP, fetch=fetch)
    assert [f["subject"]["package"] for f in out] == ["lodash"]
    s = deps.last_summary()
    assert (s["checked"], s["unchecked"]) == (1, 1)
    assert "live OSV lookup failed: OSV query failed: AttributeError" in deps.coverage_line(s)


def test_detect_crash_leaves_everything_unchecked(tmp_path, monkeypatch):
    _repo(tmp_path, "")

    def boom(*a, **k):
        raise RuntimeError("lookup exploded")
    monkeypatch.setattr(deps.osv, "lookup", boom)
    try:
        deps.detect(tmp_path, [], [], {}, snapshot=SNAP)
    except RuntimeError:
        pass
    s = deps.last_summary()
    assert (s["packages"], s["checked"], s["unchecked"]) == (2, 0, 2)


def test_coverage_line_renders_error_and_pluralises():
    one = {**deps._blank(), "lockfiles": ["package-lock.json"], "packages": 1, "checked": 1}
    assert deps.coverage_line(one).startswith("1 package from package-lock.json; 0 without")
    err = {**one, "error": "scan failed: AttributeError: x"}
    assert "; scan failed: AttributeError: x; results incomplete" in deps.coverage_line(err)
