import json
from pathlib import Path

from proofpatch import pipeline
from proofpatch.config import Settings

from test_exploit import scripted_nexus

FIX = Path(__file__).parent / "fixtures"
TRIAGE = json.dumps({"exploitable": False, "vuln_type": "eval", "score": 3, "reason": "r"})


def _repo(tmp_path, *, express: bool):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    deps = {"express": "^4.0.0"} if express else {"react": "^18"}
    (repo / "package.json").write_text(json.dumps({"name": "x", "dependencies": deps}))
    (repo / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"lodash": "4.17.20", "express": "4.18.2"}},
        "node_modules/lodash": {"version": "4.17.20"},
        "node_modules/express": {"version": "4.18.2"}}}))
    (repo / "src" / "a.js").write_text("export const x = 1;\n" if not express else "const app = require('express')();\n"
                                       "app.get('/x', (req, res) => { res.send(req.query.c); });\n")
    return repo


def _run(tmp_path, monkeypatch, repo, **kw):
    monkeypatch.setenv("OSV_SNAPSHOT", str(FIX / "osv_snapshot.json"))
    events = []
    res = pipeline.audit(str(repo), Settings("", "", "auto", 200, tmp_path / "runs"), mode="reason",
                         exploit=False, patch=False, nexus=scripted_nexus(tmp_path, [TRIAGE] * 5),
                         run_dir=tmp_path / "run", emit=lambda *a, **k: events.append(k), **kw)
    return res, events


def test_scan_step_runs_and_attaches_suite_findings(tmp_path, monkeypatch):
    res, events = _run(tmp_path, monkeypatch, _repo(tmp_path, express=True))
    scan = [e for e in events if e.get("step") == "scan"]
    assert [e["status"] for e in scan] == ["start", "done"]
    assert scan[1]["findings"] and scan[1]["summary"]["packages"] == 2
    assert res["suite_findings"][0]["family"] == "dep_cve"
    assert res["suites"]["deps"]["packages"] == 2
    assert "scan" in res["metrics"]["phases_ms"]
    assert pipeline.suite_card(res["suite_findings"][0])["family"] == "dep_cve"
    order = [e["step"] for e in events if e.get("step") in ("map", "scan", "triage")]
    assert order.index("scan") < order.index("triage")


def test_unsupported_stack_still_reports_dependency_findings(tmp_path, monkeypatch):
    res, events = _run(tmp_path, monkeypatch, _repo(tmp_path, express=False))
    assert res["unsupported"]
    assert res["suite_findings"][0]["family"] == "dep_cve"
    assert res["suites"]["deps"]["packages"] == 2
    assert "scan" in res["metrics"]["phases_ms"]
    assert any(e.get("step") == "scan" and e.get("status") == "done" for e in events)
    assert "## Vulnerable dependencies" in Path(res["report"]["path"]).read_text()


def test_pasted_code_skips_scan(tmp_path, monkeypatch):
    monkeypatch.setenv("OSV_SNAPSHOT", str(FIX / "osv_snapshot.json"))
    events = []
    res = pipeline.audit(None, Settings("", "", "auto", 200, tmp_path / "runs"), code="app.get('/x', (q, r) => 1)",
                         mode="reason", exploit=False, patch=False,
                         nexus=scripted_nexus(tmp_path, [TRIAGE] * 5), run_dir=tmp_path / "run",
                         emit=lambda *a, **k: events.append(k))
    scan = [e for e in events if e.get("step") == "scan"]
    assert scan == [{"step": "scan", "status": "skipped", "reason": "pasted code has no lockfiles"}]
    assert res["suite_findings"] == []


def test_scan_summary_carries_coverage(tmp_path, monkeypatch):
    res, events = _run(tmp_path, monkeypatch, _repo(tmp_path, express=True))
    s = res["suites"]["deps"]
    # lodash is in the fixture snapshot; express is not and OSV_OFFLINE=1 keeps it unchecked
    assert (s["packages"], s["checked"], s["unchecked"]) == (2, 1, 1)
    assert s["snapshot_generated_at"] == "2026-12-21T00:00:00+00:00"
    md = Path(res["report"]["path"]).read_text()
    assert ("Dependency scan: 2 packages from package-lock.json; 1 without advisory data (not checked); "
            "snapshot 2026-12-21") in md


def test_scan_failure_never_aborts_the_audit(tmp_path, monkeypatch):
    from proofpatch import suites

    def boom(*a, **k):
        raise RuntimeError("suite exploded")
    monkeypatch.setattr(suites, "run_static", boom)
    res, events = _run(tmp_path, monkeypatch, _repo(tmp_path, express=True))
    scan = [e for e in events if e.get("step") == "scan"]
    assert scan[-1]["status"] == "skipped" and "suite exploded" in scan[-1]["reason"]
    assert res["suite_findings"] == [] and "suite exploded" in res["suites"]["deps"]["error"]
    assert any(e.get("step") == "triage" and e.get("status") == "done" for e in events)
    assert "scan" in res["metrics"]["phases_ms"] and Path(res["report"]["path"]).exists()


def test_corrupt_snapshot_entry_never_reads_as_a_clean_scan(tmp_path, monkeypatch):
    snap = tmp_path / "corrupt.json"
    snap.write_text(json.dumps({"generated_at": "2026-12-21T00:00:00+00:00", "entries": {
        "npm:lodash@4.17.20": ["oops"], "npm:express@4.18.2": []}}))
    repo = _repo(tmp_path, express=True)
    events = []
    monkeypatch.setenv("OSV_SNAPSHOT", str(snap))
    res = pipeline.audit(str(repo), Settings("", "", "auto", 200, tmp_path / "runs"), mode="reason",
                         exploit=False, patch=False, nexus=scripted_nexus(tmp_path, [TRIAGE] * 5),
                         run_dir=tmp_path / "run", emit=lambda *a, **k: events.append(k))
    assert "scan failed: AttributeError" in res["suites"]["deps"]["error"]
    md = Path(res["report"]["path"]).read_text()
    assert "scan failed: AttributeError" in md and "results incomplete" in md
    assert "No checked package version matched a published advisory." not in md
