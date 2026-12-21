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
