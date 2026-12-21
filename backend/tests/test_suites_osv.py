import json
from pathlib import Path

import pytest

from proofpatch.suites import osv
from proofpatch.suites.lockfiles import LockedPackage

FIX = Path(__file__).parent / "fixtures" / "osv_snapshot.json"


def pkg(name="lodash", version="4.17.20", eco="npm"):
    return LockedPackage(name, version, eco, True, "package-lock.json")


def test_advisories_for_filters_withdrawn_and_sorts():
    snap = osv.load_snapshot(FIX)
    got = osv.advisories_for(pkg(), snap)
    assert [a["id"] for a in got] == ["GHSA-p6mc-m468-83gw"]
    assert osv.advisories_for(pkg("withdrawn-only", "1.0.0", "PyPI"), snap) == []
    assert osv.advisories_for(pkg("nope", "1.0.0"), snap) == []


def test_advisories_for_sort_order():
    snap = {"entries": {"npm:x@1": [
        {"id": "B", "cvss": 5.0}, {"id": "A", "cvss": 5.0}, {"id": "C", "cvss": 9.0}, {"id": "D", "cvss": None}]}}
    assert [a["id"] for a in osv.advisories_for(pkg("x", "1"), snap)] == ["C", "A", "B", "D"]


def test_load_snapshot_missing_and_corrupt(tmp_path):
    empty = {"generated_at": "", "entries": {}}
    assert osv.load_snapshot(tmp_path / "nope.json") == empty
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert osv.load_snapshot(bad) == empty


def test_load_snapshot_env(tmp_path, monkeypatch):
    monkeypatch.setenv("OSV_SNAPSHOT", str(FIX))
    assert "npm:lodash@4.17.20" in osv.load_snapshot()["entries"]


def fake_fetch(calls):
    def fetch(url, body=None):
        calls.append((url, body))
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": "GHSA-a"}, {"id": "GHSA-w"}]}, {}, {"vulns": [{"id": "GHSA-a"}]}]}
        if url.endswith("GHSA-a"):
            return {"id": "GHSA-a", "aliases": ["CVE-1"], "summary": "s",
                    "severity": [{"type": "CVSS_V3", "score": "7.4"}],
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}
        return {"id": "GHSA-w", "withdrawn": "2024-01-01T00:00:00Z", "summary": "w"}
    return fetch


def test_query_osv_maps_records():
    calls = []
    pk = [pkg(), pkg("other", "1.0.0"), pkg("lodash", "4.17.19")]
    out = osv.query_osv(pk, fetch=fake_fetch(calls))
    assert calls[0][1]["queries"][0] == {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.20"}
    vuln_urls = [c[0] for c in calls[1:]]
    assert sorted(vuln_urls) == sorted(set(vuln_urls)) and len(vuln_urls) == 2
    first = {a["id"]: a for a in out["npm:lodash@4.17.20"]}
    assert first["GHSA-a"]["fixed"] == "4.17.21"
    assert first["GHSA-a"]["withdrawn"] is False
    assert first["GHSA-a"]["aliases"] == ["CVE-1"]
    assert first["GHSA-w"]["withdrawn"] is True
    assert "other" not in str(out.keys())
    assert [a["id"] for a in out["npm:lodash@4.17.19"]] == ["GHSA-a"]


def test_query_osv_network_error():
    def boom(url, body=None):
        raise OSError("down")
    with pytest.raises(osv.OsvError):
        osv.query_osv([pkg()], fetch=boom)


def test_refresh_merges(tmp_path):
    path = tmp_path / "snap.json"
    path.write_text(FIX.read_text())
    snap = osv.refresh([pkg("lodash", "4.17.19")], path, fetch=fake_fetch([]))
    assert "npm:lodash@4.17.20" in snap["entries"]
    assert "npm:lodash@4.17.19" in snap["entries"]
    assert snap["generated_at"]
    assert json.loads(path.read_text()) == snap


def test_cvss3_scores():
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N") == 4.3
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert osv.cvss3_score("garbage") is None


def test_vector_and_label_mapped():
    rec = {"id": "X", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
           "database_specific": {"severity": "MODERATE"}}
    adv = osv._to_advisory(rec)
    assert adv["cvss"] == 9.8 and adv["severity"] == "MEDIUM"
    assert osv._to_advisory({"id": "Y", "severity": [{"score": "7.5"}]})["cvss"] == 7.5
    assert osv._to_advisory({"id": "Z"})["cvss"] is None
