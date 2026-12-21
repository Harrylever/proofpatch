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
            canned = {"lodash@4.17.20": {"vulns": [{"id": "GHSA-a"}, {"id": "GHSA-w"}]},
                      "lodash@4.17.19": {"vulns": [{"id": "GHSA-a"}]}}
            return {"results": [canned.get(f"{q['package']['name']}@{q['version']}", {}) for q in body["queries"]]}
        if url.endswith("GHSA-a"):
            return {"id": "GHSA-a", "aliases": ["CVE-1"], "summary": "s",
                    "severity": [{"type": "CVSS_V3", "score": "7.4"}],
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}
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
    assert out["npm:other@1.0.0"] == []  # checked and clean is recorded, not dropped
    assert [a["id"] for a in out["npm:lodash@4.17.19"]] == ["GHSA-a"]


def test_query_osv_network_error():
    def boom(url, body=None):
        raise OSError("down")
    with pytest.raises(osv.OsvError):
        osv.query_osv([pkg()], fetch=boom)


def test_query_osv_result_count_mismatch_raises():
    def short(url, body=None):
        return {"results": [{}]}  # two queries, one answer: never zip-truncate silently
    with pytest.raises(osv.OsvError, match="1 results for 2 queries"):
        osv.query_osv([pkg(), pkg("other", "1.0.0")], fetch=short)
    with pytest.raises(osv.OsvError):
        osv.query_osv([pkg()], fetch=lambda url, body=None: {})


def test_query_osv_follows_next_page_token():
    bodies = []

    def paged(url, body=None):
        if url.endswith("/v1/querybatch"):
            bodies.append(body)
            q = body["queries"]
            if len(bodies) == 1:
                return {"results": [{"vulns": [{"id": "GHSA-1"}], "next_page_token": "T"}, {}]}
            assert q == [{"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.20",
                          "page_token": "T"}]
            return {"results": [{"vulns": [{"id": "GHSA-2"}]}]}
        return {"id": url.rsplit("/", 1)[1]}
    out = osv.query_osv([pkg(), pkg("other", "1.0.0")], fetch=paged)
    assert [a["id"] for a in out["npm:lodash@4.17.20"]] == ["GHSA-1", "GHSA-2"]
    assert out["npm:other@1.0.0"] == [] and len(bodies) == 2


def test_query_osv_endless_pagination_raises(monkeypatch):
    monkeypatch.setattr(osv, "MAX_PAGES", 3)

    def forever(url, body=None):
        return {"results": [{"vulns": [], "next_page_token": "again"}]}
    with pytest.raises(osv.OsvError, match="paginated"):
        osv.query_osv([pkg()], fetch=forever)


def test_query_osv_skips_invalid_versions():
    calls = []
    out = osv.query_osv([pkg("x", "1.2.3 || >=2"), pkg("y", "file:../y"), pkg("z", "1.2.3\n")],
                        fetch=fake_fetch(calls))
    assert out == {} and calls == []


def test_valid_version_is_strict():
    ok = [("npm", "1.2.3"), ("npm", "1.0.0-beta.1"), ("npm", "1.0.0+build.5"), ("PyPI", "2.0.1rc1"),
          ("PyPI", "1.0.post1"), ("PyPI", "2!1.0"), ("Packagist", "5.4.1"), ("Packagist", "1.0.0-beta2")]
    bad = [("npm", "1.2"), ("npm", "1.2.3 || 2"), ("npm", "1.2.3/../x"), ("npm", "1.2.3\n"), ("npm", ""),
           ("PyPI", "1.0; rm -rf"), ("Packagist", "dev-main"), ("Cargo", "1.0.0"), ("npm", "1." + "1" * 80 + ".0")]
    assert all(osv.valid_version(e, v) for e, v in ok)
    assert not any(osv.valid_version(e, v) for e, v in bad)


DEBUG_REC = {"id": "GHSA-gxpj-cx7g-858c", "affected": [
    {"package": {"ecosystem": "npm", "name": "other-pkg"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.0.1"}]}]},
    {"package": {"ecosystem": "npm", "name": "debug"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.6.9"}, {"introduced": "3.0.0"},
                                              {"fixed": "3.1.0"}, {"introduced": "4.0.0"}, {"fixed": "4.3.1"}]}]}]}


def test_fixed_is_from_the_range_containing_the_installed_version():
    def fixed(v):
        return osv.fixed_for(DEBUG_REC, pkg("debug", v))
    assert fixed("4.1.1") == "4.3.1"  # the first fixed event (2.6.9) would be a downgrade
    assert fixed("2.0.0") == "2.6.9"
    assert fixed("3.0.5") == "3.1.0"
    assert fixed("4.3.1-beta.1") == "4.3.1"
    assert fixed("9.0.0") is None  # never a version at or below the installed one
    assert osv._to_advisory(DEBUG_REC, pkg("debug", "4.1.1"))["fixed"] == "4.3.1"


def test_fixed_matches_package_and_ecosystem_and_handles_last_affected():
    rec = {"affected": [{"package": {"ecosystem": "PyPI", "name": "Django_Thing"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.0.post2"}]}]},
                        {"package": {"ecosystem": "npm", "name": "django-thing"},
                         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]}]}
    assert osv.fixed_for(rec, pkg("django-thing", "1.0", "PyPI")) == "1.0.post2"
    # no range contains it: the smallest fix above the installed version, from this package only (never 9.9.9)
    assert osv.fixed_for(rec, pkg("django-thing", "1.0rc1", "PyPI")) == "1.0.post2"
    assert osv.fixed_for(rec, pkg("django-thing", "2.0", "PyPI")) is None
    last = {"affected": [{"package": {"ecosystem": "npm", "name": "q"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"},
                                                                    {"introduced": "2.0.0"}, {"last_affected": "2.5.0"}]}]}]}
    assert osv.fixed_for(last, pkg("q", "2.3.0")) is None
    assert osv.fixed_for(last, pkg("q", "0.5.0")) == "1.0.0"
    git = {"affected": [{"package": {"ecosystem": "npm", "name": "q"},
                         "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc"}]}]}]}
    assert osv.fixed_for(git, pkg("q", "1.0.0")) is None


def test_band_falls_back_to_label_and_rank_orders_by_band_then_cvss():
    assert osv.band({"cvss": None, "severity": "CRITICAL"}) == "critical"
    assert osv.band({"cvss": None, "severity": "MODERATE"}) == "medium"
    assert osv.band({"cvss": 7.5, "severity": "LOW"}) == "high"
    assert osv.band({"cvss": None, "severity": ""}) == "unknown"
    advs = [{"id": "M", "cvss": 5.0}, {"id": "Cl", "cvss": None, "severity": "CRITICAL"},
            {"id": "U", "cvss": None}, {"id": "C", "cvss": 9.1}, {"id": "H", "cvss": None, "severity": "HIGH"}]
    assert [a["id"] for a in osv.active(advs)] == ["C", "Cl", "H", "M", "U"]


def test_lookup_snapshot_then_offline_marks_unchecked():
    snap = osv.load_snapshot(FIX)
    entries, info = osv.lookup([pkg(), pkg("express", "4.18.2"), pkg("bad", "1.2")], snap)
    assert set(entries) == {"npm:lodash@4.17.20"}
    assert info["offline"] is True and info["invalid_versions"] == 1 and info["live_checked"] == 0


def test_lookup_live_for_packages_missing_from_snapshot():
    calls = []
    snap = osv.load_snapshot(FIX)
    entries, info = osv.lookup([pkg(), pkg("lodash", "4.17.19"), pkg("other", "1.0.0")], snap,
                               fetch=fake_fetch(calls))
    assert [q["package"]["name"] + "@" + q["version"] for q in calls[0][1]["queries"]] == \
        ["lodash@4.17.19", "other@1.0.0"]  # the snapshot hit is not re-queried
    assert entries["npm:other@1.0.0"] == [] and entries["npm:lodash@4.17.19"][0]["id"] == "GHSA-a"
    assert info["live_checked"] == 2 and info["from_snapshot"] == 1 and not info["live_error"]


def test_lookup_live_failure_is_recorded_not_raised():
    def boom(url, body=None):
        raise OSError("ssl eof")
    entries, info = osv.lookup([pkg("other", "1.0.0")], {"entries": {}}, fetch=boom)
    assert entries == {} and "ssl eof" in info["live_error"]


def test_lookup_caches_real_network_answers(monkeypatch):
    calls = []
    monkeypatch.delenv("OSV_OFFLINE", raising=False)
    monkeypatch.setattr(osv, "_default_fetch", fake_fetch(calls))
    monkeypatch.setattr(osv, "_live_cache", {})
    for _ in range(2):
        entries, info = osv.lookup([pkg("other", "1.0.0")], {"entries": {}})
        assert entries == {"npm:other@1.0.0": []} and info["live_checked"] == 1
    assert len(calls) == 1


def test_refresh_merges(tmp_path):
    path = tmp_path / "snap.json"
    path.write_text(FIX.read_text())
    snap = osv.refresh([pkg("lodash", "4.17.19"), pkg("clean", "1.0.0")], path, fetch=fake_fetch([]))
    assert "npm:lodash@4.17.20" in snap["entries"]
    assert "npm:lodash@4.17.19" in snap["entries"]
    assert snap["entries"]["npm:clean@1.0.0"] == []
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


def test_malformed_record_is_an_osv_error_not_a_crash():
    def fetch(url, body=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": "GHSA-bad"}]}]}
        return {"id": "GHSA-bad", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                                                "ranges": ["oops"]}]}
    with pytest.raises(osv.OsvError, match="OSV query failed: AttributeError"):
        osv.query_osv([pkg()], fetch=fetch)
    entries, info = osv.lookup([pkg()], {"entries": {}}, fetch=fetch)
    assert entries == {} and "AttributeError" in info["live_error"]


def test_live_cache_prunes_expired_entries(monkeypatch):
    monkeypatch.delenv("OSV_OFFLINE", raising=False)
    monkeypatch.setattr(osv, "_default_fetch", fake_fetch([]))
    monkeypatch.setattr(osv, "_live_cache", {"npm:stale@1.0.0": (0.0, []), "npm:fresh@1.0.0": (9e18, [])})
    osv.lookup([pkg("other", "1.0.0")], {"entries": {}})
    assert "npm:stale@1.0.0" not in osv._live_cache
    assert {"npm:fresh@1.0.0", "npm:other@1.0.0"} <= set(osv._live_cache)
