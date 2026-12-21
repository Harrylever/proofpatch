"""Review-fix coverage for the dependency suite: scan-error visibility without lockfiles,
entry-level skips in coverage, multiline import reachability, accurate remediation wording,
Poetry registry sources, and strict OSV querybatch validation."""
import copy

import pytest

from proofpatch.cli import render
from proofpatch.report import build_facts, to_markdown
from proofpatch.suites import deps, lockfiles, osv
from test_suites_deps import SNAP, _repo
from test_suites_report import _result


def test_coverage_line_shows_error_without_lockfiles_and_stays_silent_otherwise():
    err = {**deps._blank(), "error": "scan failed: RuntimeError: boom"}
    assert deps.coverage_line(err) == "scan failed: RuntimeError: boom; results incomplete"
    assert deps.coverage_line(deps._blank()) is None


def test_early_scan_error_renders_in_report_and_cli():
    r = _result([])
    r["exploit"] = {}
    r["suites"] = {"deps": {**deps._blank(), "error": "scan failed: RuntimeError: boom"}}
    r["truncated"] = False
    r["triaged"] = 0
    r["findings"] = []
    r["run_dir"] = "/tmp/run"
    for k in ("exploit", "report", "benchmark"):
        r.pop(k, None)
    md = to_markdown({"facts": build_facts(r), "prose": None})
    assert "Dependency scan: scan failed: RuntimeError: boom; results incomplete." in md
    assert "No checked package version matched a published advisory." not in md
    out = render(r)
    assert "Dependency scan: scan failed: RuntimeError: boom; results incomplete" in out


def test_reachability_matches_multiline_require(tmp_path):
    (tmp_path / "a.js").write_text('const x = require(\n  "lodash"\n);\nconst y = require("lodash/fp");\n')
    reach = deps.reachability_for("lodash", "npm", tmp_path, ["a.js"])
    assert reach == {"imported": True, "import_sites": ["a.js:1", "a.js:4"]}


def test_reachability_keeps_single_line_and_cap(tmp_path):
    (tmp_path / "a.js").write_text("".join(f"import 'lodash';\n" for _ in range(8)))
    reach = deps.reachability_for("lodash", "npm", tmp_path, ["a.js"])
    assert reach["import_sites"] == [f"a.js:{i}" for i in range(1, 6)]


def test_skipped_entries_are_kept_and_shown_distinctly(tmp_path):
    _repo(tmp_path, "")
    (tmp_path / "package-lock.json").write_text(
        '{"name":"x","lockfileVersion":1,"dependencies":{"lodash":{"version":"npm:lodash@4.17.20"}}}')
    out = deps.detect(tmp_path, [], [], {}, snapshot=SNAP, fetch=lambda *a, **k: {})
    assert out == []
    s = deps.last_summary()
    assert s["skipped"] == {}  # not a whole-file failure
    assert s["skipped_entries"] == {"package-lock.json": ["lodash: non-registry version npm:lodash@4.17.20"]} \
        or "lodash" in str(s["skipped_entries"])
    assert "1 entry skipped (non-registry or unparseable, not checked)" in deps.coverage_line(s)
    assert any(line.startswith("skipped entry in package-lock.json: ") for line in deps.skipped_lines(s))


def test_remediation_names_the_range_fixed_version_without_or_later(tmp_path):
    _repo(tmp_path, "")
    out = deps.detect(tmp_path, [], [], {}, snapshot=SNAP, fetch=lambda *a, **k: {})
    rem = out[0]["remediation"]
    assert "fixed version for the affected range" in rem
    assert "or later" not in rem


def test_poetry_legacy_index_is_a_registry_source(tmp_path):
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "idna"\nversion = "3.4"\n'
        '[package.source]\ntype = "legacy"\nurl = "https://mirror.example/simple"\nreference = "mirror"\n\n'
        '[[package]]\nname = "localpkg"\nversion = "1.0.0"\n'
        '[package.source]\ntype = "directory"\nurl = "/src/localpkg"\n\n'
        '[[package]]\nname = "gitpkg"\nversion = "2.0.0"\n'
        '[package.source]\ntype = "git"\nurl = "https://example/gitpkg.git"\n')
    parsed = lockfiles.parse_lockfile(tmp_path / "poetry.lock", tmp_path)
    assert [(p.name, p.version, p.direct) for p in parsed.packages] == [("idna", "3.4", False)]
    assert len(parsed.skipped_entries) == 2


@pytest.mark.parametrize("results", [[None], [False], [0], [[]], [{"vulns": [{}]}], [{"vulns": ["GHSA-x"]}]])
def test_malformed_querybatch_elements_raise_not_clean(results):
    p = lockfiles.LockedPackage("lodash", "4.17.20", "npm", True, "package-lock.json")

    def fetch(url, body=None):
        return {"results": results}
    with pytest.raises(osv.OsvError):
        osv.query_osv([p], fetch=fetch)


def test_empty_dict_result_is_still_clean():
    p = lockfiles.LockedPackage("lodash", "4.17.20", "npm", True, "package-lock.json")

    def fetch(url, body=None):
        return {"results": [{}]}
    assert osv.query_osv([p], fetch=fetch) == {"npm:lodash@4.17.20": []}


def test_pypi_import_line_skips_blank_lines(tmp_path):
    (tmp_path / "a.py").write_text("# header\n\nimport requests\n")
    reach = deps.reachability_for("requests", "PyPI", tmp_path, ["a.py"])
    assert reach == {"imported": True, "import_sites": ["a.py:3"]}


def test_reachability_returns_earliest_five_across_patterns(tmp_path):
    body = 'import "lodash";\nconst a = require("lodash");\nconst b = require(\n"lodash"\n);\n'
    body += 'import "lodash";\nconst c = require("lodash");\nimport "lodash";\n'
    (tmp_path / "a.js").write_text(body)
    reach = deps.reachability_for("lodash", "npm", tmp_path, ["a.js"])
    assert reach["import_sites"] == ["a.js:1", "a.js:2", "a.js:3", "a.js:6", "a.js:7"]


def test_lockfile_skip_diagnostics_redact_url_credentials(tmp_path):
    (tmp_path / "package-lock.json").write_text(
        '{"name":"x","lockfileVersion":3,"packages":{"":{"dependencies":{"priv":"git+https://user:s3cret@example.com/o/r.git"}},'
        '"node_modules/priv":{"version":"1.0.0","resolved":"git+https://user:s3cret@example.com/o/r.git"}}}')
    parsed = lockfiles.parse_lockfile(tmp_path / "package-lock.json", tmp_path)
    assert parsed.packages == []
    assert parsed.skipped_entries and all("s3cret" not in s and "user" not in s for s in parsed.skipped_entries)
    assert any("git+https://***@example.com/o/r.git" in s for s in parsed.skipped_entries)


def test_duplicate_match_does_not_evict_a_selected_site(tmp_path):
    body = 'export { map } from "lodash";\n' + "".join('require("lodash");\n' for _ in range(5))
    (tmp_path / "a.js").write_text(body)
    reach = deps.reachability_for("lodash", "npm", tmp_path, ["a.js"])
    assert reach["import_sites"] == ["a.js:1", "a.js:2", "a.js:3", "a.js:4", "a.js:5"]


def test_redaction_is_linear_on_pathological_input():
    import time
    text = "a-" * 20000
    t0 = time.perf_counter()
    assert lockfiles._redact(text) == text
    assert time.perf_counter() - t0 < 1.0
    assert lockfiles._redact("git+https://user:s3cret@host/r.git") == "git+https://***@host/r.git"
    assert lockfiles._redact("see https://u:p@host/x and http://plain/y") == "see https://***@host/x and http://plain/y"


@pytest.mark.parametrize("url,expected", [
    ("git+https://user:p@ss@github.com/o/r.git", "git+https://***@github.com/o/r.git"),
    ("https://user:p'ass@host/pkg", "https://***@host/pkg"),
    ('https://user:p"ss@host/pkg', "https://***@host/pkg"),
    ("https://user:p%40ss@host/pkg", "https://***@host/pkg"),
    ("https://user:pass@host/pkg", "https://***@host/pkg"),
    ("https://user:pw@host.example?x=a@b", "https://***@b"),  # fail-safe: host-like text after @ is not trusted
    ("https://user:p?ss@host/x", "https://***@host/x"),
    ("https://user:p#ss@host/x", "https://***@host/x"),
    ("https://host.example?x=a@b", "https://host.example?x=a@b"),
    ("https://host.example:8080?x=a", "https://host.example:8080?x=a"),
    ("https://host.example:8080?x=a@b", "https://***@b"),  # ambiguous host:port vs raw password: redact
    ("git+https://user:123?ss@host/x", "git+https://***@host/x"),
    ("git+https://user:123#ss@host/x", "git+https://***@host/x"),
    ("https://user:p@ss?word@host/x", "https://***@host/x"),
    ("https://user:p@ss#word@host/x", "https://***@host/x"),
    ("https://user:p@ss?word@host.example/x", "https://***@host.example/x"),
    ("https://user:pw@host.example:8080?x=a@b", "https://***@b"),
    ("https://user:p@ss.example?word@host/x", "https://***@host/x"),  # dotted password fragment
    ("https://user:p@ss.example#word@host/x", "https://***@host/x"),
    ("https://user:" + "a" * 2100 + "?b@host/x", "https://***@host/x"),
    ("https://user:" + "a" * 2100 + "#b@host/x", "https://***@host/x"),
    ("see http://plain/y?x=a@b ok", "see http://plain/y?x=a@b ok"),
])
def test_redaction_consumes_complete_userinfo(url, expected):
    assert lockfiles._redact(url) == expected


def test_redaction_has_no_backtracking_on_dotted_authority():
    import time
    for n in (24, 2000):
        url = "git+https://u:p@" + "a." * n + "a:bad?x=@h/x"
        t0 = time.perf_counter()
        assert lockfiles._redact(url) == "git+https://***@h/x"
        assert time.perf_counter() - t0 < 1.0


def test_redaction_is_linear_on_repeated_urls():
    import time
    text = "https://a/x " * 40000
    t0 = time.perf_counter()
    assert lockfiles._redact(text) == text
    assert time.perf_counter() - t0 < 1.0
    assert lockfiles._redact("https://a/x " * 40000 + "git+https://user:s3cret@host/r.git") == (
        "https://a/x " * 40000 + "git+https://***@host/r.git")


@pytest.mark.parametrize("name", ["uv.lock", "poetry.lock"])
def test_whole_file_parse_error_is_redacted(tmp_path, name):
    (tmp_path / name).write_text('["git+https://u:s3cret@h/x"]\n["git+https://u:s3cret@h/x"]\n')
    parsed = lockfiles.parse_lockfile(tmp_path / name, tmp_path)
    assert parsed.packages == []
    assert parsed.skipped_reason and "could not parse" in parsed.skipped_reason
    assert "s3cret" not in parsed.skipped_reason
    assert "***@h/x" in parsed.skipped_reason
