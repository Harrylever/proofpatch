"""NodeGoat count: try every exploitable finding, then score the run against NodeGoat's known flaws."""
import json

from proofpatch import pipeline
from proofpatch.benchmarks import NODEGOAT, score
from proofpatch.ingest import IngestResult


def _finding(fid, route, kind, exploitable=True):
    method, path = route.split(" ", 1)
    return {"path": {"id": fid, "method": method, "route": path, "file": "x.js",
                     "sink": {"kind": kind, "call": "c", "line": 1, "file": "x.js"}},
            "exploitable": exploitable, "parsed": True, "score": 9 if exploitable else 2, "vuln_type": kind}


def test_all_mode_keeps_trying_after_the_first_proof(tmp_path, monkeypatch):
    class FakeSandbox:
        def __init__(self, *a, **k): ...
        def __enter__(self): return self
        def __exit__(self, *a): ...

    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    proven = {"A": True, "B": False, "C": True}
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: {
        "finding_id": f["path"]["id"], "confirmed": proven[f["path"]["id"]], "proof": "marker", "attempts": []})
    ranked = [_finding("A", "POST /a", "eval"), _finding("B", "GET /b", "nosql"),
              _finding("C", "GET /c", "nosql"), _finding("D", "GET /d", "nosql", exploitable=False)]
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    out = pipeline.run_exploits(ranked, ing, object(), tmp_path / "run", top=1, all_findings=True)
    assert [t["finding_id"] for t in out["tried"]] == ["A", "B", "C"]  # every exploitable one, past top
    assert out["proven_all"] == ["A", "C"]
    assert out["proven"]["finding_id"] == "A"  # the first proof is the one the patch step fixes


def test_nodegoat_score_counts_in_scope_flaws_and_lists_the_rest():
    result = {"findings": [_finding("E", "POST /contributions", "eval"),
                           _finding("N", "GET /allocations/:userId", "nosql")],
              "exploit": {"proven_all": ["E"], "tried": [{"finding_id": "E", "confirmed": True, "proof": "marker"},
                                                          {"finding_id": "N"}]}}
    s = score(result)
    assert s["benchmark"] == "OWASP NodeGoat"
    by = {f["id"]: f["status"] for f in s["in_scope"]}
    assert by == {"ssji-contributions": "proven (marker)", "nosql-allocations": "found, not proven",
                  "ssrf-research": "missed", "redirect-learn": "missed", "vuln-deps": "missed"}
    assert (s["proven"], s["found"], s["total"]) == (1, 2, 5)
    assert len(s["out_of_scope"]) >= 8 and all("reason" in f for f in s["out_of_scope"])
    assert "1 of 5" in s["summary"]
    json.dumps(s)  # stored in result.json


def test_judged_proofs_are_labelled_apart_from_marker_proofs():
    result = {"findings": [_finding("E", "POST /contributions", "eval"), _finding("N", "GET /allocations/:userId", "nosql")],
              "exploit": {"proven_all": ["E", "N"],
                          "tried": [{"finding_id": "E", "confirmed": True, "proof": "marker"},
                                    {"finding_id": "N", "confirmed": True, "proof": "judged"}]}}
    s = score(result)
    assert {f["id"]: f["status"] for f in s["in_scope"]} == {
        "ssji-contributions": "proven (marker)", "nosql-allocations": "proven (judged)",
        "ssrf-research": "missed", "redirect-learn": "missed", "vuln-deps": "missed"}
    assert s["proven"] == 2 and "1 by marker, 1 judged" in s["summary"]


def test_known_list_names_its_source():
    assert NODEGOAT["source"].startswith("https://github.com/OWASP/NodeGoat")


def test_cli_all_mode_writes_a_replayable_event_log_and_prints_the_count(tmp_path, monkeypatch, capsys):
    from proofpatch import cli
    from proofpatch.config import Settings

    seen = {}

    def fake_audit(src, settings, **kw):
        seen.update(kw)
        kw["emit"]("step", step="ingest", status="done", files=1)
        return {"source": kw["label"], "mode": "full", "files": 1, "truncated": False, "candidates": 1,
                "triaged": 1, "findings": [], "run_dir": str(kw["run_dir"]),
                "exploit": {"mode": "full", "sandbox": None, "tried": [], "proven": None, "proven_all": []},
                "benchmark": {"summary": "1 of 2 in-scope OWASP NodeGoat flaws proven in the sandbox",
                              "in_scope": [{"title": "Server-side JavaScript injection (eval)",
                                            "route": "POST /contributions", "status": "proven"}],
                              "out_of_scope": []}}

    monkeypatch.setattr(cli.pipeline, "audit", fake_audit)
    monkeypatch.setattr(cli.Settings, "load", classmethod(lambda c: Settings("k", "https://x", "auto", 200, tmp_path)))
    cli.main(["audit", str(tmp_path), "--all", "--events", "--label", "https://github.com/OWASP/NodeGoat"])
    assert seen["all_findings"] is True and seen["exploit"] is True
    run_dir = seen["run_dir"]
    import re
    assert re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{4}", run_dir.name)  # the gallery's run-id format
    events = [json.loads(line) for line in (run_dir / "events.jsonl").read_text().splitlines()]
    assert [e["event"] for e in events] == ["run", "step", "done"]
    assert events[0]["data"]["source"] == "https://github.com/OWASP/NodeGoat"
    out = capsys.readouterr().out
    assert "1 of 2 in-scope OWASP NodeGoat flaws proven" in out and "POST /contributions" in out


def test_benchmark_goes_into_the_report_and_the_gallery_summary():
    from proofpatch.pipeline import _benchmark_markdown
    from proofpatch.server import summarize
    bm = score({"findings": [_finding("E", "POST /contributions", "eval")],
                "exploit": {"proven_all": ["E"]}})
    md = _benchmark_markdown(bm)
    assert "## Benchmark: OWASP NodeGoat" in md and "| Server-side JavaScript injection (eval) |" in md
    assert "| Using components with known vulnerabilities (Marked) | — | missed |" in md
    assert "None" not in md  # a dependency flaw has no route: never "`None`"
    res = {"source": "s", "files": 1, "findings": [], "exploit": {}, "benchmark": bm}
    assert summarize(res)["benchmark"].startswith("1 of 5 in-scope")


def test_ssrf_and_open_redirect_are_scored_in_scope_for_nodegoat():
    result = {"findings": [_finding("S", "GET /research", "ssrf"), _finding("R", "GET /learn", "open_redirect")],
              "exploit": {"proven_all": [], "tried": []}}
    s = score(result)
    by = {f["id"]: f["status"] for f in s["in_scope"]}
    assert by["ssrf-research"] == "found, not proven" and by["redirect-learn"] == "found, not proven"
    titles = {f["title"] for f in s["out_of_scope"]}
    assert "Server-side request forgery on /research" not in titles and "Open redirect on /learn" not in titles
    assert "Cross-site request forgery on /profile" in titles  # CSRF stays out of scope


def test_fixture_scoring_matches_independently_of_expectation_order():
    from types import SimpleNamespace as NS
    from proofpatch.benchmarks import score_case
    def path(line):
        return NS(method="GET", route="/x", sink=NS(kind="sql", tainted=True, taint_certainty="tainted", line=line))
    paths = [path(10), path(20)]
    broad = {"route": "GET /x", "kind": "sql"}
    specific = {"route": "GET /x", "kind": "sql", "line": 10}
    for expected in ([broad, specific], [specific, broad]):
        s = score_case(paths, expected)
        assert (s["matched"], s["missed"], s["extra"]) == (2, [], 0), expected


def test_cli_benchmark_line_renders_a_routeless_flaw_as_a_dash():
    from proofpatch import cli
    bm = score({"findings": [], "suite_findings": []})
    res = {"files": 1, "truncated": False, "candidates": 0, "triaged": 0, "findings": [], "run_dir": "/tmp/x",
           "benchmark": bm}
    out = cli.render(res)
    assert "  missed: Using components with known vulnerabilities (Marked) on —" in out
    assert "on None" not in out
