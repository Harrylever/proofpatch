"""Labelled static-analysis fixtures (brief Task 1, Phase 1): every P0 defect reproduced in the
baseline table, plus the §2.1/§2.3/§2.4/§6.1 regression cases for JS/TS and Python. Cases labelled
`pending` describe Task 7 work (loop fixed point, unreachable code) and are expected to fail now."""
import json
from pathlib import Path

import pytest

from proofpatch.benchmarks import TARGETS, score_case, score_manifest, score_static
from proofpatch.ingest import collect_files
from proofpatch.mapper import map_repo

MANIFEST = Path(__file__).parent / "fixtures" / "safe_manifest.json"
ROOT = Path(__file__).resolve().parents[2]


def _cases():
    return json.loads(MANIFEST.read_text())["cases"]


def _map_case(tmp_path, case):
    root = tmp_path / case["id"]
    for rel, code in case["files"].items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code)
    return map_repo(root, list(case["files"]))


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["id"])
def test_labelled_fixture(case, tmp_path):
    if case["label"] == "pending":
        pytest.xfail("Task 7: " + (case.get("notes") or "needs the worklist/fixed point"))
    paths = _map_case(tmp_path, case)
    s = score_case(paths, case["expected"])
    got = [(f"{p.method} {p.route}", p.sink.kind, p.sink.tainted, p.sink.taint_certainty, p.sink.line)
           for p in paths]
    assert s["missed"] == [], f"missed {s['missed']}; got {got}"
    assert s["extra"] == 0, f"unexpected {s['extra']} finding(s); got {got}"


def test_manifest_covers_both_languages_and_all_four_frameworks():
    cases = _cases()
    assert {c["lang"] for c in cases} >= {"js", "ts", "python"}
    assert {c["framework"] for c in cases} >= {"express", "nestjs", "fastapi", "flask"}
    assert {"safe", "vulnerable", "ambiguous"} <= {c["label"] for c in cases}
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
    # the baseline's three reproduced P0 defects are all present as cases
    for needle in ("stale-taint-killed", "uncalled-nested-fn", "shadow"):
        assert any(needle in i for i in ids), needle


def test_safe_fixture_fp_rate_is_zero_and_flow_recall_is_full(tmp_path):
    rows = []
    for case in _cases():
        if case["label"] == "pending":
            continue
        paths = _map_case(tmp_path, case)
        rows.append({"id": case["id"], "framework": case["framework"], "lang": case["lang"],
                     "label": case["label"], "score": score_case(paths, case["expected"])})
    agg = score_manifest(rows)
    assert agg["total"]["fp_rate_on_safe"] == 0.0
    assert agg["total"]["flow_recall"] == 1.0
    assert agg["total"]["flow_precision"] == 1.0
    assert set(agg["by_framework"]) >= {"express", "nestjs", "fastapi", "flask"}


def test_two_source_branch_keeps_both_sources_in_provenance(tmp_path):
    case = next(c for c in _cases() if c["id"] == "js-branch-two-sources")
    paths = _map_case(tmp_path, case)
    assert len(paths) == 1
    p = paths[0]
    assert p.sink.tainted and p.sink.taint_certainty == "tainted"
    details = " ".join(s.get("detail", "") for s in p.sink.provenance)
    assert "req.body.a" in details and "req.query.b" in details
    assert p.schema_version == p.sink.schema_version == "1.1"
    assert p.sink.sink_confidence in {"high", "medium", "low"}
    assert p.sink.rule
    assert p.discovery_confidence in {"high", "low"} and p.flow_confidence in {"high", "medium"}
    assert p.mitigation_confidence in {"none_found", "high", "medium"}


def test_sink_receiver_provenance_confidence_levels(tmp_path):
    files = {
        "a.js": b"""
        app.get('/ctor', (req, res) => { const pool = new Pool(); pool.query('SELECT ' + req.body.q); });
        app.get('/name', (req, res) => { db.query('SELECT ' + req.body.q); });
        app.get('/look', (req, res) => { cache.query(req.body.q); response.text(req.body.q); });
        app.get('/param', (req, res) => { db.prepare('SELECT ?').all(req.body.q); });
        """,
    }
    paths = map_sources_files(files)
    by_route = {p.route: p for p in paths}
    assert by_route["/ctor"].sink.sink_confidence == "high"
    assert "database package" in by_route["/ctor"].sink.rule
    assert by_route["/name"].sink.sink_confidence == "medium"
    assert "/look" not in by_route  # non-DB receiver is not a SQL sink
    param = by_route["/param"]
    assert not param.sink.dynamic and not param.sink.tainted  # bound parameter, not the query text
    assert param.mitigation_confidence == "high"
    assert any(m["kind"] == "query_parameterisation" for m in param.mitigations)


def test_python_sql_receiver_and_text_provenance():
    src = b"""
import sqlite3
from sqlalchemy import text
from fastapi import FastAPI, Request
app = FastAPI()
conn = sqlite3.connect(':memory:')

@app.get('/text')
def t(request: Request):
    return db.execute(text('SELECT ' + request.args.get('x')))

@app.get('/look')
def l(request: Request):
    response.text(request.args.get('x'))
    thing.execute(request.args.get('x'))
    conn.execute(request.args.get('x'))
"""
    from proofpatch.pymapper import map_python
    paths = map_python({"main.py": src})
    assert {p.route for p in paths} == {"/text", "/look"}
    text_sinks = [p for p in paths if p.route == "/text"]
    assert all(p.sink.kind == "sql" and p.sink.tainted for p in text_sinks)
    assert any("sqlalchemy.text" in p.sink.rule for p in text_sinks)
    look = [p for p in paths if p.route == "/look"]
    assert len(look) == 1 and look[0].sink.call == "conn.execute"


def map_sources_files(files):
    from proofpatch.mapper import map_sources
    return map_sources(files)


@pytest.mark.parametrize("name", sorted(TARGETS))
def test_target_manifests_score_fully_tainted(name):
    root = ROOT / "targets" / name
    ing = collect_files(root, 200)
    s = score_static(map_repo(ing.root, ing.files), TARGETS[name])
    assert s["tainted"] == s["total"], s
    assert s["found"] == s["total"]


def test_unknown_certainty_is_kept_and_not_reported_as_safe(tmp_path):
    case = next(c for c in _cases() if c["id"] == "js-unknown-return")
    p = _map_case(tmp_path, case)[0]
    assert not p.sink.tainted and p.sink.taint_certainty == "unknown"
    assert p.flow_confidence == "unknown"
    assert any(s["kind"] == "assignment" and s.get("confidence") == "low" for s in p.sink.provenance)


def test_old_serialized_path_dicts_stay_readable(tmp_path):
    """Runs saved before v1.1 have no new keys: report/summary must still read them."""
    from proofpatch.report import build_report
    from proofpatch.server import summarize
    old = {"source": "old", "files": 1, "candidates": 1, "triaged": 1, "run_dir": "x",
           "findings": [{"path": {"id": "P", "file": "a.js", "route": "/x", "method": "GET", "handler_line": 1,
                                  "sources": [{"expr": "req.body", "line": 1}], "via": "", "lines": [2],
                                  "sink": {"kind": "sql", "call": "db.query", "line": 2, "dynamic": True, "file": ""}},
                         "exploitable": True, "parsed": True, "score": 9, "vuln_type": "sql", "reason": "r"}],
           "exploit": {"sandbox": None, "tried": [], "proven": None, "patch": None}}
    r = build_report(old)
    assert "| `GET /x` |" in r["markdown"] and "-" in r["markdown"]
    assert summarize(old)["findings"] == 1
