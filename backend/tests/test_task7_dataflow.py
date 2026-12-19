"""Task 7: dataflow completion — loop fixed point, reachability, non-convergence and budget
exhaustion are visible (partial analysis), never silently treated as safe or converged."""
from test_phase1 import fake_nexus, settings

from proofpatch.cli import audit as cli_audit
from proofpatch.mapper import map_sources
from proofpatch.pymapper import map_python
from proofpatch.report import build_facts
from proofpatch.triage import _prompt

LOOP_JS = b"""
app.get('/x', (req, res) => {
  let v = 'safe';
  for (let i = 0; i < 2; i++) { db.query(v); v = req.body.v; }
});
"""

LOOP_PY = b"""
import sqlite3
from fastapi import FastAPI, Request
app = FastAPI()
conn = sqlite3.connect(':memory:')

@app.get('/x')
def handler(request: Request):
    v = 'safe'
    for i in range(2):
        conn.execute(v)
        v = request.query_params.get('v')
"""


def test_loop_fixed_point_converges_and_is_recorded():
    stats: dict = {}
    paths = map_sources({"a.js": LOOP_JS}, stats=stats)
    assert len(paths) == 1 and paths[0].sink.tainted and not paths[0].analysis_partial
    assert stats["loop_iterations"] >= 2 and stats["blocks_visited"] > 0 and stats["transfer_ops"] > 0
    assert stats.get("analysis_partial_functions", 0) == 0
    pstats: dict = {}
    py = map_python({"main.py": LOOP_PY}, stats=pstats)
    assert len(py) == 1 and py[0].sink.tainted and not py[0].analysis_partial
    assert pstats["loop_iterations"] >= 2


def test_non_convergence_marks_partial_analysis_visibly(monkeypatch):
    import proofpatch.mapper as mapper
    monkeypatch.setattr(mapper, "MAX_LOOP_ITERATIONS", 1)
    stats: dict = {}
    paths = map_sources({"a.js": LOOP_JS}, stats=stats)
    p = paths[0]
    assert p.analysis_partial and p.sink.analysis_partial
    assert any("did not converge" in r for r in p.partial_reasons)
    assert p.flow_confidence in {"low", "medium"}  # partial analysis is never hidden as high confidence
    assert stats["analysis_partial_functions"] == 1
    assert any("did not converge" in r for r in stats["partial_reasons"])
    prompt = _prompt(p)
    assert "partially analysed" in prompt and "did not converge" in prompt
    facts = build_facts({"source": "s", "files": 1, "candidates": 1, "triaged": 1,
                         "findings": [{"path": p.to_dict() | {"snippet": None}, "exploitable": True, "parsed": True,
                                       "score": 9, "vuln_type": "sql", "reason": "r"}],
                         "exploit": {"sandbox": None, "tried": [], "proven": None, "patch": None}})
    assert facts["others"][0]["partial_reasons"]


def test_python_non_convergence_marks_partial_analysis_visibly(monkeypatch):
    import proofpatch.pymapper as pymapper
    monkeypatch.setattr(pymapper, "MAX_LOOP_ITERATIONS", 1)
    stats: dict = {}
    code = ("import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
            "conn = sqlite3.connect(':memory:')\n\n@app.get('/x')\ndef handler(request: Request):\n"
            "    v = 'safe'\n    for i in range(2):\n        q = 'SELECT ' + v\n        conn.execute(q)\n"
            "        v = request.query_params.get('v')\n")
    paths = map_python({"main.py": code.encode()}, stats=stats)
    assert paths and paths[0].analysis_partial and any("did not converge" in r for r in paths[0].partial_reasons)
    assert stats["analysis_partial_functions"] == 1


def test_analysis_budget_exhaustion_is_recorded_for_both_mappers(monkeypatch):
    import proofpatch.mapper as mapper
    import proofpatch.pymapper as pymapper
    monkeypatch.setattr(mapper, "ANALYSIS_BUDGET", 10)
    js = (b"app.get('/x', (req, res) => {\n  let v = req.body.v;\n  db.query(v);\n"
          b"  for (let i = 0; i < 3; i++) { v = v + 'x'; }\n});\n")
    stats: dict = {}
    paths = map_sources({"a.js": js}, stats=stats)
    assert stats["analysis_budget_exhausted"] is True and stats["analysis_partial_functions"] >= 1
    assert any("budget" in r for r in stats["partial_reasons"])
    assert paths and paths[0].analysis_partial
    monkeypatch.setattr(pymapper, "ANALYSIS_BUDGET", 10)
    py = ("import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
          "conn = sqlite3.connect(':memory:')\n\n@app.get('/x')\ndef handler(request: Request):\n"
          "    v = request.query_params.get('v')\n    conn.execute(v)\n    for i in range(3):\n        v = v + 'x'\n")
    pstats: dict = {}
    pps = map_python({"main.py": py.encode()}, stats=pstats)
    assert pstats["analysis_budget_exhausted"] is True and pstats["analysis_partial_functions"] >= 1
    assert pps and pps[0].analysis_partial


def test_run_record_and_report_show_partial_analysis(tmp_path, monkeypatch):
    import proofpatch.mapper as mapper
    monkeypatch.setattr(mapper, "MAX_LOOP_ITERATIONS", 1)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.js").write_bytes(LOOP_JS)
    reply = '{"exploitable": true, "vuln_type": "SQL injection", "score": 9, "reason": "loop"}'
    res = cli_audit(str(repo), settings(tmp_path), nexus=fake_nexus(tmp_path, reply),
                    run_dir=tmp_path / "run", exploit=False)
    b = res["metrics"]["budgets"]
    assert b["analysis_partial"] is True and b["partial_functions"] >= 1
    assert res["metrics"]["mapper"]["loop_iterations"] >= 1
    assert res["findings"][0]["path"]["analysis_partial"] is True
    md = (tmp_path / "run" / "report.md").read_text()
    assert "analysis is partial" in md and "did not converge" in md
    assert "## Run metrics" in md


def test_python_dynamic_untraced_candidate_is_not_dropped():
    from proofpatch.pymapper import _sinks, _Repo
    src = b"import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\nconn = sqlite3.connect(':memory:')\n" \
          b"@app.get('/x')\ndef h(request: Request):\n    q = 'SELECT ' + unknown_part\n    conn.execute(q)\n"
    repo = _Repo({"main.py": src})
    fn = repo.files["main.py"].funcs["h"]
    sinks = _sinks(fn, "main.py", {}, {"request"}, repo=repo)
    assert any(s.kind == "sql" and s.dynamic and not s.tainted for s in sinks)
