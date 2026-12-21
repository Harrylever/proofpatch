"""Consumer contract (brief Task 5): structured provenance and split confidence dimensions are
additive and schema-versioned, rendered into the triage prompt within its 3000-character budget
as facts (not a verdict), and consumed by the report, /runs and saved-run replay."""
import json
from pathlib import Path

from proofpatch.mapper import Path_, Sink, Source, map_sources
from proofpatch.report import build_facts, build_report
from proofpatch.server import summarize
from proofpatch.triage import SNIPPET_BUDGET, _prompt, group_paths, rank_paths

ROOT = Path(__file__).resolve().parents[2]
GALLERY = ROOT / "gallery"

CODE = b"""
app.post('/login', (req, res) => {
  const { username } = req.body;
  const sql = `SELECT * FROM users WHERE name = '${username}'`;
  db.prepare(sql).all();
});
"""


def _path():
    paths = map_sources({"server.js": CODE})
    assert len(paths) == 1
    return paths[0]


def test_path_and_sink_serialize_old_keys_plus_versioned_new_ones():
    d = _path().to_dict()
    for key in ("id", "file", "route", "method", "handler_line", "sources", "sink", "via", "confidence",
                "condition", "guards", "unresolved", "lang", "lines", "snippet"):
        assert key in d, key  # existing keys are never renamed or removed
    for key in ("sink",):
        for old in ("kind", "call", "line", "dynamic", "file", "tainted", "trace"):
            assert old in d[key], old
    assert d["schema_version"] == "1.3" and d["sink"]["schema_version"] == "1.3"
    assert d["provenance"] and d["sink"]["provenance"]
    assert d["sink"]["taint_certainty"] == "tainted" and d["sink"]["sink_confidence"] in {"high", "medium", "low"}
    for key in ("discovery_confidence", "flow_confidence", "sink_confidence", "mitigation_confidence",
                "execution_status", "fix_status", "mitigations"):
        assert key in d, key
    json.dumps(d)  # serializable into result.json


def test_triage_prompt_renders_provenance_as_facts_within_budget():
    p = _path()
    prompt = _prompt(p)
    assert "Static analysis evidence (facts from the mapper, not a verdict)" in prompt
    assert "request input reaches it: True" not in prompt
    assert "Provenance steps:" in prompt
    assert "- source:" in prompt and "req.body" in prompt
    assert "- destructuring:" in prompt and "- sink_argument:" in prompt
    assert "Handler code:" in prompt and "db.prepare(sql)" in prompt
    # static evidence + handler code share the 3000-character budget
    body = prompt.split("Risky call:", 1)[1]
    evidence_and_code = body.split("\n", 1)[1]
    assert len(evidence_and_code) <= SNIPPET_BUDGET + 120
    assert "Handler code:\n" in evidence_and_code and evidence_and_code.split("Handler code:\n", 1)[1]


def test_long_handler_snippet_is_cut_but_provenance_stays():
    p = _path()
    p.snippet = "const filler = 1;\n" * 1000
    prompt = _prompt(p)
    assert "Provenance steps:" in prompt and "- sink_argument:" in prompt
    assert len(prompt) < 4500
    assert len(prompt.split("Handler code:\n", 1)[1]) < SNIPPET_BUDGET


def test_prompt_still_works_for_old_paths_without_new_fields():
    old = Path_(id="GET /x:a.js:1:0", file="a.js", route="/x", method="GET", handler_line=1,
                sources=[Source("req.query.q", 1)],
                sink=Sink("sql", "db.query", 1, True, "a.js", tainted=True, trace="req.query.q (a.js:1) -> q"),
                snippet="app.get('/x',(req,res)=>{ const q=req.query.q; db.query(q); });")
    prompt = _prompt(old)
    assert "Static analysis evidence" in prompt and "dataflow: tainted" in prompt
    assert "Provenance steps:" not in prompt  # old runs have no structured steps


def test_report_renders_confidence_dimensions_and_unresolved_reasons():
    p = _path().to_dict() | {"snippet": None}
    p["unresolved"] = ["this.other.service(x)"]
    result = {"source": "s", "files": 1, "candidates": 1, "triaged": 1, "run_dir": "x",
              "findings": [{"path": p, "exploitable": True, "parsed": True, "score": 9,
                            "vuln_type": "sql", "reason": "r"}],
              "exploit": {"sandbox": None, "tried": [], "proven": None, "patch": None}}
    facts = build_facts(result)
    other = facts["others"][0]
    assert other["confidence"]["flow_confidence"] and other["confidence"]["sink_confidence"]
    assert other["unresolved"] == ["this.other.service(x)"]
    md = build_report(result)["markdown"]
    assert "| Confidence | Unknown |" in md
    assert "flow " in md and "sink " in md
    assert "this.other.service(x)" in md


def test_saved_gallery_runs_still_replay_and_report():
    runs = sorted(d for d in GALLERY.glob("*-*") if (d / "result.json").exists())
    assert runs, "gallery runs are the committed end-to-end reference"
    for d in runs:
        result = json.loads((d / "result.json").read_text())
        assert summarize(result)["source"]
        report = build_report(result, None)  # template prose, no model call
        assert report["markdown"]
        facts = build_facts(result)
        assert "others" in facts


def test_rank_order_is_stable_for_grouped_paths():
    """Ranking is unchanged by the evidence fields; the order is a product decision and is
    compared before/after on the fixture set in the completion report."""
    p1 = _path()
    p2 = map_sources({"b.js": b"app.get('/y', (req, res) => { const n = 'SELECT ' + req.query.n; db.query(n); });"})[0]
    ranked = rank_paths(group_paths([p1, p2]))
    assert [(p.route, p.sink.tainted, p.sink.dynamic) for p in ranked] == [("/login", True, True),
                                                                          ("/y", True, True)]


def test_oversized_evidence_never_pushes_the_handler_code_out():
    from proofpatch.triage import MIN_CODE
    p = _path()
    p.snippet = "const filler = 1; // handler body\n" * 1000
    p.sink.trace = "req.query.q (a.js:1) -> " * 400                 # legacy trace, huge
    p.dependencies = [{"dependency": f"dep_{i}", "kind": "auth", "resolved": True} for i in range(300)]
    p.partial_reasons = ["reason " * 50] * 20
    prompt = _prompt(p)
    evidence = prompt.split("Static analysis evidence", 1)[1].split("\n\nHandler code:\n", 1)[0]
    code = prompt.split("Handler code:\n", 1)[1]
    assert len(evidence) + len(code) <= SNIPPET_BUDGET + len("Static analysis evidence")
    assert len(code) >= MIN_CODE and "handler body" in code
