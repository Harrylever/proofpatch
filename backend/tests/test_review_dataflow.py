"""CodeRabbit review of PR #36: bounded traces, positive evidence for SQL controls, and group
confidence derived from the merged evidence."""
import pytest

from proofpatch.dataflow import MAX_TRACE_CHARS, assign_step, join, mitigation_confidence, source_val
from proofpatch.mapper import group_paths, map_sources


def test_legacy_trace_stays_bounded_across_repeated_branch_joins():
    v = source_val("req.query.q", "a.js", 1)
    for i in range(20):  # both arms reassign: each join used to double the string
        a = assign_step(v, f"x{i}", "a.js", 10 + i)
        b = assign_step(v, f"y{i}", "a.js", 10 + i)
        v = join(a, b)
    assert len(v.trace) <= MAX_TRACE_CHARS
    assert v.trace.startswith("req.query.q")  # the source end is kept


def test_short_traces_are_unchanged():
    v = assign_step(source_val("req.body.a", "a.js", 1), "q", "a.js", 2)
    assert v.trace == "req.body.a (a.js:1) -> q (a.js:2)"


@pytest.mark.parametrize("certainty,expected", [("untainted", "high"), ("unknown", "none_found")])
def test_sql_control_needs_a_resolved_literal(certainty, expected):
    assert mitigation_confidence("sql", dynamic=False, tainted=False, certainty=certainty) == expected


def _handler(body):
    return {"a.js": ("app.get('/x', (req, res) => {\n  const id = req.query.id;\n" + body + "});\n").encode()}


@pytest.mark.parametrize("body", [
    "  db.query('SELECT 1');\n  db.query(buildQuery());\n",
    "  db.query(buildQuery());\n  db.query('SELECT 1');\n",
])
def test_group_confidence_and_controls_follow_the_merged_evidence(body):
    paths = map_sources(_handler(body))
    unknown = next(p for p in paths if p.sink.taint_certainty == "unknown")
    assert unknown.mitigations == [] and unknown.mitigation_confidence == "none_found"
    (g,) = group_paths(paths)
    assert g.sink.taint_certainty == "unknown" and g.flow_confidence == "unknown"
    assert g.mitigations == [] and g.mitigation_confidence == "none_found"


def test_a_group_of_literals_keeps_its_control():
    paths = map_sources(_handler("  db.query('SELECT 1');\n  db.query('SELECT 2');\n"))
    (g,) = group_paths(paths)
    assert [m["kind"] for m in g.mitigations] == ["query_parameterisation"]
    assert g.mitigation_confidence == "high"
