"""Per-run metrics (brief §14.1, Task 6): per-phase wall clock, mapper counters, model calls and
tokens, sandbox timings, budget exhaustion; execution/fix status on findings."""
from pathlib import Path

from test_phase1 import TARGET, fake_nexus, settings

from proofpatch.cli import audit as cli_audit
from proofpatch.ingest import collect_files
from proofpatch.mapper import map_repo
from proofpatch.pipeline import _accumulate_model, _annotate_evidence, _new_metrics, finding_card


def test_mapper_records_nodes_handlers_hops_routes():
    for name in ("vuln-express", "vuln-nest", "vuln-fastapi", "vuln-flask"):
        root = Path(__file__).resolve().parents[2] / "targets" / name
        ing = collect_files(root, 200)
        stats: dict = {}
        map_repo(ing.root, ing.files, stats=stats)
        assert stats["nodes_visited"] > 0, name
        assert stats["routes"] >= 1, name
        assert stats["handlers_analysed"] >= 1, name
        assert "hop_cap_hits" not in stats, name


def test_audit_records_metrics_in_result_and_report(tmp_path):
    reply = '{"exploitable": true, "vuln_type": "SQL injection", "score": 9, "reason": "concat"}'
    res = cli_audit(str(TARGET), settings(tmp_path), nexus=fake_nexus(tmp_path, reply),
                    run_dir=tmp_path / "run", exploit=False)
    m = res["metrics"]
    assert m["schema_version"] == "1.2"
    assert {"ingest", "map", "triage", "exploit", "report"} <= set(m["phases_ms"])
    assert all(v >= 0 for v in m["phases_ms"].values())
    assert m["mapper"]["routes"] >= 1 and m["mapper"]["handlers_analysed"] >= 1
    assert m["mapper"]["nodes_visited"] > 0
    assert m["model"]["calls"] == 1 and m["model"]["total_tokens"] == 5
    assert m["budgets"]["file_cap"] is False and m["budgets"]["hop_cap_hits"] == 0
    assert m["budgets"]["analysis_partial"] is False
    assert res["schema_version"] == "1.2"
    saved = __import__("json").loads((tmp_path / "run" / "result.json").read_text())
    assert saved["metrics"]["model"]["calls"] == 1
    assert "## Run metrics" in (tmp_path / "run" / "report.md").read_text()
    # the finding card exposes the additive confidence dimensions
    card = finding_card(res["findings"][0])
    assert "confidence" in card and "taint_certainty" in card


def test_model_metrics_count_retries_and_tokens():
    m = _new_metrics()
    _accumulate_model(m, {"step": "triage", "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
    _accumulate_model(m, {"step": "triage", "error": "HTTP 429", "attempt": 1, "latency_s": 0.1})  # retried
    _accumulate_model(m, {"step": "triage_retry", "usage": {"total_tokens": 7}})
    assert m["model"] == {"calls": 3, "retries": 2, "prompt_tokens": 10, "completion_tokens": 5,
                          "total_tokens": 22}


def _rows(tmp_path, responses):
    """Drive the real Nexus.chat with scripted HTTP responses; return the rows it logs."""
    import httpx
    from proofpatch.nexus import Nexus, NexusError
    from proofpatch.config import Settings
    queue = list(responses)
    rows: list[dict] = []
    nx = Nexus(Settings("k", "https://x.test/v1", "auto", 200, tmp_path), log_path=tmp_path / "r.jsonl",
               transport=httpx.MockTransport(lambda req: queue.pop(0)), on_call=rows.append)
    try:
        nx.chat("triage", "s", "u")
    except NexusError:
        pass
    return rows


def test_a_terminal_error_is_not_a_retry(tmp_path):
    import httpx
    m = _new_metrics()
    for row in _rows(tmp_path, [httpx.Response(400, text="bad request")]):
        _accumulate_model(m, row)
    assert (m["model"]["calls"], m["model"]["retries"]) == (1, 0)


def test_a_retried_request_counts_the_follow_up(tmp_path):
    import httpx
    ok = httpx.Response(200, json={"model": "m", "choices": [{"message": {"content": "{}"}}],
                                   "usage": {"total_tokens": 3}})
    m = _new_metrics()
    for row in _rows(tmp_path, [httpx.Response(429, text="slow down"), ok]):
        _accumulate_model(m, row)
    assert (m["model"]["calls"], m["model"]["retries"]) == (2, 1)


def _statuses(patch, proof="marker"):
    result = {"findings": [{"path": {"id": "A"}}, {"path": {"id": "B"}}, {"path": {"id": "C"}}]}
    _annotate_evidence(result, {"proven": {"finding_id": "A", "proof": proof},
                                "tried": [{"finding_id": "A", "confirmed": True, "proof": proof}, {"finding_id": "B"}],
                                "patch": patch})
    return {f["path"]["id"]: (f["path"]["execution_status"], f["path"]["fix_status"]) for f in result["findings"]}


def test_evidence_status_annotation_is_additive():
    # root cause verified: the fix is verified
    assert _statuses({"fixed": True, "root_cause_verified": True, "regression": {"normal_use_passed": True}}) == {
        "A": ("proven", "fix_verified"), "B": ("inconclusive", "not_attempted"),
        "C": ("not_attempted", "not_attempted")}


def test_blocking_only_the_original_payload_is_not_a_verified_fix():
    assert _statuses({"fixed": True, "root_cause_verified": False,
                      "outcome": "blocked_original_payload"})["A"] == ("proven", "attempted")


def test_a_judged_confirmation_is_not_proven():
    assert _statuses({}, proof="judged")["A"] == ("inconclusive", "not_attempted")


def test_sandbox_timings_exist_without_changing_isolation():
    from proofpatch.sandbox import Sandbox, detect_spec
    spec = detect_spec(TARGET, lang="js")
    sb = Sandbox(TARGET, spec)
    assert sb.build_s is None and sb.up_s is None  # filled by build()/up(); no Docker needed here
