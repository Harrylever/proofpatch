"""Performance regression gate (brief §14.1, Task 6): mapping time, candidate count and model
calls on the four targets and (when checked out locally) NodeGoat and immich must stay within
the recorded baseline's tolerance. Runs in CI as part of pytest; targets are always present."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "perf_baseline.py"
BASELINE = Path(__file__).parent / "perf_baseline.json"


def _load_script():
    spec = importlib.util.spec_from_file_location("perf_baseline", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_perf_baseline_file_is_present_and_versioned():
    base = json.loads(BASELINE.read_text())
    assert base["schema_version"] == "1"
    assert {"vuln-express", "vuln-nest", "vuln-fastapi", "vuln-flask"} <= set(base["repos"])
    assert base["time_tolerance"] >= 2.0


def _doc(**repos):
    return {"schema_version": "1", "time_tolerance": 3.0, "time_slack_ms": 250.0, "repos": repos}


def _repo(ms=10.0, candidates=2, model_calls=0):
    return {"map_ms": ms, "map_ms_min": ms, "candidates": candidates, "model_calls": model_calls}


def test_compare_reads_the_repos_of_a_full_capture_document():
    # regression: compare() once looked repos up at the top level of the capture document, so
    # every repo was skipped as "not checked out" and the gate never failed
    mod = _load_script()
    base = _doc(app=_repo(candidates=2))
    assert mod.compare(base, _doc(app=_repo(candidates=3))) == [
        "app: candidate count rose 2 -> 3 (a new false positive needs justification)"]
    assert any("map time" in p for p in mod.compare(base, _doc(app=_repo(ms=5000.0))))
    assert any("model calls" in p for p in mod.compare(base, _doc(app=_repo(model_calls=1))))
    assert mod.compare(base, _doc(app=_repo(candidates=2))) == []
    assert mod.compare(base, _doc()) == []  # a repo not checked out here is skipped


def test_mapping_performance_gate():
    mod = _load_script()
    baseline = json.loads(BASELINE.read_text())
    current = mod.capture()
    problems = mod.compare(baseline, current)
    assert problems == [], "\n".join(problems)
    # at least the four prepared targets were measured
    assert {"vuln-express", "vuln-nest", "vuln-fastapi", "vuln-flask"} <= set(current["repos"])
