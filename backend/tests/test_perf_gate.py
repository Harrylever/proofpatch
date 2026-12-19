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


def test_mapping_performance_gate():
    mod = _load_script()
    baseline = json.loads(BASELINE.read_text())
    current = mod.capture()
    problems = mod.compare(baseline, current)
    assert problems == [], "\n".join(problems)
    # at least the four prepared targets were measured
    assert {"vuln-express", "vuln-nest", "vuln-fastapi", "vuln-flask"} <= set(current["repos"])
