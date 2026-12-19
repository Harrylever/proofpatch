"""Capture the mapping performance baseline (brief §14.1) for the CI perf gate.

Runs the offline mapper (no model calls, no Docker) over the four prepared targets and, when they
are present in `workdir/`, OWASP NodeGoat and immich. Writes `backend/tests/perf_baseline.json`.

    cd backend && uv run python ../scripts/perf_baseline.py            # capture / overwrite baseline
    cd backend && uv run python ../scripts/perf_baseline.py --check    # compare current run to baseline

`--check` is what the perf gate test uses: mapping time must stay within the stated tolerance and
candidate counts are recorded (they may drop as false positives are removed, never rise silently).
"""
import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from proofpatch.ingest import collect_files  # noqa: E402
from proofpatch.mapper import map_repo  # noqa: E402

BASELINE = ROOT / "backend" / "tests" / "perf_baseline.json"

REPOS = {
    "vuln-express": ROOT / "targets" / "vuln-express",
    "vuln-nest": ROOT / "targets" / "vuln-nest",
    "vuln-fastapi": ROOT / "targets" / "vuln-fastapi",
    "vuln-flask": ROOT / "targets" / "vuln-flask",
    "NodeGoat": ROOT / "workdir" / "nodegoat",
    "immich": ROOT / "workdir" / "immich",
}

# Gate tolerance: CI machines are slower and noisier than a laptop, so the wall-clock budget is
# generous. The point is to catch an order-of-magnitude regression (a new fixed-point loop that
# does not converge, a quadratic walk), not to benchmark CPU speed.
TIME_TOLERANCE = 3.0
TIME_SLACK_MS = 250.0


def measure(root: Path, repeat: int = 3) -> dict:
    ing = collect_files(root, 200)
    samples = []
    paths = []
    for _ in range(repeat):
        t0 = time.perf_counter()
        paths = map_repo(ing.root, ing.files)
        samples.append((time.perf_counter() - t0) * 1000.0)
    kinds: dict[str, int] = {}
    for p in paths:
        kinds[p.sink.kind] = kinds.get(p.sink.kind, 0) + 1
    return {
        "files_scanned": len(ing.files),
        "truncated": ing.truncated,
        "map_ms": round(statistics.median(samples), 2),
        # the gate uses the fastest of the samples: a transiently loaded machine should not fail it
        "map_ms_min": round(min(samples), 2),
        "map_ms_samples": [round(s, 2) for s in samples],
        "candidates": len(paths),
        "candidates_by_kind": dict(sorted(kinds.items())),
        "tainted": sum(bool(p.sink.tainted) for p in paths),
        "model_calls": 0,  # mapping is deterministic and offline
    }


def capture() -> dict:
    repos = {}
    for name, root in REPOS.items():
        if not root.is_dir():
            continue
        repos[name] = measure(root)
    return {
        "schema_version": "1",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "time_tolerance": TIME_TOLERANCE,
        "time_slack_ms": TIME_SLACK_MS,
        "repos": repos,
    }


def compare(baseline: dict, current: dict) -> list[str]:
    """Return a list of regressions (empty when the gate passes)."""
    problems = []
    tol = baseline.get("time_tolerance", TIME_TOLERANCE)
    slack = baseline.get("time_slack_ms", TIME_SLACK_MS)
    # capture() returns the whole document ({"schema_version", ..., "repos": {...}}); compare repos
    current_repos = current.get("repos", current) if isinstance(current.get("repos"), dict) else current
    for name, base in baseline.get("repos", {}).items():
        cur = current_repos.get(name)
        if cur is None:
            continue  # repo not checked out here (CI has the targets only)
        base_ms = base.get("map_ms_min", base["map_ms"])
        cur_ms = cur.get("map_ms_min", cur["map_ms"])
        limit = max(base_ms * tol, base_ms + slack)
        if cur_ms > limit:
            problems.append(f"{name}: map time {cur_ms} ms exceeds gate {limit:.0f} ms "
                            f"(baseline {base_ms} ms x{tol} + {slack} ms)")
        if cur["model_calls"] != 0:
            problems.append(f"{name}: mapping made {cur['model_calls']} model calls (must be 0)")
        if cur["candidates"] > base["candidates"]:
            problems.append(f"{name}: candidate count rose {base['candidates']} -> {cur['candidates']} "
                            "(a new false positive needs justification)")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="compare to the recorded baseline instead of writing it")
    ap.add_argument("--repos", nargs="*", help="only these repo names")
    args = ap.parse_args(argv)
    global REPOS
    if args.repos:
        REPOS = {k: v for k, v in REPOS.items() if k in args.repos}
    current = capture()
    if args.check:
        baseline = json.loads(BASELINE.read_text())
        problems = compare(baseline, current)
        print(json.dumps(current, indent=2))
        for p in problems:
            print("REGRESSION:", p, file=sys.stderr)
        return 1 if problems else 0
    BASELINE.write_text(json.dumps(current, indent=2) + "\n")
    print(f"wrote {BASELINE}")
    print(json.dumps(current, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
