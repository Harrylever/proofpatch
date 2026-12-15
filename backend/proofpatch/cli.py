"""Phase 1 CLI: ingest -> map -> triage. Usage: python -m proofpatch audit <path-or-url>"""
import argparse
import json
import sys
import time
from pathlib import Path

from .config import Settings
from .ingest import ingest
from .mapper import map_repo
from .nexus import Nexus
from .triage import triage


def audit(src: str, settings: Settings, nexus: Nexus | None = None, run_dir: Path | None = None) -> dict:
    run_dir = run_dir or settings.runs_dir / time.strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    ing = ingest(src, run_dir / "work", settings.max_files)
    paths = map_repo(ing.root, ing.files)
    nexus = nexus or Nexus(settings, log_path=run_dir / "routing.jsonl")
    ranked = triage(paths, nexus, settings.max_triage) if paths else []
    result = {"source": src, "files": len(ing.files), "truncated": ing.truncated,
              "candidates": len(paths), "triaged": len(ranked), "findings": ranked, "run_dir": str(run_dir)}
    (run_dir / "result.json").write_text(json.dumps(result, indent=2))
    return result


def render(res: dict) -> str:
    out = [f"Scanned {res['files']} files" + (" (truncated at cap)" if res["truncated"] else "")
           + f", {res['candidates']} candidate paths, {res['triaged']} triaged"
           + (f", {sum(not f['parsed'] for f in res['findings'])} UNSCORED" if any(not f["parsed"] for f in res["findings"]) else "")]
    for i, f in enumerate(res["findings"], 1):
        p = f["path"]
        where = ",".join(map(str, p["lines"])) if len(p["lines"]) > 1 else p["sink"]["line"]
        label = "EXPLOITABLE" if f["exploitable"] else "unlikely"
        head = f"[{f['score']}/10] {f['vuln_type']} {label}" if f["parsed"] else "[unscored] model reply unparseable"
        out.append(
            f"{i}. {head}: "
            f"{p['method']} {p['route']}  {p['sink']['file'] or p['file']}:{where} "
            f"({p['sink']['kind']} via {p['sink']['call']}"
            f"{', through ' + p['via'] if p['via'] else ''})\n   {f['reason']}")
    out.append(f"Run saved to {res['run_dir']} (routing.jsonl has the model per call)")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="proofpatch")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="audit a local path or public GitHub URL")
    a.add_argument("source")
    args = ap.parse_args(argv)
    print(render(audit(args.source, Settings.load())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
