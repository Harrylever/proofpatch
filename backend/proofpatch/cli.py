"""CLI: ingest -> map -> triage [-> exploit + verify in the sandbox [-> patch + re-prove]].
Usage: python -m proofpatch audit <path-or-url> [--exploit] [--patch] [--top N]"""
import argparse
import json
import sys
from pathlib import Path

from . import pipeline
from .config import Settings
from .exploit import visible
from .nexus import Nexus


def audit(src: str, settings: Settings, nexus: Nexus | None = None, run_dir: Path | None = None,
          exploit: bool = False, top: int = 3, patch: bool = False, mode: str = "full", code: str | None = None) -> dict:
    """CLI defaults: map and triage only unless --exploit / --patch / --mode reason ask for more."""
    return pipeline.audit(src, settings, code=code, mode=mode, exploit=exploit or patch or mode == "reason",
                          patch=patch, top=top, nexus=nexus, run_dir=run_dir)


def render_exploit(ex: dict) -> list[str]:
    if ex.get("mode") == "reason":
        out = ["No sandbox in this mode: findings stay \"found, not yet proven\"."]
        if ex.get("error"):
            out.append(f"  error: {ex['error']}")
        for rec in ex.get("planned", []):
            if rec["plan"]:
                out.append(f"  proposed proof for {rec['finding_id']} (not run), marker {rec['plan']['marker']!r}:")
                out += [f"    {s['method']} {s['path']} {json.dumps(s['body'])[:160] if s['body'] is not None else ''}"
                        for s in rec["plan"]["steps"]]
            else:
                out.append(f"  no usable plan for {rec['finding_id']}: {rec['problem']}")
        return out
    out = [f"Sandbox: {ex['sandbox']['target']} at {ex['sandbox']['base_url']}" if ex.get("sandbox") else "Sandbox: not started"]
    if ex.get("error"):
        out.append(f"  error: {ex['error']}")
    for rec in ex["tried"]:
        status = f"PROVEN ({rec['proof']})" if rec["confirmed"] else "not proven"
        out.append(f"  {rec['finding_id']}: {status} after {len(rec['attempts'])} attempt(s)")
        for a in rec["attempts"]:
            if not a["plan"]:
                out.append(f"    attempt {a['n']}: unusable plan ({a['problem']})")
                continue
            last = (a.get("responses") or [{}])[-1]
            out.append(f"    attempt {a['n']}: {len(a['plan']['steps'])} step(s), marker {a['plan']['marker']!r}, "
                       f"last response {last.get('status', last.get('error'))}"
                       + (f", marker in step {a['marker_found_in_steps']}" if a.get("marker_found_in_steps") else "")
                       + (f"; judge: {a['judge']['reason']}" if a.get("judge") else ""))
        if rec["confirmed"]:
            hit = rec["attempts"][-1]
            i = (hit.get("marker_found_in_steps") or [len(hit["responses"])])[0] - 1
            step, resp = hit["plan"]["steps"][i], hit["responses"][i]
            out.append(f"    proof request: {step['method']} {step['path']} {json.dumps(step['body'])[:200]}")
            out.append(f"    evidence: {resp.get('status')} {(resp.get('marker_excerpt') or str(resp.get('body', '')))[:300]!r}")
    if pt := ex.get("patch"):
        out += render_patch(pt)
    return out


def render_patch(pt: dict) -> list[str]:
    if pt.get("skipped"):
        return [f"Patch: skipped ({pt['skipped']})"]
    out = [f"Patch: {'FIXED' if pt['fixed'] else 'NOT FIXED'} after {len(pt['attempts'])} attempt(s)"]
    for a in pt["attempts"]:
        if a.get("problem"):
            out.append(f"  attempt {a['n']}: {a['problem']}")
        elif "exploit_blocked" in a:
            out.append(f"  attempt {a['n']}: same exploit {'blocked' if a['exploit_blocked'] else 'STILL WORKS'}, "
                       f"normal use {'still works' if a['still_works'] else 'BROKEN'}")
    if pt["fixed"]:
        a = pt["attempts"][-1]
        last = a["exploit_after"][-1]
        out.append(f"  {pt['explanation']}")
        ok = next((r for r in a["check_after"] if r.get("marker_excerpt")), a["check_after"][-1])
        out.append(f"  same exploit after the patch: {last.get('status', last.get('error'))} "
                   f"{visible(str(last.get('body', '')))[:160]!r}")
        out.append(f"  normal use after the patch: {ok.get('status')} "
                   f"{visible(ok.get('marker_excerpt') or str(ok.get('body', '')))[:160]!r}")
        out += ["  " + line for line in pt["diff"].splitlines()]
    return out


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
    if "exploit" in res:
        out += render_exploit(res["exploit"])
    if rp := res.get("report"):
        if rp.get("prose"):
            out.append(f"Report: {rp['prose']['summary']}" + (" (template prose)" if rp["prose_by"] == "template" else ""))
        out.append(f"Report written to {rp['path']}")
    out.append(f"Run saved to {res['run_dir']} (routing.jsonl has the model per call)")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="proofpatch")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="audit a local path or public GitHub URL")
    a.add_argument("source", help="local path, public GitHub URL (a /tree/<branch>/<folder> URL works), "
                                   "or - to read pasted code from stdin")
    a.add_argument("--exploit", action="store_true", help="prove the top findings in the Docker sandbox")
    a.add_argument("--top", type=int, default=3, help="how many exploitable findings to try (default 3)")
    a.add_argument("--patch", action="store_true", help="fix the proven flaw and re-fire the same exploit (implies --exploit)")
    a.add_argument("--mode", choices=pipeline.MODES, default="full",
                   help="reason: no sandbox; write a proposed proof for the top lead and stop (pasted code always uses this)")
    args = ap.parse_args(argv)
    code = sys.stdin.read() if args.source == "-" else None
    mode = "reason" if code is not None else args.mode
    print(render(audit(None if code is not None else args.source, Settings.load(), exploit=args.exploit,
                       top=args.top, patch=args.patch, mode=mode, code=code)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
