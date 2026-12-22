"""CLI: ingest -> map -> triage [-> exploit + verify in the sandbox [-> patch + re-prove]].
Usage: python -m proofpatch audit <path-or-url> [--exploit] [--patch] [--top N] [--all] [--events]
       python -m proofpatch verify <receipt.zip> [--key <public.pem>]"""
import argparse
import json
import secrets
import sys
import time
from pathlib import Path

from . import pipeline, receipt
from .config import Settings
from .exploit import visible
from .nexus import Nexus
from .suites import rank_key
from .suites.deps import coverage_line, skipped_lines


def audit(src: str, settings: Settings, nexus: Nexus | None = None, run_dir: Path | None = None,
          exploit: bool = False, top: int = 3, patch: bool = False, mode: str = "full", code: str | None = None,
          all_findings: bool = False, events: bool = False, label: str | None = None) -> dict:
    """CLI defaults: map and triage only unless --exploit / --patch / --mode reason ask for more.
    `events` writes events.jsonl like the worker does, in a gallery run-id folder, so the run can be
    replayed on the page; `all_findings` tries every exploitable finding (a benchmark count)."""
    kw: dict = {}
    if events:
        run_dir = run_dir or settings.runs_dir / (time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2))
        run_dir.mkdir(parents=True, exist_ok=True)
        log = run_dir / "events.jsonl"

        def emit(event: str, **data) -> None:
            n = sum(1 for _ in log.open()) if log.exists() else 0
            with log.open("a") as f:
                f.write(json.dumps({"id": n, "event": event, "t": round(time.time(), 3), "data": data},
                                   default=str) + "\n")

        emit("run", run_id=run_dir.name, source=label or src or "pasted code", mode=mode)
        kw["emit"] = emit
    result = pipeline.audit(src, settings, code=code, mode=mode, exploit=exploit or patch or all_findings or mode == "reason",
                            patch=patch, top=top, nexus=nexus, run_dir=run_dir, label=label,
                            all_findings=all_findings, **kw)
    if events:
        from .server import summarize
        kw["emit"]("done", run_id=run_dir.name, **summarize(result))
    return result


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
    if ch := ex.get("chain"):
        status = f"PROVEN ({ch['proof']})" if ch.get("confirmed") else "not proven"
        out.append(f"Attack chain: {ch['title']}: {status} after {len(ch['attempts'])} attempt(s)")
        for a in ch["attempts"]:
            if not a.get("plan"):
                out.append(f"  attempt {a['n']}: unusable plan ({a['problem']})")
                continue
            out.append(f"  attempt {a['n']}: {len(a['plan']['steps'])} step(s), canary {a['plan']['marker']!r}"
                       + (f"; {a['problem']}" if a.get("problem") else ""))
        if ch.get("confirmed"):
            if ch.get("plan"):
                ev = ch.get("evidence") or {}
                last_step = ch["plan"]["steps"][-1]
                last_att = ch["attempts"][-1] if ch.get("attempts") else {}
                last = (last_att.get("responses") or [{}])[-1]
                out.append(f"  proof request: {last_step['method']} {last_step['path']}")
                out.append(f"  evidence: canary logged {ev.get('canary_logged')}, body marker {ev.get('body_marker')}, "
                           f"last response {last.get('status')} {(ev.get('body_excerpt') or '')[:160]!r}")
            if ch.get("patch"):
                out += render_patch(ch["patch"])
            return out  # a proven chain is the run's result; an unproven one falls through to single findings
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
    deps = sorted((f for f in res.get("suite_findings") or [] if f["family"] == "dep_cve"), key=rank_key)
    dep_scan = (res.get("suites") or {}).get("deps")
    if scan_line := coverage_line(dep_scan):
        out.append(f"Dependency scan: {scan_line}")
        out += [f"  {line}" for line in skipped_lines(dep_scan)]
    if deps:
        out.append(f"Vulnerable dependencies: {len(deps)} confirmed (advisory match)")
        for f in deps:
            sub = f["subject"]
            fixed = ", ".join(sub.get("fixed") or []) or "none published"
            reach = f["reachability"] or {}
            where = (f"imported at {', '.join(reach.get('import_sites') or [])}" if reach.get("imported")
                     else "not imported in scanned source")
            out.append(f"  {sub['package']}@{sub['version']} {', '.join(sub.get('advisories') or [])} "
                       f"{f.get('severity') or 'unknown'} fixed-in {fixed} {where}")
    if "exploit" in res:
        out += render_exploit(res["exploit"])
    if bm := res.get("benchmark"):
        out.append(f"Benchmark: {bm['summary']}")
        out += [f"  {f['status']}: {f['title']} on {f.get('route') or '—'}" for f in bm["in_scope"]]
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
    a.add_argument("--all", action="store_true", dest="all_findings",
                   help="try every exploitable finding instead of stopping at the first proof (a benchmark count)")
    a.add_argument("--events", action="store_true", help="write events.jsonl so the run can be replayed on the page")
    a.add_argument("--label", help="what the run calls its source, e.g. the repo's public URL")
    a.add_argument("--mode", choices=pipeline.MODES, default="full",
                   help="reason: no sandbox; write a proposed proof for the top lead and stop (pasted code always uses this)")
    v = sub.add_parser("verify", help="check a proof receipt's signature and files, offline")
    v.add_argument("bundle", type=Path, help="the downloaded receipt .zip")
    v.add_argument("--key", type=Path, help="public key (PEM) to check against, instead of the keys in receipt_keys/")
    args = ap.parse_args(argv)
    if args.cmd == "verify":
        try:
            keys = [receipt.load_public_key(args.key.read_bytes())] if args.key else receipt.trusted_keys()
            print(receipt.render(receipt.verify(args.bundle.read_bytes(), keys)))
        except (receipt.ReceiptError, OSError) as e:
            print(f"NOT VALID: {e}", file=sys.stderr)
            return 1
        return 0
    code = sys.stdin.read() if args.source == "-" else None
    mode = "reason" if code is not None else args.mode
    print(render(audit(None if code is not None else args.source, Settings.load(), exploit=args.exploit,
                       top=args.top, patch=args.patch, mode=mode, code=code, all_findings=args.all_findings,
                       events=args.events, label=args.label)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
