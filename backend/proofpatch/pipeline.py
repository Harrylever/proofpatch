"""The 7-step run, shared by the CLI and the web worker.

`emit(event, **data)` is called as the run progresses; the worker streams these to the page:
  step    {step, status: start|done|skipped|error, ...summary}
  finding {finding, n, total}: one path triage just scored; triage's `done` step carries the ranked list
  model   one Nexus call: {step, model, latency_s, finish_reason, tokens} or {step, error}
  attempt one exploit / verify / patch / re-prove attempt (see exploit.prove, patch.patch_and_reprove)
Modes: "full" proves in the Docker sandbox and patches; "reason" (pasted code, public worker) stops
after writing an exploit plan for the top lead, which is shown but never run.
"""
import json
import time
from contextlib import nullcontext
from pathlib import Path

from .benchmarks import score
from .chain import chain_record, patch_chain, prove_chain
from .config import Settings
from .dataflow import SCHEMA_VERSION
from .detect import detect
from .evidence import finding_state, verification_summary
from .families import chain_candidate
from .exploit import plan_only, prove
from .ingest import IngestResult, collect_files, ingest, save_paste
from .ir import build_ir
from .mapper import map_repo
from .nexus import Nexus, NexusError
from .patch import patch_and_reprove
from .remote import Ledger, RemoteDocker, RemoteError
from .report import build_report
from .sandbox import CANARY, Sandbox, SandboxError, copy_source, detect_spec
from .standards import tags_for
from .triage import triage
from . import suites
from .suites import deps as suites_deps

MODES = ("full", "reason")


def _quiet(*_a, **_k) -> None:
    pass


WORKSPACE_DIRS = {"apps", "packages", "services"}  # monorepo app boundaries: apps/<name>/...
WORKER_DIRS = {"maintenance", "worker", "workers", "admin-api", "microservices"}  # a second app in one tree


def _app_of(route_file: str) -> str | None:
    """Which app a route belongs to, only where the path establishes an app boundary: a workspace
    app (`apps/api/...`) or a separate worker inside one source tree (immich's `src/maintenance`).
    A feature folder (`src/users/users.controller.ts`) is not an app, so it gets no badge."""
    parts = route_file.split("/")[:-1]
    for i, part in enumerate(parts[:-1]):
        if part in WORKSPACE_DIRS:
            return parts[i + 1]
    for part in parts:
        if part in WORKER_DIRS:
            return part
    return None


def _benchmark_markdown(bm: dict) -> str:
    def route(f: dict) -> str:  # a dependency flaw has no route
        return f"`{f['route']}`" if f.get("route") else "—"

    rows = "\n".join(f"| {f['title']} | {route(f)} | {f['status']} |" for f in bm["in_scope"])
    out_rows = "\n".join(f"- {f['title']}: {f['reason']}" for f in bm["out_of_scope"])
    return (f"\n\n## Benchmark: {bm['benchmark']}\n\n{bm['summary']}.\n\n"
            f"| Documented flaw | Route | Result |\n|---|---|---|\n{rows}\n\n"
            f"Outside what proofpatch maps:\n\n{out_rows}\n\nSource: {bm['source']}\n")


def _is_nodegoat(root: Path) -> bool:
    try:
        return json.loads((root / "package.json").read_text()).get("name") == "owasp-nodejs-goat"
    except (OSError, json.JSONDecodeError):
        return False


def finding_card(f: dict) -> dict:
    """What the page needs to draw one finding before any proof exists. The label comes from the
    sink kind's CWE title, not the model's free text, so the label, the filter and the CWE tag
    always agree ("Path traversal", never "path_traversal")."""
    p = f["path"]
    kind = p["sink"]["kind"]
    lines = p.get("lines") or [p["sink"]["line"]]
    std = tags_for(kind)
    return {"id": p["id"], "route": f"{p['method']} {p['route']}", "kind": kind,
            "label": std["title"] if std else f["vuln_type"],
            "where": f"{p['sink'].get('file') or p['file']}:{','.join(map(str, lines))}",
            "call": p["sink"]["call"], "via": p.get("via") or None, "score": f["score"],
            "exploitable": f["exploitable"], "parsed": f["parsed"], "vuln_type": f["vuln_type"],
            "reason": f["reason"], "tags": std if f["exploitable"] else None,
            "app": _app_of(p.get("route_file") or p["file"]),
            "guards": p.get("guards") or [], "unresolved": p.get("unresolved") or [],
            # additive (v1.1): split confidence dimensions and taint certainty; old runs lack them
            "confidence": {k: p.get(k) for k in ("discovery_confidence", "flow_confidence",
                                                 "sink_confidence", "mitigation_confidence") if p.get(k)},
            "taint_certainty": (p.get("sink") or {}).get("taint_certainty") or ""}


def model_row(row: dict) -> dict:
    keep = {k: row.get(k) for k in ("step", "model", "latency_s", "finish_reason", "error", "attempt")}
    keep["tokens"] = (row.get("usage") or {}).get("total_tokens")
    return {k: v for k, v in keep.items() if v is not None}


def _new_metrics() -> dict:
    """§14.1 instrumentation recorded with every run (additive to result.json)."""
    return {
        "schema_version": SCHEMA_VERSION,
        "phases_ms": {},
        "mapper": {},
        "model": {"calls": 0, "retries": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "sandbox": {},
        "budgets": {"file_cap": False, "hop_cap_hits": 0, "analysis_partial": False},
    }


def _accumulate_model(metrics: dict, row: dict) -> None:
    m = metrics["model"]
    m["calls"] += 1
    # a retry is a FOLLOW-UP request: Nexus logs a failure it will retry with attempt=1; a terminal
    # error (HTTP 4xx, or the failure after the retry) makes no further request. A `*_retry` step
    # is a new call made because the previous reply was unusable.
    if ("error" in row and row.get("attempt") == 1) or str(row.get("step", "")).endswith("_retry"):
        m["retries"] += 1
    usage = row.get("usage") or {}
    for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
        try:
            m[k] += int(usage.get(k) or 0)
        except (TypeError, ValueError):
            pass


def _annotate_evidence(result: dict, exploit_out: dict) -> None:
    """Set execution_status / fix_status / evidence_state on each finding (additive, never a
    verdict). The evidence state machine separates proven (marker) from judged (inconclusive) and
    exploit_blocked from fix_verified."""
    proven_id = (exploit_out.get("proven") or {}).get("finding_id")
    proven_proof = (exploit_out.get("proven") or {}).get("proof")
    tried = {t.get("finding_id"): t for t in exploit_out.get("tried") or []}
    patch = exploit_out.get("patch") or {}
    chain = exploit_out.get("chain") or {}
    chain_ids = set(chain.get("finding_ids") or []) if chain.get("confirmed") else set()
    for f in result.get("findings", []):
        p = f.get("path") or {}
        fid = p.get("id")
        tr = tried.get(fid)
        if fid in chain_ids:  # proven as part of the chain; the chain record holds the fix outcome
            p["execution_status"] = "proven"
            p["proof_binding"] = "chain"
            p["chain"] = chain.get("id")
            p.setdefault("fix_status", "not_attempted")
            # the chain record is the attempt: with tr=None a strong candidate would stay strong_candidate
            p["evidence_state"] = finding_state(p, chain, proven=True, patch=None)
            f["evidence_state"] = p["evidence_state"]
            continue
        marker_proven = fid == proven_id and proven_proof == "marker"
        if marker_proven:  # a judged confirmation is never `proven` (it follows the inconclusive branch)
            p["execution_status"] = "proven"
            if patch.get("root_cause_verified"):
                p["fix_status"] = "fix_verified"
            elif patch and not patch.get("skipped"):
                p["fix_status"] = "attempted"  # incl. original payload blocked without root-cause proof
        elif fid in tried or fid == proven_id:
            p["execution_status"] = "inconclusive"
        else:
            p.setdefault("execution_status", "not_attempted")
        p.setdefault("fix_status", "not_attempted")
        p["evidence_state"] = finding_state(p, tr, proven=marker_proven,
                                            patch=patch if marker_proven else None)
        f["evidence_state"] = p["evidence_state"]


suite_card = suites.card


def _scan(ing: IngestResult, paths: list, stack: dict, emit, metrics: dict, *, pasted: bool) -> tuple[list, dict]:
    """The static suites scan: no model calls, no repo code run. Returns (findings, suites summary)."""
    if pasted:
        emit("step", step="scan", status="skipped", reason="pasted code has no lockfiles")
        metrics["phases_ms"]["scan"] = 0.0
        return [], {}
    emit("step", step="scan", status="start")
    t0 = time.perf_counter()
    try:
        found = suites.run_static(ing.root, ing.files, paths, stack)
        summary = suites_deps.last_summary()
    except Exception as exc:  # noqa: BLE001 - a scan failure must never abort the audit
        metrics["phases_ms"]["scan"] = round((time.perf_counter() - t0) * 1000, 2)
        reason = f"scan failed: {type(exc).__name__}: {exc}"[:300]
        emit("step", step="scan", status="skipped", reason=reason)
        return [], {"deps": {**suites_deps.last_summary(), "error": reason}}
    metrics["phases_ms"]["scan"] = round((time.perf_counter() - t0) * 1000, 2)
    emit("step", step="scan", status="done", findings=[suites.card(f) for f in found], summary=summary)
    return found, {"deps": summary}


def audit(src: str | None, settings: Settings, *, code: str | None = None, mode: str = "full",
          exploit: bool = True, patch: bool = True, top: int = 3, nexus: Nexus | None = None,
          run_dir: Path | None = None, emit=_quiet, label: str | None = None,
          prebuilt: dict | None = None, remote: bool = False, all_findings: bool = False) -> dict:
    """Run the pipeline on a repo (`src`: local path or public GitHub URL) or on pasted `code`.
    `label` is what the run calls its source (a prepared target's public URL, not its server path).
    `prebuilt` runs the target from its prepared image (public worker) instead of building the repo.
    `remote` runs the sandbox stage on a throwaway Railway sandbox, destroyed when the stage ends."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    run_dir = run_dir or settings.runs_dir / time.strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    metrics = _new_metrics()
    nexus = nexus or Nexus(settings, log_path=run_dir / "routing.jsonl")

    def on_model(row: dict) -> None:
        _accumulate_model(metrics, row)
        emit("model", **model_row(row))

    nexus.on_call = on_model
    source = label or (src if code is None else "pasted code")

    emit("step", step="ingest", status="start", source=source)
    t_phase = time.perf_counter()
    ing: IngestResult = (collect_files(save_paste(code, run_dir / "work"), settings.max_files) if code is not None
                         else ingest(src, run_dir / "work", settings.max_files, runs_dir=settings.runs_dir))
    # identify the stack (no model calls); pasted code has no manifest, so it is never stopped here
    stack = detect(ing.root) if code is None else {"apps": [], "supported": True, "message": "pasted code"}
    metrics["phases_ms"]["ingest"] = round((time.perf_counter() - t_phase) * 1000, 2)
    metrics["budgets"]["file_cap"] = bool(ing.truncated)
    metrics["budgets"]["max_files"] = settings.max_files
    emit("step", step="ingest", status="done", files=len(ing.files), truncated=ing.truncated, stack=stack)

    emit("step", step="map", status="start")
    t_phase = time.perf_counter()
    paths = map_repo(ing.root, ing.files, stats=metrics["mapper"], contents=ing.contents)
    metrics["phases_ms"]["map"] = round((time.perf_counter() - t_phase) * 1000, 2)
    metrics["budgets"]["hop_cap_hits"] = metrics["mapper"].get("hop_cap_hits", 0)
    metrics["budgets"]["partial_functions"] = metrics["mapper"].get("analysis_partial_functions", 0)
    metrics["budgets"]["analysis_budget_exhausted"] = bool(metrics["mapper"].get("analysis_budget_exhausted"))
    metrics["budgets"]["hop_truncated_routes"] = metrics["mapper"].get("hop_truncated_routes", 0)
    metrics["budgets"]["call_depth_hits"] = metrics["mapper"].get("call_depth_hits", 0)
    metrics["budgets"]["context_cap_hits"] = metrics["mapper"].get("context_cap_hits", 0)
    metrics["budgets"]["call_edge_cap_hits"] = metrics["mapper"].get("call_edge_cap_hits", 0)
    metrics["budgets"]["analysis_partial"] = any(
        metrics["budgets"].get(k, 0) > 0 for k in (
            "hop_cap_hits", "partial_functions", "hop_truncated_routes", "call_depth_hits",
            "context_cap_hits", "call_edge_cap_hits"))
    suite_findings, suites_summary = _scan(ing, paths, stack, emit, metrics, pasted=code is not None)
    if not stack["supported"] and not paths:
        # nothing proofpatch maps: say so plainly instead of a misleading "nothing to prove"
        emit("step", step="map", status="skipped", reason=stack["message"])
        for s in ("triage", "exploit", "verify", "patch"):
            emit("step", step=s, status="skipped", reason=stack["message"])
        metrics["phases_ms"]["triage"] = metrics["phases_ms"]["exploit"] = metrics["phases_ms"]["patch"] = 0.0
        result = {"source": source, "commit": ing.commit, "mode": mode, "schema_version": SCHEMA_VERSION, "files": len(ing.files),
                  "truncated": ing.truncated, "candidates": 0, "triaged": 0, "findings": [],
                  "run_dir": str(run_dir), "stack": stack, "unsupported": stack["message"], "metrics": metrics,
                  "suite_findings": suite_findings, "suites": suites_summary}
        result["verification"] = verification_summary(None)
        result["ir"] = build_ir([], source_label=source, files=len(ing.files), truncated=ing.truncated,
                                stack=stack, findings=[], exploit={}, metrics=metrics)
        emit("step", step="report", status="start")
        t_phase = time.perf_counter()
        report = build_report(result, nexus)  # nothing proven, so no model call
        metrics["phases_ms"]["report"] = round((time.perf_counter() - t_phase) * 1000, 2)
        report["markdown"] += f"\n\n## Stack\n\n{stack['message']}\n"
        write_report_files(run_dir, report)
        result["report"] = {k: v for k, v in report.items() if k != "markdown"} | {"path": str(run_dir / "report.md")}
        emit("step", step="report", status="done", markdown=report["markdown"], prose=report["prose"],
             prose_by=report["prose_by"], agent_prompt=report["agent_prompt"])
        (run_dir / "result.json").write_text(json.dumps(result, indent=2))
        return result
    if not stack["supported"]:  # detection said unsupported, but routes were mapped: keep going, say so
        stack["warning"] = (f"{stack['message']} Routes were still mapped, so the run continues; "
                            "treat the results with care.")
    emit("step", step="map", status="done", candidates=len(paths),
         routes=sorted({f"{p.method} {p.route}" for p in paths}), warning=stack.get("warning"))

    emit("step", step="triage", status="start", limit=settings.max_triage)
    t_phase = time.perf_counter()
    ranked = triage(paths, nexus, settings.max_triage, on_scored=lambda f, n, total: emit(
        "finding", finding=finding_card(f), n=n, total=total)) if paths else []
    metrics["phases_ms"]["triage"] = round((time.perf_counter() - t_phase) * 1000, 2)
    emit("step", step="triage", status="done", findings=[finding_card(f) for f in ranked])

    result = {"source": source, "commit": ing.commit, "mode": mode, "schema_version": SCHEMA_VERSION, "files": len(ing.files),
              "truncated": ing.truncated, "candidates": len(paths), "triaged": len(ranked),
              "findings": ranked, "run_dir": str(run_dir), "stack": stack, "metrics": metrics,
              "suite_findings": suite_findings, "suites": suites_summary}
    t_phase = time.perf_counter()
    if exploit and mode == "full":
        result["exploit"] = run_exploits(ranked, ing, nexus, run_dir, top, patch, emit, prebuilt, remote,
                                         settings.runs_dir / "remote_sandboxes.json", candidates=len(paths),
                                         all_findings=all_findings, lang=pick_lang(paths))
    elif exploit:
        result["exploit"] = plan_leads(ranked, ing, nexus, emit, candidates=len(paths))
    else:
        for s in ("exploit", "verify", "patch"):
            emit("step", step=s, status="skipped", reason="not requested")
    metrics["phases_ms"]["exploit"] = round((time.perf_counter() - t_phase) * 1000, 2)
    _annotate_evidence(result, result.get("exploit") or {})
    if result.get("exploit"):
        sbx = result["exploit"].get("sandbox") or {}
        if sbx.get("timings_s"):
            metrics["sandbox"] = sbx["timings_s"]
    ex_out = result.get("exploit") or {}
    proven_id = (ex_out.get("proven") or {}).get("finding_id")
    patch_rec = ex_out.get("patch") if proven_id else None
    chain_out = ex_out.get("chain") or {}
    if chain_out.get("confirmed") and chain_out.get("patch"):
        patch_rec = chain_out["patch"]  # the chain's fix is the run's fix outcome
    result["verification"] = verification_summary(patch_rec)
    result["ir"] = build_ir(paths, source_label=source, files=len(ing.files), truncated=ing.truncated,
                            stack=stack, findings=result.get("findings") or [],
                            exploit=result.get("exploit"), metrics=metrics)

    if _is_nodegoat(ing.root):  # score the run against NodeGoat's documented flaws
        result["benchmark"] = score(result)
    emit("step", step="report", status="start")
    t_phase = time.perf_counter()
    report = build_report(result, nexus)
    metrics["phases_ms"]["report"] = round((time.perf_counter() - t_phase) * 1000, 2)
    if stack.get("apps"):
        report["markdown"] += f"\n\n## Stack\n\n{stack.get('warning') or stack['message']}\n"
    if bm := result.get("benchmark"):
        report["markdown"] += _benchmark_markdown(bm)
    write_report_files(run_dir, report)
    result["report"] = {k: v for k, v in report.items() if k != "markdown"} | {"path": str(run_dir / "report.md")}
    emit("step", step="report", status="done", markdown=report["markdown"], prose=report["prose"],
         prose_by=report["prose_by"], agent_prompt=report["agent_prompt"])
    (run_dir / "result.json").write_text(json.dumps(result, indent=2))
    return result


def write_report_files(run_dir: Path, report: dict) -> None:
    """report.md for people; fix-prompt.md for a coding agent, when a finding was proven."""
    (run_dir / "report.md").write_text(report["markdown"])
    if report.get("agent_prompt"):
        (run_dir / "fix-prompt.md").write_text(report["agent_prompt"])


def _related_routes(findings: list[dict], proven_path: dict) -> list[dict]:
    """Other mapped routes that share the proven finding's handler file or sink file (same root
    cause / same handler). Tested for reachability after the patch."""
    sink_file = (proven_path.get("sink") or {}).get("file") or ""
    handler_file = proven_path.get("file") or ""
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for f in findings:
        p = f.get("path") or {}
        if p.get("id") == proven_path.get("id"):
            continue
        sf = (p.get("sink") or {}).get("file") or ""
        hf = p.get("file") or ""
        if not ((sink_file and sf == sink_file) or (handler_file and hf == handler_file)):
            continue
        key = (p.get("method", ""), p.get("route", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append({"method": p.get("method", "GET"), "route": p.get("route", "/"),
                    "file": hf, "sink_file": sf, "kind": (p.get("sink") or {}).get("kind", "")})
    return out


def _nothing_to_prove(candidates: int | None) -> str:
    if candidates == 0:
        return "no candidate path: no risky call reachable from user input was found"
    return "no finding was rated exploitable"


# in the order a mixed repo picks its sandbox (_first_lang)
LANG_NAMES = {"js": "JavaScript", "python": "Python", "php": "PHP", "go": "Go"}


def pick_lang(paths: list) -> str:
    """Which stack's sandbox a repo runs in; the other languages' findings stay "found, not yet
    proven"."""
    return _first_lang({p.lang for p in paths})


def _first_lang(langs: set[str]) -> str:
    """One mapped language of a repo: JavaScript when it has any, else the first of the others in
    the order they were supported, so mapping a new language never moves an existing repo's proof."""
    return next((x for x in LANG_NAMES if x in langs), "js")


def _mixed_note(lang: str, others: set[str], has_targets: bool) -> str:
    names = ", ".join(LANG_NAMES.get(o, o) for o in sorted(others))
    mine = LANG_NAMES.get(lang, lang)
    policy = f"a repo with more than one language is proven in its {mine} sandbox only"
    if has_targets:
        return f"{names} findings stay \"found, not yet proven\": {policy}"
    return (f"{names} findings stay \"found, not yet proven\": {policy}, and no {mine} finding is eligible "
            "for sandbox proof")


def plan_leads(ranked: list[dict], ing: IngestResult, nexus: Nexus, emit=_quiet,
               candidates: int | None = None, skip_reason: str | None = None) -> dict:
    """Reasoning-only: a proposed proof for the top lead, never run."""
    leads = [f for f in ranked if f["parsed"] and f["exploitable"]]
    out: dict = {"mode": "reason", "sandbox": None, "tried": [], "proven": None, "planned": []}
    emit("step", step="exploit", status="start", mode="reason")
    if leads:
        try:
            out["planned"].append(plan_only(leads[0], nexus, ing.root, ing.files, emit))
        except NexusError as e:
            out["error"] = f"NexusError: {e}"
    else:
        out["error"] = _nothing_to_prove(candidates)
    emit("step", step="exploit", status="done", mode="reason", planned=len(out["planned"]), error=out.get("error"))
    for s in ("verify", "patch"):
        emit("step", step=s, status="skipped",
             reason=skip_reason or "no sandbox in this mode: findings stay \"found, not yet proven\"")
    return out


def _on(spec, docker_env: dict | None):
    spec.docker_env = docker_env  # carried to the patched rebuild, which reuses the spec
    return spec


def run_exploits(ranked: list[dict], ing: IngestResult, nexus: Nexus, run_dir: Path, top: int,
                 patch: bool = False, emit=_quiet, prebuilt: dict | None = None, remote: bool = False,
                 ledger_path: Path | None = None, candidates: int | None = None,
                 all_findings: bool = False, lang: str | None = None,
                 python_only: bool | None = None) -> dict:
    """Try the top `top` exploitable findings in one sandbox; stop at the first one proven. With
    `all_findings` (a benchmark count), try every exploitable finding and record each proof in
    `proven_all`. With `patch`, fix the first proof while the original app is still up (its
    normal-use check is validated there)."""
    # a repo whose mapped candidates are all one language runs in that language's sandbox; in a
    # mixed repo one app runs (_first_lang) and other languages' leads stay "found, not yet proven".
    # `audit` passes the answer from ALL mapped candidates (the triaged subset may be all one
    # language in a mixed repo). `python_only` is the older two-language spelling of `lang`.
    if lang is None:
        if python_only is not None:
            lang = "python" if python_only else "js"
        else:
            lang = _first_lang({f["path"].get("lang", "js") for f in ranked})
    exploitable = [f for f in ranked if f["parsed"] and f["exploitable"]
                   and f["path"].get("lang", "js") == lang and f["path"].get("provable", True)]
    targets = exploitable if all_findings else exploitable[:top]
    out: dict = {"mode": "full", "sandbox": None, "tried": [], "proven": None, "proven_all": [],
                 "error_kind": None, "failure_kind": None, "chain": None, "chains": []}
    # an open redirect + SSRF pair composes; a chain outranks single findings, so it is tried first.
    # Triage judges each path alone, and a link can be harmless alone (an SSRF pinned to this site),
    # so one exploitable link is enough: the canary, not triage, decides whether the chain is real.
    linkable = [f for f in ranked if f["parsed"] and f["path"].get("lang", "js") == lang
                and f["path"].get("provable", True)]
    chain_pair = None if all_findings else chain_candidate(linkable)
    if chain_pair and not any(f["exploitable"] for f in chain_pair):
        chain_pair = None
    others = {f["path"].get("lang", "js") for f in ranked
              if f["parsed"] and f["exploitable"] and f["path"].get("lang", "js") != lang}
    if others:
        out["note"] = _mixed_note(lang, others, bool(targets))
    unprovable = [f for f in ranked if f["parsed"] and f["exploitable"] and not f["path"].get("provable", True)]
    if unprovable:
        note = (f"{len(unprovable)} finding(s) on Next.js Server Actions have no URL to fire at "
                "(Next.js invokes them with a build-generated Next-Action id): they stay \"found, not yet proven\"")
        out["note"] = f"{out['note']} {note}" if out.get("note") else note
    if not targets:
        out["error"] = out.get("note") or _nothing_to_prove(candidates)
        out["error_kind"] = "no_targets"
        for s in ("exploit", "verify", "patch"):
            emit("step", step=s, status="skipped", reason=out["error"])
        return out
    step = "exploit"
    done_steps: set[str] = set()
    host = RemoteDocker(Ledger(ledger_path or run_dir / "remote_sandboxes.json"), emit) if remote else nullcontext()
    try:
        src = copy_source(ing.root, run_dir / "work" / "src")  # built, and later patched, instead of the user's checkout
        spec = detect_spec(src, lang=lang)
        spec.prebuilt = prebuilt
        if chain_pair or any((f["path"].get("sink") or {}).get("kind") == "ssrf" for f in targets):
            # SSRF proofs target only this canary on the sandbox's internal network (families.py)
            spec.services = [*spec.services, CANARY]
        out["sandbox"] = {"target": spec.label, "base_url": spec.base_url, "services": [s.name for s in spec.services],
                          "remote": remote}
        trying = list(dict.fromkeys(([f["path"]["id"] for f in chain_pair] if chain_pair else [])
                                    + [f["path"]["id"] for f in targets]))
        emit("step", step="exploit", status="start", sandbox=out["sandbox"], trying=trying)
        # The sandbox comes up before any exploit is planned: a build or startup failure belongs to
        # the proof step, and the steps that never ran get marked skipped rather than left blank.
        step = "verify"
        with host as docker_env, Sandbox(src, _on(spec, docker_env)) as sb:
            build_s, up_s = getattr(sb, "build_s", None), getattr(sb, "up_s", None)
            if build_s is not None or up_s is not None:
                out["sandbox"]["timings_s"] = {"build": build_s, "up": up_s}
            if getattr(sb, "build_network_used", None) is not None:
                out["sandbox"]["build_network_used"] = sb.build_network_used
            emit("step", step="verify", status="start", note="target is up in the sandbox")
            if chain_pair:
                try:
                    chain = prove_chain(chain_pair[0], chain_pair[1], sb, nexus, src, ing.files, emit=emit)
                except NexusError as e:  # an optional stage must not cancel the single-finding proofs
                    chain = chain_record(chain_pair[0], chain_pair[1])
                    chain.update(failure_kind="model", error=f"NexusError: {e}")
                out["chain"] = chain
                out["chains"] = [chain]
            chain_proven = bool(out["chain"] and out["chain"]["confirmed"])
            if not chain_proven:  # a proven chain is the run's result; single proofs are not tried
                for f in targets:
                    rec = prove(f, sb, nexus, src, ing.files, emit=emit)
                    out["tried"].append(rec)
                    if rec["confirmed"]:
                        out["proven_all"].append(rec["finding_id"])
                        out["proven"] = out["proven"] or rec
                        if not all_findings:
                            break
            emit("step", step="exploit", status="done", tried=len(out["tried"]) + (1 if out["chain"] else 0),
                 chain_proven=chain_proven)
            done_steps.add("exploit")
            emit("step", step="verify", status="done", proven=bool(out["proven"]),
                 proof=out["proven"] and out["proven"]["proof"],
                 finding_id=out["proven"] and out["proven"]["finding_id"], chain_proven=chain_proven)
            done_steps.add("verify")
            step = "patch"
            if not patch:
                emit("step", step="patch", status="skipped", reason="not requested")
            elif chain_proven:
                emit("step", step="patch", status="start")
                out["chain"]["patch"] = patch_chain(out["chain"], chain_pair[0], chain_pair[1], sb, nexus, src,
                                                    ing.files, run_dir / "work", emit=emit)
                emit("step", step="patch", status="done", fixed=out["chain"]["patch"]["fixed"],
                     diff=out["chain"]["patch"].get("diff"),
                     explanation=out["chain"]["patch"].get("explanation"))
                done_steps.add("patch")
            elif not out["proven"]:
                emit("step", step="patch", status="skipped", reason="nothing was proven")
            elif out["proven"]["proof"] != "marker":
                out["patch"] = {"skipped": "proof was judged, so there is no marker to re-fire against"}
                emit("step", step="patch", status="skipped", reason=out["patch"]["skipped"])
            else:
                emit("step", step="patch", status="start")
                f = next(f for f in targets if f["path"]["id"] == out["proven"]["finding_id"])
                related = _related_routes(ranked, f["path"])
                out["patch"] = patch_and_reprove(f, out["proven"], sb, nexus, src, ing.files, run_dir / "work",
                                                 emit=emit, related_routes=related)
                emit("step", step="patch", status="done", fixed=out["patch"]["fixed"], diff=out["patch"].get("diff"),
                     explanation=out["patch"].get("explanation"))
                done_steps.add("patch")
    except (SandboxError, NexusError, RemoteError) as e:  # recorded, so the run file and report are still written
        out["error"] = f"{type(e).__name__}: {e}"
        out["error_kind"] = "sandbox" if isinstance(e, (SandboxError, RemoteError)) else "model"
        emit("step", step=step, status="error", error=out["error"])
        why = "sandbox build failed" if "image build failed" in out["error"] or "not in this folder" in out["error"] \
            else "the sandbox failed before this step"
        for s in ("exploit", "verify", "patch"):
            if s != step and s not in done_steps:
                emit("step", step=s, status="skipped", reason=why)
    if not out["proven"] and out["tried"]:
        kinds = {t.get("failure_kind") for t in out["tried"]}
        ran = kinds - {"no_attempt_executed"}
        out["failure_kind"] = ("no_attempt_executed" if not ran
                               else "sandbox" if ran == {"sandbox"} else "exploit_not_proven")
    return out
