"""Shared security intermediate representation (brief §9, Task 11) and result schema migration.

Framework/language adapters (the JS/TS and Python mappers) emit ordinary `Path_`/`Sink` records;
this module projects them into common, serializable entities that triage, report and the page can
consume without knowing about tree-sitter nodes:

    Repository, Application, Route, Function, Source, Sink, DataflowEdge, SecurityControl,
    FindingCandidate

Every record carries a deterministic, run-scoped ID (never an in-memory object identity), source
location, extraction rule/adapter, confidence and unresolved reasons. `migrate_result` upgrades
results saved by older runs (schema 1.0/1.1) on read: additive keys only, existing keys preserved.
"""
import copy
import hashlib

from .dataflow import SCHEMA_VERSION
from .evidence import finding_state, verification_summary

IR_SCHEMA_VERSION = "1"


def stable_id(prefix: str, *parts) -> str:
    """Deterministic, run-scoped ID from stable content (no AST object identity, no random)."""
    raw = "\x1f".join(str(p) for p in parts)
    return f"{prefix}_{hashlib.sha1(raw.encode('utf8', 'replace')).hexdigest()[:16]}"


def fingerprint_path(path: dict) -> str:
    """Stable finding fingerprint: route, handler file, sink kind/call/file and source expressions.
    Line numbers are deliberately excluded so a finding keeps its identity when code moves."""
    sink = path.get("sink") or {}
    sources = sorted(str(s.get("expr", "")) for s in (path.get("sources") or []))
    parts = [
        path.get("method", ""), path.get("route", ""), path.get("file", ""),
        sink.get("file") or path.get("file", ""), sink.get("kind", ""), sink.get("call", ""),
        path.get("via") or "", "|".join(sources),
    ]
    return stable_id("f", *parts)


def _path_dict(p) -> dict:
    if isinstance(p, dict):
        return p
    return p.to_dict() if hasattr(p, "to_dict") else dict(p)


def _adapter(path: dict) -> str:
    return "python-mapper" if path.get("lang") == "python" else "js-mapper"


def _apps(stack: dict | None, paths: list[dict]) -> list[dict]:
    apps = []
    for i, a in enumerate((stack or {}).get("apps") or []):
        if isinstance(a, dict):
            name = a.get("app") or a.get("path") or a.get("framework") or f"app-{i + 1}"
            apps.append({"application_id": stable_id("app", name, a.get("framework", "")),
                         "name": name, "path": a.get("path") or ".", "framework": a.get("framework") or "unknown",
                         "language": a.get("lang") or a.get("language") or "",
                         "support": a.get("support") or "", "files": a.get("files") or []})
    if not apps:
        for lang, fw in sorted({(p.get("lang") or "js", "FastAPI/Flask" if p.get("lang") == "python"
                                  else "Express/NestJS") for p in paths}):
            apps.append({"application_id": stable_id("app", fw, lang), "name": f"{fw} app", "path": ".",
                         "framework": fw,
                         "language": lang, "support": "", "files": []})
    return apps


def _lang_family(lang: str) -> str:
    l = (lang or "").lower()
    return "python" if l.startswith("py") else "js" if l else ""


def _owner(apps: list[dict], file: str, lang: str) -> str:
    """The application whose directory contains the route's file (longest match), preferring the
    same language family; never list order."""
    fam = _lang_family(lang or "js")

    def contains(a: dict) -> bool:
        root = str(a.get("path") or ".").strip("/")
        return root in {"", "."} or file == root or file.startswith(root + "/")
    inside = [a for a in apps if contains(a)] or apps
    same = [a for a in inside if _lang_family(a.get("language", "")) == fam]
    pool = same or inside
    if not pool:
        return stable_id("app", "unknown")
    best = max(pool, key=lambda a: len(str(a.get("path") or ".").strip("/.")))
    return best["application_id"]


def build_ir(paths, *, source_label: str = "", files: int = 0, truncated: bool = False,
             stack: dict | None = None, findings: list[dict] | None = None,
             exploit: dict | None = None, metrics: dict | None = None) -> dict:
    """Project mapped paths and run results into the shared IR records."""
    pdicts = [_path_dict(p) for p in paths]
    findings = findings or []
    by_path_id = {f.get("path", {}).get("id"): f for f in findings if f.get("path")}
    apps = _apps(stack, pdicts)
    repo = {
        "repository_id": stable_id("repo", source_label),
        "source": source_label,
        "files": files,
        "truncated": truncated,
        "analysis_config": {
            "max_files": ((metrics or {}).get("budgets") or {}).get("max_files"),
            "file_cap_hit": ((metrics or {}).get("budgets") or {}).get("file_cap", truncated),
            "analysis_partial": ((metrics or {}).get("budgets") or {}).get("analysis_partial", False),
        },
        "languages": sorted({p.get("lang") or "js" for p in pdicts}),
        "frameworks": [a["framework"] for a in apps],
    }
    routes: dict[str, dict] = {}
    functions: dict[str, dict] = {}
    sources: dict[str, dict] = {}
    sinks: dict[str, dict] = {}
    edges: dict[str, dict] = {}
    controls: dict[str, dict] = {}
    candidates: list[dict] = []
    proven_id = ((exploit or {}).get("proven") or {}).get("finding_id")
    proven_proof = ((exploit or {}).get("proven") or {}).get("proof")
    tried = {t.get("finding_id"): t for t in (exploit or {}).get("tried") or []}
    patch = (exploit or {}).get("patch") if isinstance(exploit, dict) else None
    chain = (exploit or {}).get("chain") if isinstance(exploit, dict) else None
    chain_ids = set((chain or {}).get("finding_ids") or []) if (chain or {}).get("confirmed") else set()
    for p in pdicts:
        method, route, file = p.get("method", ""), p.get("route", ""), p.get("file", "")
        sink = p.get("sink") or {}
        adapter = _adapter(p)
        fp = p.get("fingerprint") or fingerprint_path(p)
        route_id = stable_id("route", method, route, file)
        app = _owner(apps, file, p.get("lang") or "js")
        routes.setdefault(route_id, {
            "route_id": route_id, "application_id": app, "method": method, "path": route,
            "file": file, "handler_line": p.get("handler_line"),
            "discovery_confidence": p.get("discovery_confidence") or p.get("confidence") or "high",
            "adapter": adapter, "location": {"file": file, "line": p.get("handler_line")},
            "guards": list(p.get("guards") or []), "unresolved_reasons": list(p.get("unresolved") or []),
            "source_ids": [], "sink_ids": [], "control_ids": [],
        })
        handler_fn = stable_id("fn", file, p.get("handler_line"), route)
        functions.setdefault(handler_fn, {
            "function_id": handler_fn, "file": file, "line": p.get("handler_line"), "language": p.get("lang") or "js",
            "route_id": route_id, "role": "handler", "adapter": adapter, "via": "",
        })
        fn_ids = [handler_fn]
        for hop in [h.strip() for h in str(p.get("via") or "").split("->") if h.strip()]:
            fid_hop = stable_id("fn", method, route, file, hop)
            functions.setdefault(fid_hop, {
                "function_id": fid_hop, "file": "", "line": None, "language": p.get("lang") or "js",
                "route_id": route_id, "role": "callee", "adapter": adapter, "via": hop,
            })
            fn_ids.append(fid_hop)
        routes[route_id].setdefault("function_ids", [])
        for fid_hop in fn_ids:
            if fid_hop not in routes[route_id]["function_ids"]:
                routes[route_id]["function_ids"].append(fid_hop)
        sink_file = sink.get("file") or file
        # call-site identity: two calls in one handler share a fingerprint but are distinct sinks
        sink_id = stable_id("sink", fp, sink_file, sink.get("line"), sink.get("call"))
        sinks[sink_id] = {
            "sink_id": sink_id, "family": sink.get("kind"), "api": sink.get("call"),
            "receiver": (sink.get("call") or "").split(".")[0] if "." in str(sink.get("call") or "") else "",
            "file": sink_file, "line": sink.get("line"), "dynamic": bool(sink.get("dynamic")),
            "tainted": bool(sink.get("tainted")), "taint_certainty": sink.get("taint_certainty") or "",
            "classification_confidence": sink.get("sink_confidence") or "",
            "extraction_rule": sink.get("rule") or "", "adapter": adapter,
            "location": {"file": sink_file, "line": sink.get("line")},
            "unresolved_reasons": list(p.get("unresolved") or []) + list(p.get("partial_reasons") or []),
        }
        routes[route_id]["sink_ids"].append(sink_id)
        edge_ids: list[str] = []
        cand_source_ids: list[str] = []
        # attribute sources to THIS call from its own provenance; handler-wide sources otherwise
        flow_exprs = {st.get("expr") for st in (sink.get("provenance") or []) if st.get("kind") == "source"}
        path_sources = p.get("sources") or []
        own = [s for s in path_sources if s.get("expr") in flow_exprs] or path_sources
        for s in own:
            src_id = stable_id("src", method, route, file, s.get("expr", ""))
            sources.setdefault(src_id, {
                "source_id": src_id, "kind": "request_input", "expr": s.get("expr", ""),
                "location": {"file": file, "line": s.get("line")}, "adapter": adapter,
                "confidence": "high", "unresolved_reason": "",
            })
            if src_id not in routes[route_id]["source_ids"]:
                routes[route_id]["source_ids"].append(src_id)
            cand_source_ids.append(src_id)
            edge_id = stable_id("edge", sink_id, src_id)
            edge_ids.append(edge_id)
            edges[edge_id] = {
                "edge_id": edge_id, "from": src_id, "to": sink_id, "route_id": route_id,
                "edge_type": "dataflow", "via": p.get("via") or "",
                "steps": list(sink.get("provenance") or p.get("provenance") or []),
                "location": {"file": file, "line": p.get("handler_line")},
                "certainty": sink.get("taint_certainty") or ("tainted" if sink.get("tainted") else "untainted"),
                "confidence": p.get("flow_confidence") or "", "adapter": adapter,
                "unresolved_reason": "; ".join(p.get("unresolved") or []),
            }
        for m in p.get("mitigations") or []:
            cid = stable_id("ctl", fp, m.get("kind"))
            controls[cid] = {
                "control_id": cid, "control_type": m.get("kind"), "route_id": route_id,
                "families": m.get("families") or [], "confidence": m.get("confidence") or "",
                "location": {"file": sink_file, "line": sink.get("line")},
                "evidence": m.get("detail") or "", "adapter": adapter, "effectiveness": "partial",
            }
            routes[route_id]["control_ids"].append(cid)
        for g in p.get("guards") or []:
            cid = stable_id("ctl", fp, "guard", g)
            controls[cid] = {
                "control_id": cid, "control_type": "guard", "route_id": route_id,
                "families": ["authentication", "authorization"], "confidence": "unknown",
                "location": {"file": file, "line": p.get("handler_line")},
                "evidence": g, "adapter": adapter, "effectiveness": "not_evaluated",
            }
            routes[route_id]["control_ids"].append(cid)
        f = by_path_id.get(p.get("id"))
        # only a marker proof is `proven`; a judged confirmation stays inconclusive. A finding
        # proven as part of a confirmed chain is `proven` too, with the chain record as its attempt;
        # the chain patch never makes either finding fix_verified.
        in_chain = p.get("id") in chain_ids
        is_proven = (proven_id == p.get("id") and bool(f) and proven_proof == "marker") or in_chain
        annotated = (f or {}).get("path") or {}  # triage's copy, which _annotate_evidence updates
        tr = tried.get(p.get("id")) or (chain if in_chain else None)
        state = finding_state(p, tr, proven=is_proven, patch=patch if (is_proven and not in_chain) else None)
        candidates.append({
            "candidate_id": stable_id("finding", fp, sink_id),
            "fingerprint": fp,
            "route_id": route_id,
            "source_ids": cand_source_ids,
            "sink_id": sink_id,
            "edge_ids": edge_ids,
            "family": sink.get("kind"),
            "severity_estimate": (f or {}).get("score"),
            "vuln_type": (f or {}).get("vuln_type") or "",
            "confidence": {k: p.get(k) for k in ("discovery_confidence", "flow_confidence", "sink_confidence",
                                                 "mitigation_confidence") if p.get(k)},
            "unresolved_reasons": list(p.get("unresolved") or []) + list(p.get("partial_reasons") or []),
            "evidence_state": state,
            "execution_status": annotated.get("execution_status") or p.get("execution_status") or "not_attempted",
            "fix_status": annotated.get("fix_status") or p.get("fix_status") or "not_attempted",
            "proof": ((tr or {}).get("proof") if (tr or {}).get("confirmed") else None),
            "verification": verification_summary(patch if (is_proven and not in_chain) else None),
            "adapter": adapter,
            "location": {"file": sink_file, "line": sink.get("line")},
        })
    return {
        "ir_schema_version": IR_SCHEMA_VERSION,
        "repository": repo,
        "applications": apps,
        "routes": list(routes.values()),
        "functions": list(functions.values()),
        "sources": list(sources.values()),
        "sinks": list(sinks.values()),
        "dataflow_edges": list(edges.values()),
        "security_controls": list(controls.values()),
        "finding_candidates": candidates,
    }


def migrate_result(result: dict) -> dict:
    """Upgrade a result saved by an older run (schema 1.0/1.1) to the current additive shape.
    Existing keys are never renamed or removed; the input is not mutated."""
    out = copy.deepcopy(result)
    out["schema_version"] = SCHEMA_VERSION
    ex = out.get("exploit") or {}
    proven_id = (ex.get("proven") or {}).get("finding_id")
    tried = {t.get("finding_id"): t for t in ex.get("tried") or []}
    patch = ex.get("patch")
    findings = out.get("findings") or []
    for f in findings:
        p = f.get("path") or {}
        # an empty string is as missing as an absent key: PHP-mapper runs saved before the
        # fingerprint fix carry "" and are repaired here on read
        if not p.get("fingerprint"):
            p["fingerprint"] = fingerprint_path(p)
        p.setdefault("dependencies", [])
        p.setdefault("analysis_partial", False)
        p.setdefault("partial_reasons", [])
        tr = tried.get(p.get("id"))
        is_proven = proven_id == p.get("id") and (ex.get("proven") or {}).get("proof") == "marker"
        p.setdefault("evidence_state", finding_state(p, tr, proven=is_proven,
                                                     patch=patch if is_proven else None))
        if not f.get("fingerprint"):
            f["fingerprint"] = p["fingerprint"]
        f.setdefault("evidence_state", p["evidence_state"])
    for f in findings:
        f.setdefault("type", "route-path")
    out["suite_findings"] = out.get("suite_findings") or []
    out["suites"] = out.get("suites") or {}
    out["verification"] = verification_summary(patch if proven_id else None)
    if "ir" not in out:
        paths = [f.get("path") for f in findings if f.get("path")]
        out["ir"] = build_ir(paths, source_label=out.get("source", ""), files=out.get("files", 0),
                             truncated=bool(out.get("truncated")), stack=out.get("stack"),
                             findings=findings, exploit=ex, metrics=out.get("metrics"))
    return out
