"""Step 3: one short Nexus Auto call per candidate path, scored and ranked."""
import json
import re

from .dataflow import render_provenance
from .mapper import Path_, group_paths, rank_paths
from .nexus import Nexus

SNIPPET_BUDGET = 3000  # total characters for static evidence + handler code in the triage prompt
PROVENANCE_BUDGET = 1100

SYSTEM = (
    "You are a code security triager. Given one web route handler and a candidate "
    "path from user input to a risky call, judge whether it is really exploitable. "
    'Reply with ONLY a JSON object: {"exploitable": bool, "vuln_type": string, '
    '"score": integer 0-10, "reason": string under 25 words}. '
    "Score 8-10 only if untrusted input reaches the risky call unsanitized. "
    "Judge only the risky call named in the prompt; ignore any other risky calls in the code shown."
)


def _prompt(p: Path_) -> str:
    """Triage prompt. Mapper output is presented as *facts from static analysis* (with separate
    confidence dimensions and structured provenance), not as a verdict; the model decides. The
    provenance block and handler code share the 3000-character snippet budget so the deciding
    code is never pushed out entirely."""
    sink = p.sink
    certainty = getattr(sink, "taint_certainty", "") or ("tainted" if sink.tainted else "untainted")
    sink_conf = getattr(sink, "sink_confidence", "") or "unresolved"
    rule = getattr(sink, "rule", "")
    steps = getattr(sink, "provenance", None) or getattr(p, "provenance", None) or []
    evidence: list[str] = ["Static analysis evidence (facts from the mapper, not a verdict):"]
    evidence.append(
        f"- dataflow: {certainty}" + (f"; mapper trace: {sink.trace}" if sink.trace else "")
        + (f"; flow confidence: {getattr(p, 'flow_confidence', '')}" if getattr(p, "flow_confidence", "") else ""))
    evidence.append(f"- argument built dynamically (concatenation/interpolation): {sink.dynamic}")
    evidence.append(f"- sink confidence: {sink_conf}" + (f" ({rule})" if rule else ""))
    mit = getattr(p, "mitigation_confidence", "")
    if mit:
        evidence.append(f"- mitigation confidence: {mit}")
    partial_reasons = getattr(p, "partial_reasons", None) or getattr(sink, "partial_reasons", None) or []
    if getattr(p, "analysis_partial", False) or getattr(sink, "analysis_partial", False) or partial_reasons:
        evidence.append("- analysis incomplete (partially analysed): "
                        + ("; ".join(partial_reasons) if partial_reasons else "convergence budget reached"))
    for m in getattr(p, "mitigations", None) or []:
        evidence.append(f"- control fact: {m.get('kind')} (confidence {m.get('confidence')}): {m.get('detail', '')}")
    deps = getattr(p, "dependencies", None) or []
    if deps:
        evidence.append("- FastAPI dependencies (facts, not sanitization): " + "; ".join(
            f"{d.get('dependency')} -> {d.get('kind')}"
            + ("" if d.get("resolved", True) else " (unresolved)")
            + (f" for parameter {d.get('parameter')}" if d.get("parameter") else " (route-level)")
            for d in deps))
    rendered = render_provenance(steps, max_chars=PROVENANCE_BUDGET)
    if rendered:
        evidence.append("Provenance steps:")
        evidence.append(rendered)
    evidence_block = "\n".join(evidence)
    code_budget = max(200, SNIPPET_BUDGET - len(evidence_block))
    return (
        f"Route: {p.method} {p.route} ({p.file}, handler at line {p.handler_line})"
        f"{'; only registered when ' + p.condition if p.condition else ''}"
        f"{'; route discovery confidence: low' if p.confidence == 'low' else ''}"
        f"{'; guarded by ' + ', '.join(p.guards) if p.guards else ''}\n"
        f"User input: {', '.join(s.expr for s in p.sources)}\n"
        f"Risky call: {sink.kind} via {sink.call} at {sink.file or p.file}:"
        f"{','.join(map(str, p.lines)) if len(p.lines) > 1 else sink.line}"
        f"{' (reached through ' + p.via + ')' if p.via else ''}\n"
        + evidence_block
        + (f"\nCalls whose bodies were not available (the deciding code was not shown): "
           f"{', '.join(p.unresolved)}. Treat their effect as unknown; do not assume input reaches "
           "the risky call unsanitised." if p.unresolved else "")
        + f"\n\nHandler code:\n{p.snippet[:code_budget]}"
    )


STRICT = " Output the JSON object only: no prose, no markdown fences, no thinking text."


TRUTHY = {"true", "yes", "likely", "high", "exploitable", "confirmed"}
INFER_EXPLOITABLE_AT = 7  # used only when the reply gave a score but no explicit verdict


def _field(text: str, key: str) -> str | None:
    m = re.search(r'"%s"\s*:\s*("([^"]*)"?|[\w.-]+)' % key, text)
    return (m.group(2) if m and m.group(2) is not None else m.group(1)) if m else None


def parse_verdict(text: str) -> dict:
    """Tolerant reading of the model's JSON: fences, key variants (`exploitability`), and
    truncated objects where the score and verdict arrived before the cut."""
    m = re.search(r"\{.*\}", text, re.S)
    try:
        v = json.loads(m.group(0)) if m else {}
    except json.JSONDecodeError:
        v = {}
    v = v if isinstance(v, dict) else {}
    get = lambda k: str(v[k]) if k in v else _field(text, k)  # noqa: E731
    raw_verdict = get("exploitable") if get("exploitable") is not None else get("exploitability")
    raw_score = get("score")
    try:
        score = max(0, min(10, int(float(raw_score)))) if raw_score is not None else None
    except ValueError:
        score = None
    if raw_verdict is None and score is None:
        return {"exploitable": False, "vuln_type": "unknown", "score": 0, "parsed": False,
                "inferred": False, "reason": "model reply could not be parsed"}
    inferred = raw_verdict is None
    exploitable = (score or 0) >= INFER_EXPLOITABLE_AT if inferred else raw_verdict.strip().lower() in TRUTHY
    return {"exploitable": exploitable, "vuln_type": str(get("vuln_type") or "unknown"),
            "score": score or 0, "parsed": True, "inferred": inferred,
            "reason": str(get("reason") or "")[:200]}


def triage(paths: list[Path_], nexus: Nexus, limit: int = 15, effort: str | None = "low") -> list[dict]:
    """Score the `limit` most promising path groups, one short call each (bounds credit use).
    An unparseable reply is retried once with a stricter prompt and more room; if it still fails
    the finding is marked unscored rather than quietly rated unlikely."""
    results = []
    for p in group_paths(rank_paths(paths))[:limit]:
        prompt = _prompt(p)
        v = parse_verdict(nexus.chat("triage", SYSTEM, prompt, max_tokens=1500, reasoning_effort=effort))
        retried = False
        if not v["parsed"]:
            retried = True
            v = parse_verdict(nexus.chat("triage_retry", SYSTEM + STRICT, prompt, max_tokens=3000, reasoning_effort=effort))
        if p.unresolved and v["parsed"]:
            v["score"] = min(v["score"], 7)  # the deciding service body was never shown
        pdict = p.to_dict() | {"snippet": None}
        results.append({"path": pdict, "fingerprint": pdict.get("fingerprint") or p.fingerprint, **v,
                        "retried": retried})
    # scored findings first by exploitability and score; unscored ones after, never mixed in as "unlikely"
    results.sort(key=lambda r: (r["parsed"], r["exploitable"], r["score"]), reverse=True)
    return results
