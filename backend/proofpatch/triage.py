"""Step 3: one short Nexus Auto call per candidate path, scored and ranked."""
import json
import re

from .mapper import Path_, group_paths, rank_paths
from .nexus import Nexus

SYSTEM = (
    "You are a code security triager. Given one web route handler and a candidate "
    "path from user input to a risky call, judge whether it is really exploitable. "
    'Reply with ONLY a JSON object: {"exploitable": bool, "vuln_type": string, '
    '"score": integer 0-10, "reason": string under 25 words}. '
    "Score 8-10 only if untrusted input reaches the risky call unsanitized. "
    "Judge only the risky call named in the prompt; ignore any other risky calls in the code shown."
)


def _prompt(p: Path_) -> str:
    return (
        f"Route: {p.method} {p.route} ({p.file}, handler at line {p.handler_line})"
        f"{'; only registered when ' + p.condition if p.condition else ''}"
        f"{'; route discovery confidence: low' if p.confidence == 'low' else ''}"
        f"{'; guarded by ' + ', '.join(p.guards) if p.guards else ''}\n"
        f"User input: {', '.join(s.expr for s in p.sources)}\n"
        f"Risky call: {p.sink.kind} via {p.sink.call} at {p.sink.file or p.file}:"
        f"{','.join(map(str, p.lines)) if len(p.lines) > 1 else p.sink.line}"
        f"{' (reached through ' + p.via + ')' if p.via else ''}; "
        f"builds argument dynamically: {p.sink.dynamic}; "
        f"request input reaches it: {p.sink.tainted}"
        f"{'; trace: ' + p.sink.trace if p.sink.trace else ''}"
        + (f"\nCalls whose bodies were not available (the deciding code was not shown): "
           f"{', '.join(p.unresolved)}. Treat their effect as unknown; do not assume input reaches "
           "the risky call unsanitised." if p.unresolved else "")
        + f"\n\nHandler code:\n{p.snippet[:3000]}"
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
        results.append({"path": p.to_dict() | {"snippet": None}, **v, "retried": retried})
    # scored findings first by exploitability and score; unscored ones after, never mixed in as "unlikely"
    results.sort(key=lambda r: (r["parsed"], r["exploitable"], r["score"]), reverse=True)
    return results
