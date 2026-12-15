"""Step 3: one short Nexus Auto call per candidate path, scored and ranked."""
import json
import re

from .mapper import Path_, rank_paths
from .nexus import Nexus

SYSTEM = (
    "You are a code security triager. Given one Express route handler and a candidate "
    "path from user input to a risky call, judge whether it is really exploitable. "
    'Reply with ONLY a JSON object: {"exploitable": bool, "vuln_type": string, '
    '"score": integer 0-10, "reason": string under 25 words}. '
    "Score 8-10 only if untrusted input reaches the risky call unsanitized."
)


def _prompt(p: Path_) -> str:
    return (
        f"Route: {p.method} {p.route} ({p.file}, handler at line {p.handler_line})"
        f"{'; only registered when ' + p.condition if p.condition else ''}"
        f"{'; route discovery confidence: low' if p.confidence == 'low' else ''}\n"
        f"User input: {', '.join(s.expr for s in p.sources)}\n"
        f"Risky call: {p.sink.kind} via {p.sink.call} at {p.sink.file or p.file}:{p.sink.line}"
        f"{' (reached through ' + p.via + ')' if p.via else ''}; "
        f"builds argument dynamically: {p.sink.dynamic}\n\nHandler code:\n{p.snippet[:3000]}"
    )


def parse_verdict(text: str) -> dict:
    m = re.search(r"\{.*\}", text, re.S)
    try:
        v = json.loads(m.group(0)) if m else {}
    except json.JSONDecodeError:
        v = {}
    return {
        "exploitable": bool(v.get("exploitable", False)),
        "vuln_type": str(v.get("vuln_type", "unknown")),
        "score": max(0, min(10, int(v.get("score", 0) or 0))),
        "reason": str(v.get("reason", "unparseable model reply"))[:200],
        "parsed": bool(v),
    }


def triage(paths: list[Path_], nexus: Nexus, limit: int = 15) -> list[dict]:
    """Score the `limit` most promising paths, one short call each (keeps credit use bounded)."""
    results = []
    for p in rank_paths(paths)[:limit]:
        v = parse_verdict(nexus.chat("triage", SYSTEM, _prompt(p), max_tokens=300))
        results.append({"path": p.to_dict() | {"snippet": None}, **v})
    results.sort(key=lambda r: (r["exploitable"], r["score"]), reverse=True)
    return results
