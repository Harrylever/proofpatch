"""Attack chains: prove that an open redirect and an SSRF compose into one critical result.

The harness owns the proof: a per-run token and the sandbox's canary service (families.py).
Nexus writes the request plan; the plan is never fired unless it follows the chain rule
(check_chain_plan), and it is proven only when the canary log shows the token AND a response
shows the chain's end effect (chain_hits). There is no model judge fallback for a chain.
"""
import json

from . import families
from .exploit import (_json_obj, _summary, build_context, parse_plan, trim)
from .nexus import Nexus
from .sandbox import Sandbox
from .standards import tags_for

CHAIN_TITLE = " → "

SYSTEM = (
    "You are a penetration tester proving that two flaws compose into one attack in a deliberately "
    "vulnerable app that runs in an isolated sandbox you own. Write the smallest HTTP request plan that "
    "uses the first flaw to reach the second, end to end. Reply with ONLY a JSON object: {\"steps\": "
    "[{\"method\": string, \"path\": string, \"headers\": object, \"body\": object or string or null, "
    "\"form\": bool}], \"explanation\": string under 40 words}. Steps run in order against the app's "
    "base URL, sharing cookies; the harness does not follow redirects. Only the canary URL given below "
    "may be a destination: never name any other host, address or external site. The plan must use both "
    "flaws' routes: the open redirect and the server-side request."
)
STRICT = " Output the JSON object only: no prose, no markdown fences."


def _quiet(*_a, **_k) -> None:
    pass


def _hop(finding: dict) -> dict:
    p = finding["path"]
    kind = (p.get("sink") or {}).get("kind") or ""
    std = tags_for(kind)
    lines = p.get("lines") or [(p.get("sink") or {}).get("line")]
    return {"id": p["id"], "kind": kind, "label": std["title"] if std else finding.get("vuln_type", ""),
            "route": f"{p['method']} {p['route']}",
            "where": f"{(p.get('sink') or {}).get('file') or p['file']}:{','.join(map(str, lines))}"}


def chain_record(redirect_finding: dict, ssrf_finding: dict) -> dict:
    """The skeleton of a chain result: identity, hops and empty outcome fields."""
    hops = [_hop(redirect_finding), _hop(ssrf_finding)]
    ids = [h["id"] for h in hops]
    return {"id": f"chain:{ids[0]}>{ids[1]}", "kind": "chain",
            "title": CHAIN_TITLE.join(h["label"] for h in hops),
            "finding_ids": ids, "hops": hops,
            "confirmed": False, "proven": False, "proof": None, "proof_binding": None,
            "plan": None, "explanation": "", "attempts": [], "evidence": None,
            "failure_kind": None, "patch": None}


def _context(redirect_finding: dict, ssrf_finding: dict, root, files: list[str]) -> str:
    """Code context for both findings, bounded so both handlers are always shown."""
    parts = []
    for label, f in (("Open redirect", redirect_finding), ("SSRF", ssrf_finding)):
        try:
            ctx = build_context(f["path"], root, files)
        except OSError:
            ctx = ""
        parts.append(f"--- {label} ---\n{ctx[:4400]}")
    return "\n\n".join(parts)[:9000]


def _prompt(redirect_finding: dict, ssrf_finding: dict, spec, context: str, canary_url: str,
            feedback: str = "") -> str:
    h1, h2 = _hop(redirect_finding), _hop(ssrf_finding)
    p1, p2 = redirect_finding["path"], ssrf_finding["path"]
    return (
        f"Attack chain to prove: {h1['kind']} on {h1['route']} → {h2['kind']} on {h2['route']}\n"
        f"First flaw (open redirect): {p1['method']} {p1['route']} — {h1['kind']} via "
        f"{(p1.get('sink') or {}).get('call')} at {h1['where']}. Triage note: {redirect_finding.get('reason', '')}\n"
        f"Second flaw (SSRF): {p2['method']} {p2['route']} — {h2['kind']} via "
        f"{(p2.get('sink') or {}).get('call')} at {h2['where']}. Triage note: {ssrf_finding.get('reason', '')}\n"
        f"Sandbox: the app is at {spec.base_url}. {spec.notes}\n"
        "Chain proof rule (harness-enforced): the plan must send the canary URL "
        f"{canary_url} exactly (raw or URL-encoded) as the destination the first flaw passes to the second, "
        f"and must request both routes ({p1['method']} {p1['route']} and {p2['method']} {p2['route']}). "
        "Never target any other host, cloud metadata address, loopback port or external site: such a plan "
        "is rejected unfired. The harness confirms the chain only when the canary service logs that request "
        "AND a response shows the canary's answer or a redirect to it; the marker you give is ignored. "
        "Do not put the canary's answer text in a request.\n\n"
        f"{context}"
        + (f"\n\nYour previous attempt did not prove the chain:\n{feedback}" if feedback else "")
    )


def prove_chain(redirect_finding: dict, ssrf_finding: dict, sb: Sandbox, nexus: Nexus, root, files: list[str],
                attempts: int = 2, emit=_quiet) -> dict:
    """Plan, validate against the chain rule, fire, check the canary oracle; retry with feedback.
    Returns the chain record (`confirmed` / `proven`, `evidence`, `attempts`, `failure_kind`)."""
    record = chain_record(redirect_finding, ssrf_finding)
    cid = record["id"]
    token = families.new_token()
    marker = families.harness_marker("ssrf", token)
    canary_url = families.attack_value("ssrf", token)
    context = _context(redirect_finding, ssrf_finding, root, files)
    feedback = ""
    for n in range(attempts):
        prompt = _prompt(redirect_finding, ssrf_finding, sb.spec, context, canary_url, feedback)
        raw = nexus.chat("chain", SYSTEM, prompt, max_tokens=8000, reasoning_effort="medium")
        plan, problem = parse_plan(raw, marker)
        if plan is None:
            raw = nexus.chat("chain_retry", SYSTEM + STRICT, prompt + f"\n\nProblem with your last reply: {problem}",
                             max_tokens=8000, reasoning_effort="medium")
            plan, problem = parse_plan(raw, marker)
        att: dict = {"n": n + 1, "plan": plan, "problem": problem or None}
        if plan is not None:
            rule_problem = families.check_chain_plan(plan["steps"], redirect_finding, ssrf_finding, token)
            if rule_problem:
                att["problem"] = f"plan rejected by the chain rule: {rule_problem}"
                record["attempts"].append(att)
                emit("attempt", stage="chain", chain_id=cid, n=n + 1, plan=plan, problem=att["problem"])
                feedback = f"Your plan was rejected before it ran: {rule_problem}."
                continue
        record["attempts"].append(att)
        emit("attempt", stage="chain", chain_id=cid, n=n + 1, plan=plan, problem=problem or None)
        if plan is None:
            feedback = f"Your reply was unusable: {problem}"
            continue
        if not sb.running():
            sb.restart()
        att["executed"] = True
        try:
            responses = sb.fire(plan["steps"])
        except Exception as e:  # sandbox/probe infrastructure failure, not a chain result
            att["sandbox_failure"] = f"{type(e).__name__}: {e}"
            att["responses"] = []
            feedback = f"The sandbox probe failed ({att['sandbox_failure']}); the attempt did not run."
            continue
        probe_errors = [r.get("error") for r in responses if "error" in r and "status" not in r]
        if probe_errors:
            att["sandbox_failure"] = probe_errors[0]
        att["logs"] = sb.logs()
        canary_log = sb.canary_log() if hasattr(sb, "canary_log") else ""
        if canary_log:
            att["canary_log"] = canary_log[-2000:]
        evidence = families.chain_hits(responses, marker, canary_log)
        att["responses"] = trim(responses, marker)
        att["evidence"] = evidence
        emit("attempt", stage="chain_verify", chain_id=cid, n=n + 1, confirmed=bool(evidence),
             proof="chain_canary" if evidence else None, evidence=evidence, responses=att["responses"])
        if evidence:
            record.update(confirmed=True, proven=True, proof="chain_canary", proof_binding="chain_canary",
                          plan=plan, explanation=plan.get("explanation", ""), evidence=evidence)
            break
        feedback = (f"The canary was not reached through the chain. Responses:\n{_summary(responses)}\n"
                    f"Canary log (tail):\n{canary_log[-1000:]}\nTarget logs (tail):\n{att['logs'][-1500:]}")
    if not record["confirmed"]:
        executed = [a for a in record["attempts"] if a.get("executed")]
        if not executed:
            record["failure_kind"] = "no_attempt_executed"
        elif all(a.get("sandbox_failure") for a in executed):
            record["failure_kind"] = "sandbox"
        else:
            record["failure_kind"] = "chain_not_proven"
    return record
