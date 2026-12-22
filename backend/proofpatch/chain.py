"""Attack chains: prove that an open redirect and an SSRF compose into one critical result.

The harness owns the proof: a per-run token and the sandbox's canary service (families.py).
Nexus writes the request plan; the plan is never fired unless it follows the chain rule
(check_chain_plan), and it is proven only when the canary log shows the token AND a response
shows the chain's end effect (chain_hits). There is no model judge fallback for a chain.
"""
import json
import shutil
from pathlib import Path

from . import families
from . import patch as patch_mod
from .exploit import _summary, build_context, parse_plan, trim
from .nexus import Nexus
from .refire import probe_complete
from .sandbox import Sandbox, SandboxError
from .standards import tags_for
from .verification import classify_outcome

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
        "Chain proof rule (harness-enforced): one request must call the SSRF route "
        f"({p2['method']} {p2['route']}) with the canary URL {canary_url} nested inside the redirect route "
        f"({p1['method']} {p1['route']}) — for example the SSRF parameter set to "
        f"{p1['route']}?<redirect parameter>={canary_url}, raw or URL-encoded — so the server itself follows "
        "the redirect to the canary. Do not send the canary URL to the SSRF route directly. Never target any "
        "other host, cloud metadata address, loopback port or external site: such a plan is rejected unfired. "
        "The harness confirms the chain only when the canary service logs that request AND a response shows "
        "the canary's answer or a redirect to it; the marker you give is ignored. Do not put the canary's "
        "answer text in a request.\n\n"
        f"{context}"
        + (f"\n\nYour previous attempt did not prove the chain:\n{feedback}" if feedback else "")
    )


def prove_chain(redirect_finding: dict, ssrf_finding: dict, sb: Sandbox, nexus: Nexus, root, files: list[str],
                attempts: int = 2, emit=_quiet) -> dict:
    """Plan, validate against the chain rule, fire, check the canary oracle; retry with feedback.
    Returns the chain record (`confirmed` / `proven`, `evidence`, `attempts`, `failure_kind`)."""
    record = chain_record(redirect_finding, ssrf_finding)
    cid = record["id"]
    context = _context(redirect_finding, ssrf_finding, root, files)
    feedback = ""
    for n in range(attempts):
        token = families.new_token()  # fresh per attempt: a canary log hit from an earlier attempt never counts
        marker = families.harness_marker("ssrf", token)
        canary_url = families.attack_value("ssrf", token)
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
                emit("attempt", stage="chain", chain_id=cid, title=record["title"], hops=record["hops"],
                     n=n + 1, plan=plan, problem=att["problem"])
                feedback = f"Your plan was rejected before it ran: {rule_problem}."
                continue
        record["attempts"].append(att)
        emit("attempt", stage="chain", chain_id=cid, title=record["title"], hops=record["hops"],
             n=n + 1, plan=plan, problem=problem or None)
        if plan is None:
            feedback = f"Your reply was unusable: {problem}"
            continue
        record["plan"] = plan
        record["explanation"] = plan.get("explanation", "")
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


# patching the chain --------------------------------------------------------------------------

CHAIN_PATCH_NOTE = (
    " Two flaws chain: an open redirect and an SSRF. Fix the root cause of ONE link with the smallest "
    "safe change (for example allowlist redirect destinations to relative paths, or stop the "
    "server-side fetch following a redirect off-site: validate the destination before requesting it, or "
    "disable redirect following and check the Location). Do not block only the canary host or one "
    "payload; keep both routes working for normal use. The normal-use check must request BOTH routes: "
    "the open redirect route and the SSRF route."
)


def _patch_prompt(chain: dict, context: str, feedback: str) -> str:
    plan = chain.get("plan") or {}
    steps = "\n".join(f"{i + 1}. {s['method']} {s['path']} body={s.get('body')!r}"
                      for i, s in enumerate(plan.get("steps") or []))
    return (f"Proven attack chain: {chain.get('title', 'attack chain')}\n"
            f"Plan that reached the internal canary:\n{steps}\n"
            f"Why it works: {chain.get('explanation', '')}\n\n{context[:9000]}"
            + (f"\n\nYour previous fix did not hold:\n{feedback}" if feedback else ""))


def _normal_use_ok(before: list[dict], after: list[dict], marker: str, on_routes: dict[str, list[int]]) -> bool:
    """Normal use on both chain routes still works after the patch and behaves like it did on the
    original app: every check step answers acceptably, markers that appeared before appear again, and a
    redirect that worked before still returns a redirect to the same place."""
    if not before or len(after) < len(before):
        return False
    for idxs in on_routes.values():
        if not idxs or not any(patch_mod._answer_ok(after[i]) for i in idxs if i < len(after)):
            return False
    for i, b in enumerate(before):
        a = after[i]
        if not patch_mod._answer_ok(a):
            return False
        if patch_mod._passes([b], marker) and not patch_mod._passes([a], marker):
            return False
        if isinstance(b.get("status"), int) and 300 <= b["status"] < 400:
            if not (isinstance(a.get("status"), int) and 300 <= a["status"] < 400
                    and a.get("location") == b.get("location")):
                return False
    return patch_mod._passes(after, marker)


def patch_chain(chain: dict, redirect_finding: dict, ssrf_finding: dict, original: Sandbox, nexus: Nexus,
                src: Path, files: list[str], work: Path, attempts: int = 2, emit=_quiet) -> dict:
    """Fix one link of a proven chain. `original` must still be up (the normal-use check is
    validated against it). Each attempt patches a fresh copy of `src` in `work/patched`, rebuilds
    it, fires the same chain plan and the normal-use check, and accepts only a chain that no
    longer reaches the canary while both routes still work for normal use."""
    record: dict = {"chain_id": chain["id"], "finding_ids": chain.get("finding_ids", []), "fixed": False,
                    "attempts": [], "outcome": None, "root_cause_verified": False,
                    "exploit_blocked": None, "payload_variants_blocked": False, "regression": None,
                    "diff_review": None,
                    "not_tested": ["payload variants for the chain",
                                   "related routes/handlers sharing the root cause"]}
    plan = chain["plan"]
    context = _context(redirect_finding, ssrf_finding, src, files)
    lang = redirect_finding["path"].get("lang", "js")
    sys_prompt = patch_mod.system(lang) + CHAIN_PATCH_NOTE
    feedback = ""

    def fail(att: dict, problem: str, stage: str = "chain_patch_problem") -> None:
        att["problem"] = problem
        att["outcome"] = classify_outcome(att)
        record["outcome"] = att["outcome"]
        record["root_cause_verified"] = False
        emit("attempt", stage=stage, chain_id=chain["id"], n=att["n"], problem=problem)

    if not original.running():
        original.restart()

    for n in range(attempts):
        prompt = _patch_prompt(chain, context, feedback)
        raw = nexus.chat("chain_patch", sys_prompt, prompt, max_tokens=patch_mod.PATCH_TOKENS,
                         reasoning_effort="medium")
        fix, problem = patch_mod.parse_patch(raw)
        if fix is None:
            raw = nexus.chat("chain_patch_retry", sys_prompt + patch_mod.STRICT,
                             prompt + f"\n\nProblem with your last reply: {problem}",
                             max_tokens=patch_mod.PATCH_TOKENS, reasoning_effort="medium")
            fix, problem = patch_mod.parse_patch(raw)
        att: dict = {"n": n + 1, "explanation": fix and fix["explanation"], "problem": problem or None}
        record["attempts"].append(att)
        emit("attempt", stage="chain_patch", chain_id=chain["id"], n=n + 1,
             explanation=att["explanation"], problem=att["problem"])
        if fix is None:
            fail(att, f"reply unusable: {problem}")
            feedback = f"Your reply was unusable: {problem}"
            continue
        att["check"] = fix["check"]
        att["edits"] = fix["edits"]
        check = fix["check"]
        on_redirect = patch_mod._affected_route_steps(redirect_finding["path"], check["steps"])
        on_ssrf = patch_mod._affected_route_steps(ssrf_finding["path"], check["steps"])
        if not on_redirect or not on_ssrf:
            missing = "open redirect" if not on_redirect else "SSRF"
            fail(att, "normal-use check must request both routes (it does not request the "
                      f"{missing} route)")
            feedback = (f"Your normal-use check must request both routes: the open redirect route "
                        f"({redirect_finding['path']['route']}) and the SSRF route "
                        f"({ssrf_finding['path']['route']}).")
            continue
        if not original.running():
            original.restart()
        before = original.fire(check["steps"])
        att["check_before"] = trim(before, check["marker"])
        if not patch_mod._passes(before, check["marker"]) or not all(
                any(patch_mod._answer_ok(before[i]) for i in idxs if i < len(before))
                for idxs in (on_redirect, on_ssrf)):
            fail(att, "normal-use check fails on the original app")
            feedback = (f"Your normal-use check failed on the ORIGINAL app (marker {check['marker']!r} "
                        f"not found), so it proves nothing. Responses:\n{_summary(before)}")
            continue
        patched = work / "patched"
        if patched.exists():
            shutil.rmtree(patched)
        shutil.copytree(src, patched)
        try:
            texts = patch_mod.apply_edits(patched, fix["edits"])
        except patch_mod.PatchError as e:
            fail(att, f"edits could not be applied: {e}")
            feedback = f"Your edits could not be applied: {e}"
            continue
        att["diff"] = patch_mod.unified_diff(texts)
        try:
            with Sandbox(patched, original.spec) as sb:
                responses = sb.fire(plan["steps"])
                check_after = sb.fire(check["steps"])
                canary_log = sb.canary_log() if hasattr(sb, "canary_log") else ""
                att["logs_after"] = sb.logs()
        except SandboxError as e:  # e.g. the patch broke the build or the app no longer starts
            fail(att, f"patched app did not run: {e}")
            feedback = f"The patched app did not build or start: {e}"
            continue
        complete = probe_complete(responses, plan["steps"])
        token = str(plan.get("marker", ""))
        token = token[len(families.CANARY_PREFIX):] if token.startswith(families.CANARY_PREFIX) else ""
        canary_reached = bool(token) and f"/{token}" in canary_log.lower()
        exploit_blocked = complete and not canary_reached
        if not complete and not canary_reached:
            att["exploit_blocked"] = None
            fail(att, "chain replay on the patched app did not complete (probe failure); inconclusive")
            feedback = "The chain replay on your patched app did not complete; the result is inconclusive."
            continue
        att["exploit_after"] = trim(responses, plan["marker"])
        att["exploit_blocked"] = exploit_blocked
        att["canary_reached"] = canary_reached
        record["exploit_blocked"] = exploit_blocked
        att["canary_log_after"] = canary_log[-2000:]
        att["check_after"] = trim(check_after, check["marker"])
        att["still_works"] = _normal_use_ok(before, check_after, check["marker"],
                                            {"open redirect": on_redirect, "ssrf": on_ssrf})
        att["diff_review"] = {
            "files": sorted(texts.keys()), "diff_nonempty": bool(att["diff"].strip()),
            "route_usable": bool(att["still_works"]),
            "notes": ("source-only edits; normal-use requests to both chain routes succeed"
                      if att["still_works"] else
                      "the normal-use check did not show both chain routes working after the patch"),
        }
        att["regression"] = {
            "normal_use_passed": bool(att["still_works"]),
            "vulnerable_operation_retested": bool(att["exploit_blocked"]),
            "payload_variants_total": 0,
            "payload_variants_blocked": 0,
            "payload_variants_unsupported": 0,
            "related_routes_tested": False,
            "related_routes": [],
        }
        att["outcome"] = classify_outcome(att)
        att["root_cause_verified"] = False  # no chain payload variants in v1
        emit("attempt", stage="chain_reprove", chain_id=chain["id"], n=n + 1, diff=att["diff"],
             exploit_blocked=att["exploit_blocked"], still_works=att["still_works"],
             exploit_after=att["exploit_after"], check_after=att["check_after"],
             outcome=att["outcome"], root_cause_verified=False)
        record["outcome"] = att["outcome"]
        if att["exploit_blocked"] and att["still_works"]:
            record.update(fixed=True, diff=att["diff"], explanation=fix["explanation"],
                          outcome=att["outcome"], root_cause_verified=False, exploit_blocked=True,
                          regression=att["regression"], diff_review=att["diff_review"])
            break
        feedback = ("The chain still reached the canary after your fix.\n" if not att["exploit_blocked"] else "") + \
                   ("Normal use broke after your fix (check marker missing).\n" if not att["still_works"] else "") + \
                   f"Chain responses after the fix:\n{_summary(responses)}\n" \
                   f"Check responses after the fix:\n{_summary(check_after)}"
    return record
