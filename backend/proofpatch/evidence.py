"""Evidence state machine (brief §10, Task 11).

A finding moves through explicit, auditable states instead of one overloaded confidence field:

    candidate -> strong_candidate -> attempted -> proven / inconclusive
    proven -> fix_attempted -> exploit_blocked -> regression_passed -> fix_verified

A deterministic vulnerability-specific marker (marker proof) is required for `proven`; a model
judging logs or responses may supplement evidence but never upgrades a finding to `proven`.
Patch verification is a separate chain: `exploit_blocked` (the original payload no longer works)
is not the same claim as `fix_verified` (the root cause is verified: payload variants blocked,
normal use still works and the route is still usable).
"""

STATES = (
    "candidate",
    "strong_candidate",
    "attempted",
    "proven",
    "confirmed",
    "inconclusive",
    "fix_attempted",
    "exploit_blocked",
    "regression_passed",
    "fix_verified",
)

EVENTS = (
    "triage_strong",
    "attempt",
    "marker_observed",
    "oracle_confirmed",
    "judged_only",
    "failed",
    "patch_attempt",
    "original_payload_blocked",
    "regression_passed",
    "root_cause_verified",
    "patch_failed",
)

TRANSITIONS = {
    "candidate": {"triage_strong": "strong_candidate", "attempt": "attempted"},
    "strong_candidate": {"attempt": "attempted"},
    "attempted": {
        "marker_observed": "proven",
        "oracle_confirmed": "confirmed",
        "judged_only": "inconclusive",
        "failed": "inconclusive",
    },
    "proven": {"patch_attempt": "fix_attempted"},
    # deterministic non-exploit observation (e.g. an advisory match): same patch chain as `proven`
    "confirmed": {"patch_attempt": "fix_attempted"},
    "inconclusive": {"attempt": "attempted"},
    "fix_attempted": {
        "original_payload_blocked": "exploit_blocked",
        "patch_failed": "inconclusive",
    },
    "exploit_blocked": {
        "regression_passed": "regression_passed",
        "patch_failed": "inconclusive",
    },
    "regression_passed": {
        "root_cause_verified": "fix_verified",
        "patch_failed": "inconclusive",
    },
    "fix_verified": {},
}


def advance(state: str, event: str) -> str:
    """Apply one transition; an event that is not legal from `state` raises ValueError."""
    if state not in TRANSITIONS:
        raise ValueError(f"unknown evidence state {state!r}")
    nxt = TRANSITIONS[state].get(event)
    if nxt is None:
        raise ValueError(f"event {event!r} is not allowed from state {state!r}")
    return nxt


def can_advance(state: str, event: str) -> bool:
    return event in TRANSITIONS.get(state, {})


def initial_state(path: dict) -> str:
    """Candidate, or strong_candidate when route, source, flow and sink are all strongly resolved."""
    sink = path.get("sink") or {}
    dims = {k: path.get(k) for k in ("discovery_confidence", "flow_confidence", "sink_confidence")}
    if (sink.get("tainted") and not path.get("unresolved") and not path.get("analysis_partial")
            and all(v in {"high", "medium"} for v in dims.values() if v)
            and dims.get("flow_confidence") == "high" and dims.get("discovery_confidence") != "low"):
        return "strong_candidate"
    return "candidate"


def finding_state(path: dict, tried: dict | None = None, proven: bool = False,
                  patch: dict | None = None) -> str:
    """Derive the evidence state of one finding from its records (additive; never a verdict on
    the static claim alone)."""
    state = initial_state(path)
    if state == "strong_candidate" and tried is None:
        return state
    if tried is None and not proven:
        return state
    if state == "strong_candidate":
        state = advance(state, "attempt")
    elif state == "candidate":
        state = advance(state, "attempt")
    if proven:
        state = advance(state, "marker_observed") if state == "attempted" else state
        if patch:
            if not patch.get("skipped"):
                state = advance(state, "patch_attempt")
                # the replay result, independent of acceptance (older records only have `fixed`)
                blocked = patch["exploit_blocked"] if "exploit_blocked" in patch else patch.get("fixed")
                if blocked:
                    state = advance(state, "original_payload_blocked")
                    # each step only from the state it requires: an inconsistent record stops early
                    if (patch.get("regression") or {}).get("normal_use_passed") \
                            and can_advance(state, "regression_passed"):
                        state = advance(state, "regression_passed")
                    if patch.get("root_cause_verified") and can_advance(state, "root_cause_verified"):
                        state = advance(state, "root_cause_verified")
        return state
    if tried is not None and tried.get("confirmed") and not proven:
        # a model judgement (or any non-marker confirmation) is never deterministic proof
        return advance(state, "judged_only") if state == "attempted" else "inconclusive"
    if tried is not None and not tried.get("confirmed"):
        return advance(state, "failed") if state == "attempted" else "inconclusive"
    return state


def suite_finding_state(finding: dict, patch: dict | None = None) -> str:
    """Evidence state of a suite finding (deterministic oracle, no exploit demonstration).

    `candidate` / `strong_candidate` stay candidates. A `confirmed` finding without a patch stays
    `confirmed`; with a patch it walks the same chain as a proven path: `fix_attempted`,
    `exploit_blocked`, `regression_passed` (normal use passed), `fix_verified` (normal use and root cause
    verified); `inconclusive` when the patch fails.
    Path findings keep using `finding_state`; this never reads a model verdict.
    """
    ev = finding.get("evidence_state")
    if ev in {"candidate", "strong_candidate"}:
        return "candidate"
    if ev != "confirmed":
        raise ValueError(f"suite finding evidence_state must be confirmed or candidate, got {ev!r}")
    state = "confirmed"
    if not patch or patch.get("skipped"):
        return state
    state = advance(state, "patch_attempt")
    if not patch.get("fixed"):
        return advance(state, "patch_failed")
    state = advance(state, "original_payload_blocked")
    # each step needs its own evidence: normal use for regression_passed, then the root cause
    if (patch.get("regression") or {}).get("normal_use_passed"):
        state = advance(state, "regression_passed")
        if patch.get("root_cause_verified"):
            state = advance(state, "root_cause_verified")
    return state


def verification_summary(patch: dict | None) -> dict:
    """What was discovered, attempted, executed, observed, patched and tested — and what was not."""
    p = patch or {}
    return {
        "outcome": p.get("outcome"),
        "root_cause_verified": bool(p.get("root_cause_verified")),
        # the replay result, independent of acceptance: blocked + broken normal use is still blocked
        "original_payload_blocked": bool(p["exploit_blocked"]) if "exploit_blocked" in p else bool(p.get("fixed")),
        "payload_variants_blocked": bool(p.get("payload_variants_blocked")),
        "normal_use_passed": bool((p.get("regression") or {}).get("normal_use_passed")),
        "route_still_usable": bool((p.get("diff_review") or {}).get("route_usable")),
        "related_routes_tested": bool((p.get("regression") or {}).get("related_routes_tested")),
        # an explicit empty list means everything listed was tested; default only when absent
        "not_tested": (list(p["not_tested"]) if p.get("not_tested") is not None
                       else ["related routes/handlers sharing the root cause"]),
    }
