"""Fire a saved, proven exploit (and its payload variants) at a running sandbox app and say whether
it still works. Shared by the patch step (re-proving a fix) and PR Guard (re-firing on a PR).

One place decides "blocked", "works" or "inconclusive", so a probe timeout or a missing route is
never read as a fix in one caller and a hole in the other.
"""
from .exploit import marker_hits, trim
from .families import HARNESS_KINDS, family_hits


def hits(kind: str, responses: list[dict], marker: str, sb) -> list[int]:
    """Did the exploit (or a variant) still work on the app? SSRF, open redirect and XSS use the
    harness's structural oracle (families.family_hits); the rest use the marker."""
    if kind in HARNESS_KINDS:
        log = sb.canary_log() if kind == "ssrf" and hasattr(sb, "canary_log") else ""
        return family_hits(kind, responses, marker, log)
    return marker_hits(responses, marker)


def probe_complete(responses: list[dict], steps: list[dict]) -> bool:
    """Every step answered (a status, no probe error). A timed-out or failed probe returns error-only
    rows with no marker, which must not read as 'the payload was blocked'."""
    return (len(responses) >= len(steps) and
            all(isinstance(r.get("status"), int) and "error" not in r for r in responses[:len(steps)]))


def refire(sb, plan: dict, sink_kind: str, variants: list[dict] | None = None, after_main=None) -> dict:
    """Fire `plan` at `sb`. `works` is True (marker found), False (every step answered and no
    marker) or None (the probe did not complete: inconclusive). When the main payload is blocked,
    each variant in `variants` (already known to work on the original app) is fired too.

    `after_main`, when given, is called between the main replay and the variants (the patch step
    fires its normal-use check there, so variants never run before it).
    Returns {"works", "complete", "raw", "responses", "variants"}: `raw` is the untrimmed main
    responses (for summaries); `responses` is trimmed for storage; each variant carries
    {name, steps, marker, found, conclusive, blocked, responses}.
    """
    responses = sb.fire(plan["steps"])
    complete = probe_complete(responses, plan["steps"])
    hit = bool(hits(sink_kind, responses, plan["marker"], sb))
    works = True if hit else (False if complete else None)
    out: dict = {"works": works, "complete": complete, "raw": responses,
                 "responses": trim(responses, plan["marker"]), "variants": []}
    if after_main is not None:  # after every main replay, whether or not the exploit still works
        after_main()
    if works is False:  # variants are only meaningful when the main payload is blocked
        for v in variants or []:
            vr = sb.fire(v["steps"])
            found = bool(hits(sink_kind, vr, v["marker"], sb))
            done = probe_complete(vr, v["steps"]) or found
            out["variants"].append({"name": v["name"], "steps": v["steps"], "marker": v["marker"],
                                    "found": found, "conclusive": done, "blocked": done and not found,
                                    "responses": trim(vr, v["marker"])})
    return out
