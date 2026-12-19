"""Patch verification bundle helpers (brief §11, Task 11).

Replaying one exact payload is not enough: a patch can block that payload while leaving the root
cause exploitable. `payload_variants` derives vulnerability-family-specific alternate payloads
from the proven plan (applied to the step where the marker was observed); the patch step fires
them against the patched app. `blocked_original_payload` (the original exploit no longer works)
and `root_cause_verified` (original payload AND variants blocked, normal use still works, route
still usable) are separate outcomes.
"""
import copy
import re

from .families import HARNESS_KINDS, harness_variants

SAFE_SEGMENT = re.compile(r"^[A-Za-z][A-Za-z0-9._~-]*$")
ATTACKISH = set("'\"`;|$()<>{}\\/%*= ")

# (payload, marker_override or None): None reuses the proven plan's marker (same injected result)
VARIANTS = {
    "sql": [("' OR '1'='1' -- ", None), ('" OR "1"="1" -- ', None), ("'/**/OR/**/1=1--", None),
            ("' OR 1=1--", None), ("') OR ('1'='1", None)],
    "nosql": [({"$ne": None}, None), ({"$gt": ""}, None), ({"$regex": ".*"}, None), ({"$exists": True}, None)],
    "eval": [("7*191", "1337"), ("6*193", "1158"), ("32*64", "2048"), ("process.version?7*191:0", "1337")],
    "shell": [("; echo $((7*191))", "1337"), ("| echo $((6*193))", "1158"), ("$(echo $((32*64)))", "2048"),
              ("&& echo $((7*191))", "1337")],
    "path": [("..%2f", None), ("....//", None), ("..\\", None), ("%2e%2e%2f", None), ("%2e%2e/", None)],
    # template engines differ; a fix that blocks one delimiter style must block the others it renders
    "ssti": [("{{7*191}}", "1337"), ("{{6*193}}", "1158"), ("<%= 32*64 %>", "2048"), ("${7*191}", "1337"),
             ("#{6*193}", "1158")],
}
# SSRF, open redirect and XSS variants are built from the harness token (families.harness_variants);
# deserialization payloads are format-specific and prototype pollution has no generic oracle, so
# those two report no variants and cannot reach `root_cause_verified` (only blocked_original_payload).
TRAVERSAL_PAYLOADS = {"..%2f", "....//", "..\\", "%2e%2e%2f", "%2e%2e/"}


def _looks_attackish(v) -> bool:
    return isinstance(v, str) and any(ch in ATTACKISH for ch in v)


def _mutate_values(obj, payload):
    """Replace attack-like string values with `payload`; returns (new_obj, changed)."""
    changed = False

    def one(v):
        nonlocal changed
        if isinstance(v, str) and _looks_attackish(v):
            changed = True
            return copy.deepcopy(payload) if isinstance(payload, dict) else v.replace(v, str(payload))
        return v

    if isinstance(obj, dict):
        out = {}
        last_key = None
        for k, v in obj.items():
            if isinstance(v, str):
                last_key = k
            if isinstance(v, dict):
                out[k] = {k2: one(v2) for k2, v2 in v.items()}
            elif isinstance(v, list):
                out[k] = [one(x) for x in v]
            else:
                out[k] = one(v)
        if not changed and last_key is not None:
            # no obviously attack-shaped value (e.g. an opaque id): mutate the last string field
            v = obj[last_key]
            out[last_key] = copy.deepcopy(payload) if isinstance(payload, dict) else str(payload)
            changed = True
        return out, changed
    if isinstance(obj, list):
        out = []
        for item in obj:
            if isinstance(item, dict):
                n, c = _mutate_values(item, payload)
                out.append(n)
                changed = changed or c
            else:
                out.append(one(item))
        return out, changed
    if isinstance(obj, str):
        return one(obj), changed
    return obj, False


def _path_variant(path: str, payload):
    """Mutate the attack-like path segments or query values; for traversal payloads, splice them
    into an existing traversal-looking segment."""
    if "?" in path:
        base, _, query = path.partition("?")
        pairs = query.split("&")
        out = []
        changed = False
        for pair in pairs:
            k, _, v = pair.partition("=")
            if _looks_attackish(v):
                changed = True
                if isinstance(payload, str) and payload in TRAVERSAL_PAYLOADS:
                    out.append(f"{k}={v.replace('../', payload, 1) if '../' in v else payload + v}")
                else:
                    out.append(f"{k}={payload}")
            else:
                out.append(pair)
        if not changed and pairs:
            k, _, v = pairs[-1].partition("=")
            out[-1] = f"{k}={payload}"
            changed = True
        return base + ("?" + "&".join(out) if changed else "?" + query), changed
    segs = path.split("/")
    out = []
    changed = False
    for seg in segs:
        if seg and not SAFE_SEGMENT.match(seg):
            changed = True
            if isinstance(payload, str) and payload in TRAVERSAL_PAYLOADS:
                out.append(seg.replace("../", payload, 1) if "../" in seg else payload + seg)
            else:
                out.append(str(payload))
        else:
            out.append(seg)
    if not changed and len(segs) > 1 and isinstance(payload, str) and payload in TRAVERSAL_PAYLOADS:
        out[-1] = str(payload)  # a traversal variant for a route with a plain file segment
        changed = True
    return "/".join(out), changed


def _variant_step(step: dict, payload) -> tuple[dict, bool]:
    out = copy.deepcopy(step)
    changed = False
    body, c = _mutate_values(out.get("body"), payload)
    if c:
        out["body"] = body
        changed = True
    path, c = _path_variant(out["path"], payload)
    if c:
        out["path"] = path
        changed = True
    return out, changed


def payload_variants(plan: dict, sink_kind: str, hit_steps: list[int] | None = None) -> list[dict]:
    """Alternate payloads for the proof step(s) where the marker appeared. Returns
    [{name, steps, marker}] — empty when the family has no variants or nothing could be mutated."""
    if sink_kind in HARNESS_KINDS:
        return harness_variants(plan, sink_kind)
    templates = VARIANTS.get(sink_kind or "", [])
    if not templates:
        return []
    steps = plan.get("steps") or []
    indices = [i - 1 for i in (hit_steps or [len(steps)]) if 0 <= i - 1 < len(steps)]
    out: list[dict] = []
    for n, (payload, marker_override) in enumerate(templates, 1):
        new_steps = copy.deepcopy(steps)
        any_changed = False
        for i in indices:
            mutated, changed = _variant_step(new_steps[i], payload)
            if changed:
                new_steps[i] = mutated
                any_changed = True
        if not any_changed:
            continue
        out.append({"name": f"{sink_kind}-variant-{n}", "steps": new_steps,
                    "marker": marker_override or plan.get("marker", "")})
    return out


def classify_outcome(att: dict) -> str:
    """Verification outcome of one patch attempt (brief §11)."""
    problem = att.get("problem") or ""
    if problem:
        if "did not run" in problem or "build" in problem.lower():
            return "patch_build_failed"
        return "verification_inconclusive"
    if not att.get("exploit_blocked"):
        return "exploit_still_reproduces"
    if not att.get("still_works"):
        return "functional_regression_failed"
    related = att.get("related_routes") or []
    if any(r.get("reachable") is False for r in related):
        # a route that worked on the original app was broken/removed (None = no working control)
        return "functional_regression_failed"
    review = att.get("diff_review") or {}
    if att.get("payload_variants_blocked") and review.get("route_usable") and review.get("diff_nonempty"):
        return "root_cause_verified"
    return "blocked_original_payload"
