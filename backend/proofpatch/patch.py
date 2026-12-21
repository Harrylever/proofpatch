"""Step 6: Nexus Auto writes a minimal fix for a proven flaw; the patched copy is rebuilt and the
same saved exploit plan is fired again.

A patch counts as fixed only if both hold on the rebuilt app:
  1. the exploit's marker is gone from every response (same requests, byte for byte), and
  2. a normal-use check still passes, so "fixed" can't mean "the route was deleted".
The normal-use check comes from the model with the fix, and must pass on the ORIGINAL app first;
a check that fails before the patch proves nothing and is rejected.

Edits are exact search-and-replace pairs rather than a model-written diff: they either apply
cleanly or fail loudly. The diff shown to people is generated here with difflib.
"""
import difflib
import json
import re
import shutil
from pathlib import Path

from .exploit import _json_obj, _summary, build_context, marker_hits, parse_plan, trim
from .ingest import JS_EXTS
from .nexus import Nexus
from .sandbox import Sandbox, SandboxError
from .families import HARNESS_KINDS, family_hits
from .verification import classify_outcome, payload_variants

SOURCE_EXTS = JS_EXTS | {".py", ".php", ".go"}  # source code only: never Dockerfile, requirements.txt, pyproject.toml
NOT_EDITABLE = {"setup.py", "conftest.py", "sitecustomize.py"}  # Python files that run at build or import time
PATCH_TOKENS = 8000
MAX_EDITS = 6
LINE_PREFIX = re.compile(r"^\s*\d+  ", re.M)  # the "  42  " prefix our context excerpts carry

SYSTEM = (
    "You fix one proven security flaw in a Node.js app (Express or NestJS) with the smallest safe change. "
    'Reply with ONLY a JSON object: {"edits": [{"file": string, "find": string, "replace": string}], '
    '"explanation": string under 40 words, "check": {"steps": [...], "marker": string}}. '
    '"find" is copied exactly from the code shown (without the line-number prefix) and must occur exactly '
    "once in that file; keep it to the few lines that change. Fix the root cause the standard way "
    "(parameterized queries, parseInt/Number instead of eval, input type checks), not by blocking one payload. "
    "Keep the feature working for normal input and do not delete routes or add dependencies. "
    '"check" proves the feature still works after the fix: request steps in the same format as the exploit '
    "plan (method, path, headers, body, form; cookies carry over) doing NORMAL valid use of the same route, "
    'and a "marker" that appears in the response when it works (for example the logged-in username). '
    "The marker is required, at least 3 characters, and must not appear anywhere in the check's own requests, "
    "keys included: pick text only the server produces, such as '\"role\":\"user\"' or a success message, "
    "never a word like 'user' that also sits in a field name you send."
)
PYTHON_NOTE = (
    "This app is Python (FastAPI, Flask or Django): fix the root cause the standard way (parameterized queries "
    "with placeholders such as ? for sqlite3 or %s for psycopg, argument lists or shlex.quote instead of "
    "os.system/shell=True, int() or an allowlist instead of eval/exec on input)."
)
PHP_NOTE = (
    "This app is PHP (Laravel): fix the root cause the standard way (query builder bindings such as "
    "where('id', $id) or parameter arrays instead of DB::raw/whereRaw with interpolation, escapeshellarg or an "
    "argument array instead of shell_exec/exec with input, an allowlist instead of eval/unserialize on input)."
)
STRICT = " Output the JSON object only: no prose, no markdown fences."


def system(lang: str = "js") -> str:
    """The fix system prompt for the app's stack."""
    return SYSTEM + {"python": " " + PYTHON_NOTE, "php": " " + PHP_NOTE}.get(lang, "")


class PatchError(RuntimeError):
    pass


# edits ---------------------------------------------------------------------------------------
def parse_patch(text: str) -> tuple[dict | None, str]:
    v = _json_obj(text)
    edits = v.get("edits")
    if not isinstance(edits, list) or not edits:
        return None, "reply had no edits list"
    clean = []
    for e in edits[:MAX_EDITS]:
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) for k in ("file", "find", "replace")):
            return None, "every edit needs string file, find and replace"
        if not e["find"].strip():
            return None, "an edit has an empty find"
        clean.append({"file": e["file"].removeprefix("./"),
                      "find": e["find"], "replace": e["replace"]})
    check_raw = v.get("check") if isinstance(v.get("check"), dict) else {}
    check, problem = parse_plan(json.dumps(check_raw))
    if check is None:
        return None, f"normal-use check unusable: {problem}"
    return {"edits": clean, "explanation": str(v.get("explanation", ""))[:300], "check": check}, ""


def _safe(root: Path, rel: str) -> Path:
    p = (root / rel).resolve()
    if not p.is_relative_to(root.resolve()) or not p.is_file():
        raise PatchError(f"edit names a file that is not in the repo: {rel}")
    if p.suffix not in SOURCE_EXTS or p.name in NOT_EDITABLE:  # source code only, never build files
        raise PatchError(f"edits may only change source files, not {rel}")
    return p


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _reindented(cur: str, find: str, replace: str) -> str | None:
    """Fallback when the find text is right but its indentation isn't (models misread indentation
    next to our line-number prefixes): match line by line ignoring leading whitespace, only if
    exactly one block matches, and shift the replacement to the file's real indentation."""
    key = [line.strip() for line in find.strip("\n").split("\n")]
    lines = cur.split("\n")
    hits = [i for i in range(len(lines) - len(key) + 1)
            if [line.strip() for line in lines[i:i + len(key)]] == key]
    if len(hits) != 1:
        return None
    i = hits[0]
    have, want = _indent(find.strip("\n").split("\n")[0]), _indent(lines[i])
    new = [want + r[len(have):] if r.startswith(have) else r for r in replace.strip("\n").split("\n")]
    return "\n".join(lines[:i] + new + lines[i + len(key):])


def apply_edits(root: Path, edits: list[dict]) -> dict[str, tuple[str, str]]:
    """Apply in memory first, write only if every edit applies. Returns {file: (before, after)}."""
    texts: dict[str, tuple[str, str]] = {}
    for e in edits:
        p = _safe(root, e["file"])
        before, cur = texts.get(e["file"], (p.read_text(), p.read_text()))
        find, replace = e["find"], e["replace"]
        if cur.count(find) != 1 and cur.count(LINE_PREFIX.sub("", find)) == 1:
            find, replace = LINE_PREFIX.sub("", find), LINE_PREFIX.sub("", replace)  # model kept our prefixes
        n = cur.count(find)
        if n == 1:
            texts[e["file"]] = (before, cur.replace(find, replace, 1))
        elif n == 0 and (fixed := _reindented(cur, LINE_PREFIX.sub("", find), LINE_PREFIX.sub("", replace))):
            texts[e["file"]] = (before, fixed)
        else:
            raise PatchError(f"{e['file']}: the find text occurs {n} times, it must occur exactly once "
                             "(copy it exactly, including indentation)")
    for rel, (_, after) in texts.items():
        _safe(root, rel).write_text(after)
    return texts


def unified_diff(texts: dict[str, tuple[str, str]]) -> str:
    return "".join(
        "".join(difflib.unified_diff(b.splitlines(keepends=True), a.splitlines(keepends=True),
                                     fromfile=f"a/{rel}", tofile=f"b/{rel}"))
        for rel, (b, a) in texts.items())


# run -----------------------------------------------------------------------------------------
def _prompt(finding: dict, proven: dict, context: str, feedback: str) -> str:
    plan = proven["plan"]
    steps = "\n".join(f"{i + 1}. {s['method']} {s['path']} body={s['body']!r}" for i, s in enumerate(plan["steps"]))
    return (f"Proven flaw: {finding.get('vuln_type')} on {finding['path']['method']} {finding['path']['route']}\n"
            f"Exploit that worked (its marker {plan['marker']!r} appeared in the response):\n{steps}\n"
            f"Why it works: {plan['explanation']}\n\n{context[:9000]}"
            + (f"\n\nYour previous fix did not hold:\n{feedback}" if feedback else ""))


def _passes(responses: list[dict], marker: str) -> bool:
    return bool(marker_hits(responses, marker))


def _hits(kind: str, responses: list[dict], marker: str, sb) -> list[int]:
    """Did the exploit (or a variant) still work on the patched app? SSRF, open redirect and XSS
    use the harness's structural oracle (families.family_hits); the rest use the marker."""
    if kind in HARNESS_KINDS:
        log = sb.canary_log() if kind == "ssrf" and hasattr(sb, "canary_log") else ""
        return family_hits(kind, responses, marker, log)
    return marker_hits(responses, marker)


def _quiet(*_a, **_k) -> None:
    pass


def _probe_path(route: str) -> str:
    """A benign concrete path for a related route: path parameters (`:id`, `{id}`, `<int:id>`)
    become `1`."""
    out = []
    for seg in route.split("/"):
        if seg.startswith(":") or (seg.startswith("{") and seg.endswith("}")) \
                or (seg.startswith("<") and seg.endswith(">")):
            out.append("1")
        else:
            out.append(seg)
    return "/".join(out) or "/"


def _answer_ok(resp: dict) -> bool:
    """A response that shows the route works: it answered, not missing (404/410), no server error."""
    status = resp.get("status")
    return isinstance(status, int) and status not in {404, 410} and status < 500 and "error" not in resp


def _fire_one(sb, step: dict) -> dict:
    try:
        resp = sb.fire([step])
        return resp[0] if resp else {"error": "no response"}
    except Exception as e:  # sandbox/probe failure on this probe
        return {"error": f"{type(e).__name__}: {e}"}


def _related_route_controls(original, related_routes: list[dict] | None) -> list[dict]:
    """Probe each related route on the ORIGINAL app first: only a request that works there can show
    that the patch broke it (an unknown id may 404 on both)."""
    out: list[dict] = []
    for r in related_routes or []:
        method = str(r.get("method") or "GET").upper()
        route = str(r.get("route") or "/")
        step = {"method": method, "path": _probe_path(route), "headers": {}, "body": None, "form": False}
        before = _fire_one(original, step)
        out.append({"route": f"{method} {route}", "probe": step["path"], "step": step,
                    "original_status": before.get("status"), "control": _answer_ok(before)})
    return out


def _related_route_checks(sb: Sandbox, controls: list[dict]) -> list[dict]:
    """Related routes/handlers that share the proven root cause: a route whose probe worked on the
    original app must still work after the patch (no 404/410, no 5xx, no probe error) — a patch
    that deletes or breaks it is a functional regression. Without a working control the result is
    inconclusive (`reachable: None`), never a regression."""
    out: list[dict] = []
    for c in controls:
        after = _fire_one(sb, c["step"])
        if not c["control"]:
            reachable = None
        else:
            reachable = _answer_ok(after)
        out.append({"route": c["route"], "probe": c["probe"], "original_status": c["original_status"],
                    "status": after.get("status"), "error": after.get("error"), "reachable": reachable})
    return out


def _probe_complete(responses: list[dict], steps: list[dict]) -> bool:
    """Every step answered (a status, no probe error). A timed-out or failed probe returns error-only
    rows with no marker, which must not read as 'the payload was blocked'."""
    return (len(responses) >= len(steps) and
            all(isinstance(r.get("status"), int) and "error" not in r for r in responses[:len(steps)]))


def _route_regex(route: str) -> re.Pattern:
    parts = []
    for seg in route.strip("/").split("/"):
        if seg.startswith(":") or (seg.startswith("{") and seg.endswith("}")) \
                or (seg.startswith("<") and seg.endswith(">")):
            parts.append(r"[^/]+")
        else:
            parts.append(re.escape(seg))
    return re.compile(r"^/" + "/".join(parts) + r"/?$")


def _affected_route_steps(path: dict, steps: list[dict]) -> list[int]:
    """Indices of check steps that request the finding's own route (method and path template)."""
    method = str(path.get("method") or "").upper()
    rx = _route_regex(str(path.get("route") or "/"))
    return [i for i, s in enumerate(steps)
            if _method_matches(method, str(s.get("method", "GET")).upper())
            and rx.match(str(s.get("path", "")).split("?")[0])]


def _method_matches(route_method: str, step_method: str) -> bool:
    """A route mapped as ANY (a Django view that declares no HTTP method) answers every method,
    so a GET normal-use check requests it; an unknown method on another route still does not."""
    return route_method in {"", "ANY", "*"} or route_method == step_method


def patch_and_reprove(finding: dict, proven: dict, original: Sandbox, nexus: Nexus, src: Path,
                      files: list[str], work: Path, attempts: int = 2, emit=_quiet,
                      related_routes: list[dict] | None = None) -> dict:
    """`original` must still be up (the normal-use check is validated against it). Each attempt
    patches a fresh copy of `src` in `work/patched`, rebuilds it, and fires the same exploit."""
    plan = proven["plan"]
    context = build_context(finding["path"], src, files)
    record: dict = {"finding_id": proven["finding_id"], "fixed": False, "attempts": [],
                    "outcome": None, "root_cause_verified": False, "payload_variants_blocked": False,
                    "regression": None, "diff_review": None,
                    "not_tested": ["related routes/handlers sharing the root cause"]}
    hit_steps = None
    for a in reversed(proven.get("attempts") or []):
        if a.get("marker_found_in_steps"):
            hit_steps = a["marker_found_in_steps"]
            break
    sink_kind = (finding.get("path", {}).get("sink") or {}).get("kind", "")
    feedback = ""
    sys_prompt = system(finding["path"].get("lang", "js"))

    def fail(att: dict, problem: str, stage: str = "patch_problem") -> None:
        """Every early exit is classified, so the record never keeps a missing or stale outcome."""
        att["problem"] = problem
        att["outcome"] = classify_outcome(att)
        record["outcome"] = att["outcome"]
        record["root_cause_verified"] = False
        emit("attempt", stage=stage, finding_id=proven["finding_id"], n=att["n"], problem=problem)

    # Positive controls on the ORIGINAL app, once: a variant only counts as evidence if it
    # reproduces there, and a related route only if a benign request works there.
    if not original.running():
        original.restart()
    supported_variants: list[dict] = []
    unsupported_variants: list[dict] = []
    for v in payload_variants(plan, sink_kind, hit_steps):
        vr = original.fire(v["steps"])
        (supported_variants if _hits(sink_kind, vr, v["marker"], original) else unsupported_variants).append(v)
    route_controls = _related_route_controls(original, related_routes)

    for n in range(attempts):
        prompt = _prompt(finding, proven, context, feedback)
        raw = nexus.chat("patch", sys_prompt, prompt, max_tokens=PATCH_TOKENS, reasoning_effort="medium")
        fix, problem = parse_patch(raw)
        if fix is None:
            raw = nexus.chat("patch_retry", sys_prompt + STRICT, prompt + f"\n\nProblem with your last reply: {problem}",
                             max_tokens=PATCH_TOKENS, reasoning_effort="medium")
            fix, problem = parse_patch(raw)
        att: dict = {"n": n + 1, "explanation": fix and fix["explanation"], "problem": problem or None}
        record["attempts"].append(att)
        emit("attempt", stage="patch", finding_id=proven["finding_id"], n=n + 1,
             explanation=att["explanation"], problem=att["problem"])
        if fix is None:
            fail(att, f"reply unusable: {problem}")
            feedback = f"Your reply was unusable: {problem}"
            continue
        att["check"] = fix["check"]
        att["edits"] = fix["edits"]  # kept even if they fail to apply, so a failed run can be read later
        # the normal-use check has to pass on the unpatched app, or it can't vouch for the patched one
        if not original.running():
            original.restart()
        before = original.fire(fix["check"]["steps"])
        att["check_before"] = trim(before, fix["check"]["marker"])
        if not _passes(before, fix["check"]["marker"]):
            fail(att, "normal-use check fails on the original app")
            feedback = (f"Your normal-use check failed on the ORIGINAL app (marker {fix['check']['marker']!r} "
                        f"not found), so it proves nothing. Responses:\n{_summary(before)}")
            continue
        patched = work / "patched"
        if patched.exists():
            shutil.rmtree(patched)
        shutil.copytree(src, patched)
        try:
            texts = apply_edits(patched, fix["edits"])
        except PatchError as e:
            fail(att, f"edits could not be applied: {e}")
            feedback = f"Your edits could not be applied: {e}"
            continue
        att["diff"] = unified_diff(texts)
        variant_results: list[dict] = []
        try:
            with Sandbox(patched, original.spec) as sb:
                exploit_after = sb.fire(plan["steps"])
                check_after = sb.fire(fix["check"]["steps"])
                replay_ok = _probe_complete(exploit_after, plan["steps"])
                replay_hit = bool(_hits(sink_kind, exploit_after, plan["marker"], sb))
                exploit_blocked = replay_ok and not replay_hit
                if exploit_blocked:  # only meaningful when the original payload is blocked
                    for v in supported_variants:
                        vr = sb.fire(v["steps"])
                        found = bool(_hits(sink_kind, vr, v["marker"], sb))
                        complete = _probe_complete(vr, v["steps"])
                        variant_results.append({"name": v["name"], "steps": v["steps"], "marker": v["marker"],
                                                "found": found, "conclusive": complete or found,
                                                "blocked": complete and not found,
                                                "responses": trim(vr, v["marker"])})
                related_results = _related_route_checks(sb, route_controls)
                att["logs_after"] = sb.logs()
        except SandboxError as e:  # e.g. the patch broke the build or the app no longer starts
            fail(att, f"patched app did not run: {e}")
            feedback = f"The patched app did not build or start: {e}"
            continue
        att["exploit_after"] = trim(exploit_after, plan["marker"])
        att["check_after"] = trim(check_after, fix["check"]["marker"])
        if not replay_ok and not replay_hit:
            # the probe failed (timeout, Docker error): that is not evidence the payload is blocked
            att["exploit_blocked"] = None
            fail(att, "exploit replay on the patched app did not complete (probe failure); inconclusive")
            feedback = "The exploit replay on your patched app did not complete; the result is inconclusive."
            continue
        att["exploit_blocked"] = exploit_blocked
        record["exploit_blocked"] = exploit_blocked  # the replay result, kept apart from `fixed`
        att["still_works"] = _passes(check_after, fix["check"]["marker"])
        att["payload_variants"] = variant_results
        att["payload_variants_unsupported"] = [v["name"] for v in unsupported_variants]
        att["payload_variants_blocked"] = bool(variant_results) and all(v["blocked"] for v in variant_results)
        # usability is bound to the affected route: the marker must come back from a request to it
        on_route = _affected_route_steps(finding["path"], fix["check"]["steps"])
        route_hits = [i for i in marker_hits(check_after, fix["check"]["marker"]) if i in on_route]
        route_ok = bool(route_hits) and all(_answer_ok(check_after[i]) for i in route_hits if i < len(check_after))
        att["diff_review"] = {
            "files": sorted(texts.keys()), "diff_nonempty": bool(att["diff"].strip()),
            "route_usable": bool(att["still_works"] and route_ok),
            "notes": ("source-only edits; normal-use request to the affected route succeeds"
                      if att["still_works"] and route_ok else
                      "the normal-use check did not show the affected route working after the patch"
                      if on_route else "the normal-use check did not request the affected route"),
        }
        att["related_routes"] = related_results
        inconclusive_routes = [r["route"] for r in related_results if r["reachable"] is None]
        att["regression"] = {
            "normal_use_passed": bool(att["still_works"]),
            "vulnerable_operation_retested": bool(att["exploit_blocked"]),
            "payload_variants_total": len(variant_results),
            "payload_variants_blocked": sum(v["blocked"] for v in variant_results),
            "payload_variants_unsupported": len(unsupported_variants),
            "related_routes_tested": any(r["reachable"] is not None for r in related_results),
            "related_routes": related_results,
        }
        not_tested = []
        if not related_results:
            not_tested.append("related routes/handlers sharing the root cause")
        elif inconclusive_routes:
            not_tested.append("related routes without a working request on the original app: "
                              + ", ".join(inconclusive_routes))
        if unsupported_variants:
            not_tested.append("payload variants that did not reproduce on the original app: "
                              + ", ".join(v["name"] for v in unsupported_variants))
        record["not_tested"] = not_tested
        att["outcome"] = classify_outcome(att)
        att["root_cause_verified"] = att["outcome"] == "root_cause_verified"
        emit("attempt", stage="reprove", finding_id=proven["finding_id"], n=n + 1, diff=att["diff"],
             exploit_blocked=att["exploit_blocked"], still_works=att["still_works"],
             exploit_after=att["exploit_after"], check_after=att["check_after"],
             outcome=att["outcome"], root_cause_verified=att["root_cause_verified"],
             payload_variants=variant_results)
        if att["exploit_blocked"] and att["still_works"]:
            record.update(fixed=True, diff=att["diff"], explanation=fix["explanation"],
                          outcome=att["outcome"], root_cause_verified=att["root_cause_verified"],
                          payload_variants_blocked=att["payload_variants_blocked"],
                          payload_variants=variant_results, regression=att["regression"],
                          diff_review=att["diff_review"])
            break
        record["outcome"] = att["outcome"]
        record["root_cause_verified"] = False
        feedback = ("The exploit marker still appeared after your fix.\n" if not att["exploit_blocked"] else "") + \
                   ("Normal use broke after your fix (check marker missing).\n" if not att["still_works"] else "") + \
                   f"Exploit responses after the fix:\n{_summary(exploit_after)}\n" \
                   f"Check responses after the fix:\n{_summary(check_after)}"
    return record
