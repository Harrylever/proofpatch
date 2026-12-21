"""Benchmark scoring: how many of a target's documented flaws a run found and proved.

NodeGoat's flaws are documented in its own tutorial (OWASP Top 10, one page per category). Only the
ones that are a request reaching a risky call of a kind proofpatch maps (eval, NoSQL/SQL query,
shell, file path, SSRF, open redirect, raw-HTML XSS, template injection, unsafe deserialization,
prototype pollution) are in scope; the rest are listed with the reason they are out of scope, so the
number is never inflated by counting categories the tool does not look for.
"""

NODEGOAT = {
    "name": "OWASP NodeGoat",
    "source": "https://github.com/OWASP/NodeGoat (tutorial: app/views/tutorial)",
    "in_scope": [
        {"id": "ssji-contributions", "title": "Server-side JavaScript injection (eval)",
         "route": "POST /contributions", "kind": "eval"},
        {"id": "nosql-allocations", "title": "NoSQL injection ($where)",
         "route": "GET /allocations/:userId", "kind": "nosql"},
        {"id": "ssrf-research", "title": "Server-side request forgery (needle.get on a query URL)",
         "route": "GET /research", "kind": "ssrf"},
        {"id": "redirect-learn", "title": "Open redirect (res.redirect to a query URL)",
         "route": "GET /learn", "kind": "open_redirect"},
        # packages OSV lists advisories for in NodeGoat's lockfile (scripts/refresh_advisories.py, 2026-12-21)
        {"id": "vuln-deps", "title": "Using components with known vulnerabilities",
         "route": None, "kind": "dep_cve", "packages": [
            "adm-zip", "ajv", "ansi-regex", "async", "babel-traverse", "bl", "body-parser",
            "brace-expansion", "braces", "bson", "chownr", "cookie", "cross-spawn", "debug",
            "decode-uri-component", "diff", "dot-prop", "es5-ext", "express", "extend",
            "extract-zip", "form-data", "fsevents", "fstream", "getobject", "glob", "got", "growl",
            "grunt", "handlebars", "hawk", "helmet-csp", "hoek", "hosted-git-info", "i", "ini",
            "is-my-json-valid", "js-yaml", "json-schema", "jsonpointer", "kind-of", "lodash",
            "marked", "micromatch", "mime", "minimatch", "minimist", "mixin-deep", "moment",
            "mongodb", "ms", "nconf", "npm", "npm-user-validate", "on-headers", "path-parse",
            "path-to-regexp", "proxy-addr", "qs", "randomatic", "request", "semver", "send",
            "serve-static", "set-value", "shelljs", "sshpk", "stringstream", "swig", "tar", "tmp",
            "tough-cookie", "trim-newlines", "tunnel-agent", "uglify-js", "undefsafe", "underscore",
            "uuid", "websocket-driver", "websocket-extensions", "ws", "xml2js", "y18n",
            "yargs-parser"
         ]},
    ],
    "out_of_scope": [
        {"title": "Log injection on login", "reason": "a log write is not a risky call proofpatch maps"},
        {"title": "Stored XSS (profile, memos)",
         "reason": "rendered through swig templates with autoescape off; template-output XSS is not mapped, "
                   "only raw HTML responses (res.send/write) are"},
        {"title": "Insecure direct object reference on /allocations/:userId",
         "reason": "an authorization flaw, not a risky call"},
        {"title": "Missing function-level access control on /benefits",
         "reason": "an authorization flaw, not a risky call"},
        {"title": "Cross-site request forgery on /profile", "reason": "a browser/session flaw, not a risky call"},
        {"title": "Broken authentication and session management",
         "reason": "session and password handling are not mapped"},
        {"title": "Sensitive data exposure (plain-text SSN, no TLS)", "reason": "a storage/transport flaw"},
        {"title": "Security misconfiguration (missing headers)", "reason": "a configuration flaw"},
        {"title": "Regular-expression denial of service on /profile", "reason": "ReDoS is not mapped"},
    ],
}


# Prepared targets: what each demo app is known to contain. Mapped statically (no sandbox needed)
# by `score_static`; the full run's sandbox proof is scored by `score` against NODEGOAT.
TARGETS = {
    "vuln-express": {
        "name": "proofpatch demo: Express",
        "source": "targets/vuln-express",
        "in_scope": [
            {"id": "login-sqli", "title": "SQL injection on POST /login",
             "route": "POST /login", "kind": "sql"},
        ],
        "out_of_scope": [
            {"title": "Hard-coded demo credentials", "reason": "a demo fixture, not a mapped flow"},
            {"title": "XSS / SSRF / open redirect", "reason": "not present in this demo app"},
        ],
    },
    "vuln-nest": {
        "name": "proofpatch demo: NestJS",
        "source": "targets/vuln-nest",
        "in_scope": [
            {"id": "login-sqli", "title": "SQL injection on POST /login through repository",
             "route": "POST /login", "kind": "sql"},
            {"id": "users-id-sqli", "title": "SQL injection on GET /users/:id through repository",
             "route": "GET /users/:id", "kind": "sql"},
        ],
        "out_of_scope": [
            {"title": "Hard-coded demo credentials", "reason": "a demo fixture, not a mapped flow"},
            {"title": "Authentication / authorization", "reason": "not a mapped risky call"},
        ],
    },
    "vuln-fastapi": {
        "name": "proofpatch demo: FastAPI",
        "source": "targets/vuln-fastapi",
        "in_scope": [
            {"id": "login-sqli", "title": "SQL injection on POST /login",
             "route": "POST /login", "kind": "sql"},
        ],
        "out_of_scope": [
            {"title": "Hard-coded demo credentials", "reason": "a demo fixture, not a mapped flow"},
            {"title": "XSS / SSRF / open redirect", "reason": "not present in this demo app"},
        ],
    },
    "vuln-flask": {
        "name": "proofpatch demo: Flask",
        "source": "targets/vuln-flask",
        "in_scope": [
            {"id": "login-sqli", "title": "SQL injection on POST /login",
             "route": "POST /login", "kind": "sql"},
        ],
        "out_of_scope": [
            {"title": "Hard-coded demo credentials", "reason": "a demo fixture, not a mapped flow"},
            {"title": "XSS / SSRF / open redirect", "reason": "not present in this demo app"},
        ],
    },
}


def score_static(paths, benchmark: dict) -> dict:
    """Score mapped candidate paths against a target manifest: found / tainted / missed per flaw."""
    in_scope = []
    for flaw in benchmark["in_scope"]:
        matches = [p for p in paths
                   if f"{p.method} {p.route}" == flaw["route"] and p.sink.kind == flaw["kind"]]
        tainted = [p for p in matches if p.sink.tainted]
        if tainted:
            status = "found (tainted)"
        elif matches:
            status = "found (untainted)"
        else:
            status = "missed"
        in_scope.append({**flaw, "status": status})
    found = sum(f["status"] != "missed" for f in in_scope)
    tainted = sum(f["status"] == "found (tainted)" for f in in_scope)
    total = len(in_scope)
    return {"benchmark": benchmark["name"], "source": benchmark["source"], "in_scope": in_scope,
            "out_of_scope": benchmark["out_of_scope"], "found": found, "tainted": tainted, "total": total,
            "summary": f"{tainted} of {total} in-scope {benchmark['name']} flaws reached by tainted input "
                       f"({found} of {total} mapped)"}


# ---------- labelled fixture manifest scoring (safe-fixture FP rate, flow recall/precision) ----------

def score_case(paths, expected: list[dict]) -> dict:
    """Compare one fixture case's mapped paths with its labelled expectations.

    Each expected flow is `{route, kind, tainted?, certainty?, line?}` (route like `POST /x`).
    An expected flow is matched by a reported path with the same route and sink kind and, when
    given, the same tainted flag / taint certainty / line. Reported paths that match nothing are
    false positives; expected flows that match nothing are false negatives."""
    def compatible(exp: dict, p) -> bool:
        if f"{p.method} {p.route}" != exp["route"] or p.sink.kind != exp["kind"]:
            return False
        if "tainted" in exp and bool(p.sink.tainted) != bool(exp["tainted"]):
            return False
        if "certainty" in exp and (p.sink.taint_certainty or "untainted") != exp["certainty"]:
            return False
        return "line" not in exp or p.sink.line == exp["line"]

    # maximum bipartite matching (augmenting paths): a broad expectation may take any compatible
    # record, but never one a more specific expectation needs, whatever the expectation order
    options = [[i for i, p in enumerate(paths) if compatible(exp, p)] for exp in expected]
    owner: dict[int, int] = {}  # path index -> expectation index

    def augment(e: int, seen: set) -> bool:
        for i in options[e]:
            if i in seen:
                continue
            seen.add(i)
            if i not in owner or augment(owner[i], seen):
                owner[i] = e
                return True
        return False

    for e in range(len(expected)):
        augment(e, set())
    used = set(owner)
    matched_exps = set(owner.values())
    matched = len(matched_exps)
    missed = [exp for e, exp in enumerate(expected) if e not in matched_exps]
    extra = [p for i, p in enumerate(paths) if i not in used]
    return {"matched": matched, "expected": len(expected), "missed": missed, "extra": len(extra),
            "reported": len(paths)}


def score_manifest(case_results: list[dict]) -> dict:
    """Aggregate `score_case` outputs by framework and language. `case_results` rows:
    {id, framework, lang, label (vulnerable|safe|ambiguous|pending), score: score_case(...)}."""
    by_fw: dict[str, dict] = {}
    totals = {"expected": 0, "matched": 0, "extra": 0, "reported": 0, "safe_cases": 0, "safe_fp": 0}
    for row in case_results:
        fw = by_fw.setdefault(row["framework"], {"expected": 0, "matched": 0, "extra": 0,
                                                 "safe_cases": 0, "safe_fp": 0})
        s = row["score"]
        for bucket in (fw, totals):
            bucket["expected"] += s["expected"]
            bucket["matched"] += s["matched"]
            bucket["extra"] += s["extra"]
        totals["reported"] += s["reported"]
        if row["label"] == "safe":
            # a safe fixture is a false positive when a claim is made that the label does not
            # expect (e.g. taint on a killed variable); a known-untainted dynamic candidate that
            # the label expects is not an FP.
            fw["safe_cases"] += 1
            totals["safe_cases"] += 1
            if s["extra"]:
                fw["safe_fp"] += 1
                totals["safe_fp"] += 1
    def rates(b: dict) -> dict:
        recall = b["matched"] / b["expected"] if b["expected"] else 1.0
        precision = b["matched"] / (b["matched"] + b["extra"]) if (b["matched"] + b["extra"]) else 1.0
        return {**b, "flow_recall": round(recall, 3), "flow_precision": round(precision, 3),
                "fp_rate_on_safe": round(b["safe_fp"] / b["safe_cases"], 3) if b["safe_cases"] else 0.0}
    return {"by_framework": {k: rates(v) for k, v in by_fw.items()}, "total": rates(totals)}


def score(result: dict, benchmark: dict = NODEGOAT) -> dict:
    """Match the run's findings to the benchmark's in-scope flaws by route and sink kind."""
    ex = result.get("exploit") or {}
    proven_ids = set(ex.get("proven_all") or ([ex["proven"]["finding_id"]] if ex.get("proven") else []))
    # a marker proof is deterministic; a judged proof is the model reading the evidence: label them apart
    proof_of = {t.get("finding_id"): t.get("proof") for t in ex.get("tried") or [] if t.get("confirmed")}
    in_scope = []
    advisories = [f for f in result.get("suite_findings") or []
                  if f.get("type") == "package-advisory" and f.get("evidence_state") == "confirmed"]
    for flaw in benchmark["in_scope"]:
        if flaw["kind"] == "dep_cve":
            # a dependency flaw is confirmed by a deterministic OSV advisory match, never a sandbox proof
            wanted = set(flaw.get("packages") or [])
            hit = any((f.get("subject") or {}).get("package") in wanted for f in advisories)
            in_scope.append({**flaw, "status": "confirmed (advisory match)" if hit else "missed"})
            continue
        matches = [f for f in result.get("findings", [])
                   if f"{f['path']['method']} {f['path']['route']}" == flaw["route"]
                   and f["path"]["sink"]["kind"] == flaw["kind"]]
        proven = [f["path"]["id"] for f in matches if f["path"]["id"] in proven_ids]
        if proven:
            status = "proven (marker)" if any(proof_of.get(i) == "marker" for i in proven) else "proven (judged)"
        elif any(f.get("exploitable") for f in matches):
            status = "found, not proven"
        elif matches:
            status = "found, judged unlikely"
        else:
            status = "missed"
        in_scope.append({**flaw, "status": status})
    confirmed = sum(f["status"].startswith("confirmed") for f in in_scope)
    proven = sum(f["status"].startswith("proven") for f in in_scope) + confirmed
    by_marker = sum(f["status"] == "proven (marker)" for f in in_scope)
    judged = proven - confirmed - by_marker
    found = sum(f["status"] != "missed" for f in in_scope)
    total = len(in_scope)
    how = f"{by_marker} by marker, {judged} judged; " if judged else ("by marker; " if by_marker else "")
    tail = (f"{len(benchmark['out_of_scope'])} other documented flaws are outside what proofpatch maps")
    if confirmed:
        # an advisory match is a deterministic observation, never a sandbox proof: say so apart
        sandbox = by_marker + judged
        summary = (f"{proven} of {total} in-scope {benchmark['name']} flaws matched "
                   f"({sandbox} proven in the sandbox: {by_marker} by marker, {judged} judged; "
                   f"{confirmed} confirmed by advisory match; {found} of {total} found); {tail}")
    else:
        summary = (f"{proven} of {total} in-scope {benchmark['name']} flaws proven in the sandbox "
                   f"({how}{found} of {total} found); {tail}")
    return {"benchmark": benchmark["name"], "source": benchmark["source"], "in_scope": in_scope,
            "out_of_scope": benchmark["out_of_scope"], "proven": proven, "found": found, "total": total,
            "proven_by_marker": by_marker, "proven_judged": judged, "confirmed": confirmed,
            "summary": summary}
