"""Benchmark scoring: how many of a target's documented flaws a run found and proved.

NodeGoat's flaws are documented in its own tutorial (OWASP Top 10, one page per category). Only the
ones that are a request reaching a risky call of a kind proofpatch maps (eval, NoSQL/SQL query,
shell, file path) are in scope; the rest are listed with the reason they are out of scope, so the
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
    ],
    "out_of_scope": [
        {"title": "Log injection on login", "reason": "a log write is not a risky call proofpatch maps"},
        {"title": "Server-side request forgery on /research", "reason": "SSRF sinks are not mapped yet"},
        {"title": "Open redirect on /learn", "reason": "redirect sinks are not mapped yet"},
        {"title": "Stored XSS (profile, memos)", "reason": "XSS is a browser-side flaw; proofpatch proves server-side calls"},
        {"title": "Insecure direct object reference on /allocations/:userId",
         "reason": "an authorization flaw, not a risky call"},
        {"title": "Missing function-level access control on /benefits",
         "reason": "an authorization flaw, not a risky call"},
        {"title": "Cross-site request forgery on /profile", "reason": "a browser/session flaw, not a risky call"},
        {"title": "Broken authentication and session management",
         "reason": "session and password handling are not mapped"},
        {"title": "Sensitive data exposure (plain-text SSN, no TLS)", "reason": "a storage/transport flaw"},
        {"title": "Security misconfiguration (missing headers)", "reason": "a configuration flaw"},
        {"title": "Using components with known vulnerabilities", "reason": "a dependency flaw, not code paths"},
        {"title": "Regular-expression denial of service on /profile", "reason": "ReDoS is not mapped"},
    ],
}


def score(result: dict, benchmark: dict = NODEGOAT) -> dict:
    """Match the run's findings to the benchmark's in-scope flaws by route and sink kind."""
    ex = result.get("exploit") or {}
    proven_ids = set(ex.get("proven_all") or ([ex["proven"]["finding_id"]] if ex.get("proven") else []))
    in_scope = []
    for flaw in benchmark["in_scope"]:
        matches = [f for f in result.get("findings", [])
                   if f"{f['path']['method']} {f['path']['route']}" == flaw["route"]
                   and f["path"]["sink"]["kind"] == flaw["kind"]]
        if any(f["path"]["id"] in proven_ids for f in matches):
            status = "proven"
        elif any(f.get("exploitable") for f in matches):
            status = "found, not proven"
        elif matches:
            status = "found, judged unlikely"
        else:
            status = "missed"
        in_scope.append({**flaw, "status": status})
    proven = sum(f["status"] == "proven" for f in in_scope)
    found = sum(f["status"] != "missed" for f in in_scope)
    total = len(in_scope)
    return {"benchmark": benchmark["name"], "source": benchmark["source"], "in_scope": in_scope,
            "out_of_scope": benchmark["out_of_scope"], "proven": proven, "found": found, "total": total,
            "summary": (f"{proven} of {total} in-scope {benchmark['name']} flaws proven in the sandbox "
                        f"({found} of {total} found); {len(benchmark['out_of_scope'])} other documented "
                        "flaws are outside what proofpatch maps")}
