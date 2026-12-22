"""Offline tests for attack chains: pairing, the harness chain rule, the canary oracle, proof,
chain patching and pipeline integration (no Docker, no credits)."""
from urllib.parse import quote, quote_plus

from proofpatch.families import chain_candidate, chain_hits, check_chain_plan

TOKEN = "ppabc123"
CANARY = f"http://canary:8080/{TOKEN}"
MARKER = f"pp-canary-{TOKEN}"


def path(kind, route, method="GET", pid=None):
    return {"id": pid or f"{method} {route}:server.js:10:0", "file": "server.js", "route": route,
            "method": method, "handler_line": 8, "sources": [{"expr": "req.query", "line": 9}], "via": "",
            "sink": {"kind": kind, "call": "x", "line": 10, "dynamic": True, "file": ""}, "lines": [10]}


def finding(kind, route, method="GET", pid=None):
    return {"vuln_type": kind, "exploitable": True, "score": 8, "reason": "tainted",
            "path": path(kind, route, method, pid)}


REDIRECT = finding("open_redirect", "/go")
SSRF = finding("ssrf", "/preview")


def chain_steps(url=None):
    return [{"method": "GET", "path": f"/preview?url={quote('/go?url=' + (url or CANARY), safe='')}",
             "headers": {}, "body": None, "form": False}]


# pairing -------------------------------------------------------------------------------------
def test_chain_candidate_pairs_an_open_redirect_with_an_ssrf():
    assert chain_candidate([REDIRECT, SSRF]) == (REDIRECT, SSRF)


def test_chain_candidate_is_none_without_both_sides():
    assert chain_candidate([REDIRECT]) is None
    assert chain_candidate([SSRF]) is None
    assert chain_candidate([finding("sql", "/login")]) is None


# the chain rule ------------------------------------------------------------------------------
def test_check_chain_plan_accepts_a_valid_chain():
    assert check_chain_plan(chain_steps(), REDIRECT, SSRF, TOKEN) == ""


def test_check_chain_plan_accepts_an_unencoded_plan():
    steps = [{"method": "GET", "path": f"/preview?url=/go?url={CANARY}", "headers": {}, "body": None,
              "form": False}]
    assert check_chain_plan(steps, REDIRECT, SSRF, TOKEN) == ""


def test_check_chain_plan_rejects_a_missing_canary_url():
    steps = [{"method": "GET", "path": "/preview?url=/go?url=http://example.com/", "headers": {},
              "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert "must send" in problem


def test_check_chain_plan_rejects_another_host():
    steps = [{"method": "GET", "path": f"/preview?url=/go?url={CANARY}&next=http://169.254.169.254/latest",
              "headers": {}, "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert "another destination" in problem


def test_check_chain_plan_rejects_a_plan_that_skips_a_route():
    steps = [{"method": "GET", "path": f"/preview?url={CANARY}", "headers": {}, "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert "/go" in problem
    steps = [{"method": "GET", "path": f"/go?url={CANARY}", "headers": {}, "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert "/preview" in problem


def test_check_chain_plan_rejects_empty_steps():
    assert "no steps" in check_chain_plan([], REDIRECT, SSRF, TOKEN)


# the oracle ----------------------------------------------------------------------------------
def test_chain_hits_needs_the_canary_log_and_a_response_signal():
    responses = [{"status": 200, "body": MARKER}]
    assert chain_hits(responses, MARKER, canary_log="") is None  # no canary request
    assert chain_hits([{"status": 400, "body": "no"}], MARKER, canary_log=f"CANARY GET /{TOKEN}") is None


def test_chain_hits_accepts_the_marker_in_a_response_body():
    evidence = chain_hits([{"status": 200, "body": f"preview: {MARKER}"}], MARKER,
                          canary_log=f"CANARY GET /{TOKEN}")
    assert evidence and evidence["canary_logged"] is True and evidence["body_marker"] is True
    assert MARKER in evidence["body_excerpt"]


def test_chain_hits_accepts_a_redirect_location_to_the_canary():
    responses = [{"status": 302, "location": CANARY, "body": ""}]
    evidence = chain_hits(responses, MARKER, canary_log=f"CANARY GET /{TOKEN}")
    assert evidence and evidence["redirect_status"] == 302 and evidence["location"] == CANARY
