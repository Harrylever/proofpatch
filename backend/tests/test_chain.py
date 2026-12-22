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


# proving a chain -----------------------------------------------------------------------------
import json  # noqa: E402
import re  # noqa: E402
from pathlib import Path  # noqa: E402

import httpx  # noqa: E402

from proofpatch.chain import prove_chain  # noqa: E402
from proofpatch.config import Settings  # noqa: E402
from proofpatch.nexus import Nexus  # noqa: E402
from proofpatch.sandbox import TargetSpec  # noqa: E402

TARGET = Path(__file__).resolve().parents[2] / "targets" / "vuln-chain"
CANARY_RE = re.compile(r"http://canary:8080/pp[0-9a-f]+")


def _token_in(steps):
    m = re.search(r"pp[0-9a-f]{12}", json.dumps(steps))
    return m.group(0) if m else ""


class ChainSandbox:
    spec = TargetSpec(label="chain", port=3000)

    def __init__(self, answers=None, canary=True):
        self.answers = list(answers or [])
        self.canary = canary
        self.fired = []
        self.tokens = []

    def running(self):
        return True

    def restart(self):
        pass

    def logs(self, tail=60):
        return "target listening on 3000"

    def fire(self, steps):
        self.fired.append(steps)
        token = _token_in(steps)
        if token:
            self.tokens.append(token)
        if self.answers:
            ans = self.answers.pop(0)
            return ans(token) if callable(ans) else ans
        return [{"status": 200, "body": f"preview: pp-canary-{token}"}]

    def canary_log(self, tail=200):
        return "\n".join(f"CANARY GET /{t}".replace("CANARY", "CANARY") for t in self.tokens) if self.canary else ""


def valid_reply(canary_url):
    return json.dumps({"steps": [{"method": "GET",
                                  "path": f"/preview?url={quote('/go?url=' + canary_url, safe='')}",
                                  "headers": {}, "body": None, "form": False}],
                       "explanation": "preview fetches /go, which redirects to the canary"})


def chain_nexus(tmp_path, replies):
    """Replies: strings, or callables(prompt) -> string (to read the per-run canary URL)."""
    replies = list(replies)

    def handler(req):
        body = json.loads(req.content)
        prompt = body["messages"][1]["content"]
        reply = replies.pop(0)
        text = reply(prompt) if callable(reply) else reply
        return httpx.Response(200, json={"model": "fake-model", "choices": [{"message": {"content": text}}]})
    return Nexus(Settings("k", "https://x.test/v1", "auto", 200, tmp_path),
                 log_path=tmp_path / "routing.jsonl", transport=httpx.MockTransport(handler))


def canary_plan(prompt):
    return valid_reply(CANARY_RE.search(prompt).group(0))


def test_prove_chain_proves_with_the_canary_oracle(tmp_path):
    sb = ChainSandbox()
    events = []
    rec = prove_chain(REDIRECT, SSRF, sb, chain_nexus(tmp_path, [canary_plan]), TARGET, ["server.js"],
                      emit=lambda e, **d: events.append((e, d)))
    assert rec["confirmed"] is True and rec["proven"] is True
    assert rec["proof"] == "chain_canary" and rec["proof_binding"] == "chain_canary"
    assert rec["kind"] == "chain" and rec["finding_ids"] == [REDIRECT["path"]["id"], SSRF["path"]["id"]]
    assert [h["kind"] for h in rec["hops"]] == ["open_redirect", "ssrf"]
    assert rec["evidence"]["body_marker"] is True and rec["evidence"]["canary_logged"] is True
    assert any(e == "attempt" and d.get("stage") == "chain_verify" and d.get("confirmed") for e, d in events)


def test_prove_chain_never_fires_a_rejected_plan_and_retries(tmp_path):
    sb = ChainSandbox()
    bad = lambda prompt: json.dumps({  # noqa: E731
        "steps": [{"method": "GET",
                   "path": f"/preview?url=/go?url={CANARY_RE.search(prompt).group(0)}&next=http://169.254.169.254/x",
                   "headers": {}, "body": None, "form": False}],
        "explanation": "chain"})
    rec = prove_chain(REDIRECT, SSRF, sb, chain_nexus(tmp_path, [bad, canary_plan]), TARGET, ["server.js"])
    assert rec["confirmed"] is True
    assert len(sb.fired) == 1  # only the valid plan was fired
    assert "another destination" in rec["attempts"][0]["problem"]
    assert rec["attempts"][0].get("executed") is not True


def test_prove_chain_without_a_canary_request_is_not_proven(tmp_path):
    sb = ChainSandbox(canary=False)
    rec = prove_chain(REDIRECT, SSRF, sb, chain_nexus(tmp_path, [canary_plan, canary_plan]), TARGET,
                      ["server.js"], attempts=2)
    assert rec["confirmed"] is False and rec["proof"] is None
    assert rec["failure_kind"] == "chain_not_proven"
    steps = [json.loads(line)["step"] for line in (tmp_path / "routing.jsonl").read_text().splitlines()]
    assert "verify" not in steps  # no model judge: the oracle alone decides


def test_prove_chain_unusable_replies_are_no_attempt_executed(tmp_path):
    sb = ChainSandbox()
    rec = prove_chain(REDIRECT, SSRF, sb, chain_nexus(tmp_path, ["not json", "still not json"]), TARGET,
                      ["server.js"], attempts=1)
    assert rec["confirmed"] is False and rec["failure_kind"] == "no_attempt_executed"
    assert sb.fired == []
