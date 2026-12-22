"""Offline tests for attack chains: pairing, the harness chain rule, the canary oracle, proof,
chain patching and pipeline integration (no Docker, no credits)."""
from urllib.parse import quote, quote_plus

from proofpatch.families import chain_candidate, chain_hits, check_chain_plan

TOKEN = "ppa1b2c3d4e5f6"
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


# patching a chain ----------------------------------------------------------------------------
import shutil  # noqa: E402

import pytest  # noqa: E402

from proofpatch import chain as chain_mod  # noqa: E402
from proofpatch.chain import chain_record, patch_chain  # noqa: E402
from proofpatch.sandbox import SandboxError  # noqa: E402

SERVER = """const express = require('express');
const app = express();
app.get('/go', (req, res) => {
  res.redirect(req.query.url);
});
app.get('/preview', async (req, res) => {
  const url = String(req.query.url || '');
  if (!url.startsWith('/')) return res.status(400).json({ error: 'only site paths' });
  const r = await fetch(`http://127.0.0.1:3000${url}`);
  res.type('text/plain').send(await r.text());
});
"""
FIND = "  res.redirect(req.query.url);"
REPLACE = "  const target = String(req.query.url || '');\n  if (!target.startsWith('/') || target.startsWith('//')) return res.status(400).end();\n  res.redirect(target);"
CHECK = {"steps": [{"method": "GET", "path": "/go?url=/welcome", "headers": {}, "body": None, "form": False},
                   {"method": "GET", "path": "/preview?url=/health", "headers": {}, "body": None, "form": False}],
         "marker": '{"ok":true}'}
GOOD_FIX = {"edits": [{"file": "server.js", "find": FIND, "replace": REPLACE}],
            "explanation": "allow only relative redirect targets", "check": CHECK}


@pytest.fixture
def chain_src(tmp_path):
    d = tmp_path / "src"
    d.mkdir()
    (d / "server.js").write_text(SERVER)
    return d


class ChainApp:
    """Answers like vuln-chain: `chain_works` reaches the canary, `works` serves normal use."""
    spec = TargetSpec(label="chain", port=3000)

    def __init__(self, chain_works=True, works=True, fail=None):
        self.chain_works, self.works, self.fail = chain_works, works, fail
        self.tokens = []

    def __enter__(self):
        if self.fail:
            raise self.fail
        return self

    def __exit__(self, *a):
        pass

    def running(self):
        return True

    def restart(self):
        pass

    def logs(self, tail=60):
        return ""

    def fire(self, steps):
        out = []
        for s in steps:
            path = s["path"]
            if path.startswith("/go"):
                out.append({"method": s["method"], "path": path, "status": 302,
                            "location": path.split("url=", 1)[1], "body": ""})
            elif path.startswith("/preview"):
                token = _token_in(path)
                if token and self.chain_works:
                    self.tokens.append(token)
                    out.append({"status": 200, "body": f"preview: pp-canary-{token}"})
                elif path.endswith("/health"):
                    out.append({"status": 200, "body": '{"ok":true}' if self.works else '{"error":"down"}'})
                else:
                    out.append({"status": 400, "body": "only site paths"})
            else:
                out.append({"status": 404, "body": "not found"})
        return out

    def canary_log(self, tail=200):
        return "\n".join(f"CANARY GET /{t}" for t in self.tokens)


def proven_chain():
    rec = chain_record(REDIRECT, SSRF)
    rec.update(confirmed=True, proven=True, proof="chain_canary",
               plan={"steps": chain_steps(), "marker": MARKER})
    return rec


def use_chain_app(monkeypatch, **kw):
    built = []

    def factory(path, spec):
        built.append(Path(path))
        return ChainApp(**kw)
    monkeypatch.setattr(chain_mod, "Sandbox", factory)
    return built


def chain_nexus2(tmp_path, replies):
    replies = list(replies)

    def handler(req):
        return httpx.Response(200, json={"model": "fake-model",
                                         "choices": [{"message": {"content": replies.pop(0)}}]})
    return Nexus(Settings("k", "https://x.test/v1", "auto", 200, tmp_path),
                 log_path=tmp_path / "routing.jsonl", transport=httpx.MockTransport(handler))


def test_patch_chain_fixes_one_link_and_blocks_the_chain(tmp_path, chain_src, monkeypatch):
    built = use_chain_app(monkeypatch, chain_works=False)
    nx = chain_nexus2(tmp_path, [json.dumps(GOOD_FIX)])
    rec = patch_chain(proven_chain(), REDIRECT, SSRF, ChainApp(), nx, chain_src, ["server.js"], tmp_path / "work")
    assert rec["fixed"] is True and rec["exploit_blocked"] is True
    assert rec["outcome"] == "blocked_original_payload"  # no chain variants: never root_cause_verified
    assert rec["root_cause_verified"] is False
    assert "payload variants for the chain" in rec["not_tested"]
    assert "allow only relative" in rec["explanation"] and "+" in rec["diff"]
    assert built == [tmp_path / "work" / "patched"]
    assert REPLACE not in (chain_src / "server.js").read_text()  # original copy untouched


def test_patch_chain_requires_the_check_to_touch_both_routes(tmp_path, chain_src, monkeypatch):
    built = use_chain_app(monkeypatch, chain_works=False)
    one_route = {**GOOD_FIX, "check": {"steps": [CHECK["steps"][1]], "marker": CHECK["marker"]}}
    rec = patch_chain(proven_chain(), REDIRECT, SSRF, ChainApp(), chain_nexus2(tmp_path, [json.dumps(one_route)]),
                      chain_src, ["server.js"], tmp_path / "work", attempts=1)
    assert rec["fixed"] is False and built == []
    assert "both routes" in rec["attempts"][0]["problem"]


def test_patch_chain_not_fixed_when_the_chain_still_reaches_the_canary(tmp_path, chain_src, monkeypatch):
    use_chain_app(monkeypatch, chain_works=True)
    rec = patch_chain(proven_chain(), REDIRECT, SSRF, ChainApp(), chain_nexus2(tmp_path, [json.dumps(GOOD_FIX)]),
                      chain_src, ["server.js"], tmp_path / "work", attempts=1)
    assert rec["fixed"] is False and rec["exploit_blocked"] is False
    assert rec["outcome"] == "exploit_still_reproduces"


def test_patch_chain_not_fixed_when_normal_use_breaks(tmp_path, chain_src, monkeypatch):
    use_chain_app(monkeypatch, chain_works=False, works=False)
    rec = patch_chain(proven_chain(), REDIRECT, SSRF, ChainApp(), chain_nexus2(tmp_path, [json.dumps(GOOD_FIX)]),
                      chain_src, ["server.js"], tmp_path / "work", attempts=1)
    assert rec["fixed"] is False and rec["attempts"][0]["still_works"] is False
    assert rec["outcome"] == "functional_regression_failed"


def test_patch_chain_rejects_a_check_that_fails_on_the_original_app(tmp_path, chain_src, monkeypatch):
    built = use_chain_app(monkeypatch, chain_works=False)
    rec = patch_chain(proven_chain(), REDIRECT, SSRF, ChainApp(works=False), chain_nexus2(tmp_path, [json.dumps(GOOD_FIX)]),
                      chain_src, ["server.js"], tmp_path / "work", attempts=1)
    assert rec["fixed"] is False and built == []
    assert "original app" in rec["attempts"][0]["problem"]


def test_patch_chain_build_failure_is_classified(tmp_path, chain_src, monkeypatch):
    use_chain_app(monkeypatch, fail=SandboxError("image build failed"))
    rec = patch_chain(proven_chain(), REDIRECT, SSRF, ChainApp(), chain_nexus2(tmp_path, [json.dumps(GOOD_FIX)]),
                      chain_src, ["server.js"], tmp_path / "work", attempts=1)
    assert rec["fixed"] is False and rec["outcome"] == "patch_build_failed"


# the demo target -----------------------------------------------------------------------------
def test_mapper_finds_both_chain_flaws_in_the_demo_target():
    from proofpatch.ingest import collect_files
    from proofpatch.mapper import map_repo

    ing = collect_files(TARGET, 200)
    got = {(p.method, p.route, p.sink.kind, p.sink.tainted) for p in map_repo(ing.root, ing.files)}
    assert ("GET", "/go", "open_redirect", True) in got
    assert ("GET", "/preview", "ssrf", True) in got


# pipeline integration ------------------------------------------------------------------------
from proofpatch import pipeline  # noqa: E402
from proofpatch.ingest import IngestResult  # noqa: E402


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"name": "x", "dependencies": {"express": "^4.21.0"}}')
    shutil.copy(TARGET / "server.js", repo / "server.js")
    return repo


def triaged(kind, route, score=8, pid=None):
    return {"vuln_type": kind, "exploitable": True, "parsed": True, "score": score, "reason": "tainted",
            "path": {**path(kind, route, pid=pid), "lang": "js", "provable": True}}


def use_pipeline_fakes(monkeypatch, chain_confirmed=True, single_confirmed=False):
    calls = {"chain": [], "prove": [], "chain_patch": [], "patch": []}
    seen = {}

    class FakeSandbox:
        def __init__(self, src, spec, *a, **k):
            seen["spec"] = spec

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def running(self):
            return True

        def restart(self):
            pass

        def logs(self, tail=60):
            return ""

    def fake_prove_chain(red, ssrf, sb, nexus, root, files, **k):
        calls["chain"].append((red["path"]["id"], ssrf["path"]["id"]))
        rec = chain_record(red, ssrf)
        rec.update(confirmed=chain_confirmed, proven=chain_confirmed,
                   proof="chain_canary" if chain_confirmed else None)
        return rec

    def fake_patch_chain(chain, red, ssrf, original, nexus, src, files, work, **k):
        calls["chain_patch"].append(chain["id"])
        return {"chain_id": chain["id"], "fixed": True, "outcome": "blocked_original_payload",
                "root_cause_verified": False, "exploit_blocked": True, "attempts": [],
                "regression": {"normal_use_passed": True}, "diff_review": {"route_usable": True},
                "not_tested": ["payload variants for the chain"]}

    def fake_prove(f, sb, nexus, src, files, **k):
        calls["prove"].append(f["path"]["id"])
        return {"finding_id": f["path"]["id"], "confirmed": single_confirmed,
                "proof": "marker" if single_confirmed else None, "attempts": []}

    def fake_patch(f, proven, sb, nexus, src, files, work, **k):
        calls["patch"].append(f["path"]["id"])
        return {"fixed": True, "outcome": "root_cause_verified", "root_cause_verified": True}

    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "prove_chain", fake_prove_chain)
    monkeypatch.setattr(pipeline, "patch_chain", fake_patch_chain)
    monkeypatch.setattr(pipeline, "prove", fake_prove)
    monkeypatch.setattr(pipeline, "patch_and_reprove", fake_patch)
    return calls, seen


def test_run_exploits_proves_and_patches_a_chain_before_single_findings(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    calls, seen = use_pipeline_fakes(monkeypatch, chain_confirmed=True)
    events = []
    sql = triaged("sql", "/login", score=10, pid="SQL")
    out = pipeline.run_exploits([sql, triaged("open_redirect", "/go", pid="RED"),
                                 triaged("ssrf", "/preview", pid="SSRF")],
                                IngestResult(root=repo, files=["server.js", "package.json"], truncated=False),
                                object(), tmp_path / "run", top=1, patch=True,
                                emit=lambda e, **d: events.append((e, d)))
    assert out["chain"]["confirmed"] is True and out["chain"]["patch"]["fixed"] is True
    assert out["proven"] is None and out.get("patch") is None
    assert calls["chain"] == [("RED", "SSRF")]
    assert calls["prove"] == [] and calls["patch"] == []  # a proven chain outranks the SQLi
    assert calls["chain_patch"] == [out["chain"]["id"]]
    assert any(s.name == "canary" for s in seen["spec"].services)  # pair outside the top slice still gets the canary
    exploit_start = next(d for e, d in events if e == "step" and d.get("step") == "exploit"
                         and d.get("status") == "start")
    assert exploit_start["trying"][0] in {"RED", "SSRF"}
    assert any(e == "step" and d.get("step") == "patch" and d.get("status") == "done" and d.get("fixed")
               for e, d in events)


def test_run_exploits_falls_back_to_single_proofs_when_the_chain_is_not_proven(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    calls, _ = use_pipeline_fakes(monkeypatch, chain_confirmed=False, single_confirmed=True)
    out = pipeline.run_exploits([triaged("open_redirect", "/go", pid="RED"),
                                 triaged("ssrf", "/preview", pid="SSRF")],
                                IngestResult(root=repo, files=["server.js", "package.json"], truncated=False),
                                object(), tmp_path / "run", top=2, patch=True)
    assert out["chain"]["confirmed"] is False
    assert calls["prove"] == ["RED"]  # the existing flow runs after a failed chain
    assert out["proven"]["finding_id"] == "RED" and calls["patch"] == ["RED"]


def test_run_exploits_chains_a_link_triage_judged_harmless_alone(tmp_path, monkeypatch):
    """An SSRF pinned to this site is often judged unlikely by itself; that is what a chain is for."""
    repo = make_repo(tmp_path)
    calls, seen = use_pipeline_fakes(monkeypatch, chain_confirmed=True)
    weak = {**triaged("ssrf", "/preview", score=2, pid="SSRF"), "exploitable": False}
    out = pipeline.run_exploits([triaged("open_redirect", "/go", pid="RED"), weak],
                                IngestResult(root=repo, files=["server.js", "package.json"], truncated=False),
                                object(), tmp_path / "run", top=3, patch=True)
    assert calls["chain"] == [("RED", "SSRF")] and calls["prove"] == []
    assert out["chain"]["confirmed"] is True
    assert any(s.name == "canary" for s in seen["spec"].services)


def test_run_exploits_does_not_chain_two_links_judged_unlikely(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    calls, _ = use_pipeline_fakes(monkeypatch, single_confirmed=False)
    red, ssrf = ({**triaged(k, r, pid=i), "exploitable": False}
                 for k, r, i in (("open_redirect", "/go", "RED"), ("ssrf", "/preview", "SSRF")))
    pipeline.run_exploits([triaged("sql", "/login", pid="SQL"), red, ssrf],
                          IngestResult(root=repo, files=["server.js", "package.json"], truncated=False),
                          object(), tmp_path / "run", top=3)
    assert calls["chain"] == [] and calls["prove"] == ["SQL"]


def test_run_exploits_skips_the_chain_for_all_findings(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    calls, _ = use_pipeline_fakes(monkeypatch, chain_confirmed=True, single_confirmed=True)
    pipeline.run_exploits([triaged("open_redirect", "/go", pid="RED"), triaged("ssrf", "/preview", pid="SSRF")],
                          IngestResult(root=repo, files=["server.js", "package.json"], truncated=False),
                          object(), tmp_path / "run", top=2, patch=True, all_findings=True)
    assert calls["chain"] == [] and calls["prove"] == ["RED", "SSRF"]


def test_annotate_evidence_marks_both_chain_findings_proven_without_fix_verified():
    red, ssrf, other = triaged("open_redirect", "/go", pid="RED"), triaged("ssrf", "/preview", pid="SSRF"), \
        triaged("sql", "/login", pid="SQL")
    chain = chain_record(red, ssrf)
    chain.update(confirmed=True, proven=True, proof="chain_canary")
    result = {"findings": [red, ssrf, other]}
    pipeline._annotate_evidence(result, {"chain": chain, "proven": None, "tried": []})
    for f in (red, ssrf):
        p = f["path"]
        assert p["execution_status"] == "proven" and p["proof_binding"] == "chain"
        assert p["chain"] == chain["id"] and p["fix_status"] == "not_attempted"
        assert p["evidence_state"] == "proven" and f["evidence_state"] == "proven"
    assert other["path"]["execution_status"] == "not_attempted"


# report, CLI and run summary ----------------------------------------------------------------
from proofpatch.dataflow import SCHEMA_VERSION  # noqa: E402
from proofpatch.report import build_report  # noqa: E402

CHAIN_PATCH = {"chain_id": "chain:RED>SSRF", "fixed": True, "explanation": "allow only relative redirect targets",
               "diff": "--- a/server.js\n+++ b/server.js\n-res.redirect(req.query.url);\n+res.redirect(safe);\n",
               "outcome": "blocked_original_payload", "root_cause_verified": False, "exploit_blocked": True,
               "attempts": [{"n": 1, "explanation": "allow only relative redirect targets",
                             "check": {"steps": CHECK["steps"], "marker": CHECK["marker"]},
                             "exploit_after": [{"status": 400, "body": "bad request"}],
                             "check_after": [{"status": 302, "body": ""},
                                             {"status": 200, "body": '{"ok":true}', "marker_excerpt": '{"ok":true}'}],
                             "exploit_blocked": True, "still_works": True}],
               "regression": {"normal_use_passed": True}, "diff_review": {"route_usable": True},
               "not_tested": ["payload variants for the chain"]}


def chain_result(confirmed=True, patch=CHAIN_PATCH):
    red, ssrf, other = triaged("open_redirect", "/go", pid="RED"), triaged("ssrf", "/preview", pid="SSRF"), \
        triaged("sql", "/login", pid="SQL")
    chain = chain_record(red, ssrf)
    chain.update(confirmed=confirmed, proven=confirmed, proof="chain_canary" if confirmed else None,
                 plan={"steps": chain_steps(), "marker": MARKER},
                 explanation="preview fetches /go, which redirects to the canary",
                 evidence={"canary_logged": True, "redirect_status": None, "location": None,
                           "body_marker": True, "body_excerpt": f"preview: {MARKER}"} if confirmed else None,
                 patch=patch if confirmed else None)
    return {"source": "targets/vuln-chain", "files": 2, "candidates": 2, "triaged": 3, "run_dir": "/tmp/x",
            "schema_version": SCHEMA_VERSION, "ir": {}, "mode": "full",
            "findings": [red, ssrf, other],
            "exploit": {"sandbox": {"target": "chain", "base_url": "http://target:3000", "services": ["canary"]},
                        "proven": None, "tried": [], "chain": chain, "chains": [chain],
                        "patch": None}}


def test_report_markdown_and_agent_prompt_include_the_chain():
    r = build_report(chain_result(), None)
    md = r["markdown"]
    assert "## Attack chain:" in md and "Open redirect" in md and "CWE-601" in md and "CWE-918" in md
    assert "proven and fixed" in md and "```diff" in md and "canary" in md.lower()
    assert "proven (chain)" in md  # the two findings are not listed as "not yet proven"
    assert r["agent_prompt"] and "attack chain" in r["agent_prompt"].lower()
    assert "`GET /go`" in r["agent_prompt"] and "`GET /preview`" in r["agent_prompt"]
    assert "```diff" in r["agent_prompt"]


def test_report_says_when_a_chain_was_attempted_but_not_proven():
    r = build_report(chain_result(confirmed=False), None)
    assert "was attempted and not proven" in r["markdown"]
    assert "## Attack chain:" not in r["markdown"] and r["agent_prompt"] is None


def test_cli_renders_the_chain_and_its_fix():
    from proofpatch.cli import render_exploit
    lines = render_exploit(chain_result()["exploit"])
    text = "\n".join(lines)
    assert "Attack chain: Open redirect → Server-side request forgery (SSRF): PROVEN (chain_canary)" in text
    assert "Patch: FIXED" in text and "same exploit blocked" in text


def test_summarize_reports_the_chain():
    from proofpatch.server import summarize
    s = summarize(chain_result())
    assert s["chain"] == {"title": "Open redirect → Server-side request forgery (SSRF)",
                          "proven": True, "fixed": True, "outcome": "blocked_original_payload"}
    assert s["fixed"] is True and s["outcome"] == "blocked_original_payload"


# final review fixes --------------------------------------------------------------------------
def test_check_chain_plan_rejects_two_independent_single_flaw_requests():
    steps = [{"method": "GET", "path": f"/go?url={CANARY}", "headers": {}, "body": None, "form": False},
             {"method": "GET", "path": f"/preview?url={CANARY}", "headers": {}, "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert problem and "/preview" in problem  # the SSRF route was sent the canary directly


def test_check_chain_plan_rejects_a_decoy_route_in_the_query():
    steps = [{"method": "GET", "path": f"/preview?url={CANARY}&note=/go", "headers": {}, "body": None,
              "form": False}]
    assert check_chain_plan(steps, REDIRECT, SSRF, TOKEN)


def test_check_chain_plan_rejects_scheme_relative_and_backslash_hosts():
    for extra in ("//evil.com/x", "\\\\evil.com/x", "http:\\\\evil.com/x", "http:/evil.com/x"):
        url = CANARY + "&next=" + extra
        steps = [{"method": "GET", "path": f"/preview?url={quote('/go?url=' + url, safe='')}",
                  "headers": {}, "body": None, "form": False}]
        problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
        assert "another destination" in problem, extra


def test_check_chain_plan_rejects_the_canary_answer_in_the_plan():
    url = CANARY + "&x=" + MARKER
    steps = [{"method": "GET", "path": f"/preview?url={quote('/go?url=' + url, safe='')}",
              "headers": {}, "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert "answer" in problem


def test_prove_chain_uses_a_fresh_token_per_attempt(tmp_path):
    sb = ChainSandbox(canary=False)
    seen = []

    def reply(prompt):
        seen.append(CANARY_RE.search(prompt).group(0))
        return canary_plan(prompt)
    prove_chain(REDIRECT, SSRF, sb, chain_nexus(tmp_path, [reply, reply]), TARGET, ["server.js"], attempts=2)
    assert len(seen) == 2 and seen[0] != seen[1]


class HiddenChainApp(ChainApp):
    """The canary is reached but the response hides it (e.g. a 400 after following the redirect)."""

    def fire(self, steps):
        out = super().fire(steps)
        return [{**r, "body": "preview: ok"} for r in out]


class BrokenRedirectApp(ChainApp):
    """The redirect route breaks for normal use after the patch."""

    def fire(self, steps):
        return [{"status": 500, "body": "boom"} if s["path"].startswith("/go") else r
                for s, r in zip(steps, super().fire(steps))]


def test_patch_chain_not_fixed_when_the_canary_was_reached_even_if_hidden(tmp_path, chain_src, monkeypatch):
    monkeypatch.setattr(chain_mod, "Sandbox", lambda path, spec: HiddenChainApp(chain_works=True))
    rec = patch_chain(proven_chain(), REDIRECT, SSRF, ChainApp(), chain_nexus2(tmp_path, [json.dumps(GOOD_FIX)]),
                      chain_src, ["server.js"], tmp_path / "work", attempts=1)
    assert rec["fixed"] is False and rec["exploit_blocked"] is False
    assert rec["outcome"] == "exploit_still_reproduces"


def test_patch_chain_not_fixed_when_a_route_breaks_for_normal_use(tmp_path, chain_src, monkeypatch):
    monkeypatch.setattr(chain_mod, "Sandbox", lambda path, spec: BrokenRedirectApp(chain_works=False))
    rec = patch_chain(proven_chain(), REDIRECT, SSRF, ChainApp(), chain_nexus2(tmp_path, [json.dumps(GOOD_FIX)]),
                      chain_src, ["server.js"], tmp_path / "work", attempts=1)
    assert rec["fixed"] is False and rec["attempts"][0]["still_works"] is False
    assert rec["outcome"] == "functional_regression_failed"


def test_cli_renders_single_proof_after_an_unproven_chain():
    from proofpatch.cli import render_exploit
    res = chain_result(confirmed=False)
    plan = {"steps": [{"method": "POST", "path": "/login", "body": None}], "marker": "m", "explanation": "x"}
    att = [{"n": 1, "plan": plan, "responses": [{"status": 200, "body": "m"}], "marker_found_in_steps": [1]}]
    res["exploit"]["proven"] = {"finding_id": "SQL", "proof": "marker", "plan": plan, "attempts": att}
    res["exploit"]["tried"] = [{"finding_id": "SQL", "confirmed": True, "proof": "marker", "plan": plan,
                                "attempts": att}]
    text = "\n".join(render_exploit(res["exploit"]))
    assert "Attack chain:" in text and "SQL: PROVEN (marker)" in text


def test_report_proven_chain_has_no_contradictory_lines():
    md = build_report(chain_result(), None)["markdown"]
    assert "No finding was proven in the sandbox." not in md
    assert "was attempted and not proven" not in md


def test_report_surfaces_an_unproven_chain_without_a_plan():
    res = chain_result(confirmed=False)
    res["exploit"]["chain"]["plan"] = None
    r = build_report(res, None)
    assert "An attack chain of" in r["markdown"] and "was attempted and not proven" in r["markdown"]
    from proofpatch.server import summarize
    assert summarize(res)["chain"]["proven"] is False


def test_run_exploits_continues_single_proofs_after_a_chain_model_error(tmp_path, monkeypatch):
    from proofpatch.nexus import NexusError
    repo = make_repo(tmp_path)
    calls, _ = use_pipeline_fakes(monkeypatch, single_confirmed=True)

    def boom(*a, **k):
        raise NexusError("chain: HTTP 500")
    monkeypatch.setattr(pipeline, "prove_chain", boom)
    out = pipeline.run_exploits([triaged("open_redirect", "/go", pid="RED"), triaged("ssrf", "/preview", pid="SSRF")],
                                IngestResult(root=repo, files=["server.js", "package.json"], truncated=False),
                                object(), tmp_path / "run", top=2, patch=True)
    assert calls["prove"] == ["RED"]
    assert out["proven"]["finding_id"] == "RED"
    assert out["chain"]["failure_kind"] == "model"


# CodeRabbit review fixes ----------------------------------------------------------------------
def test_check_chain_plan_rejects_userinfo_hosts():
    for extra in ("http://target&@evil.example/x", "http://target@evil.example/x",
                  "//target&@evil.example/x", "\\\\target&@evil.example/x"):
        url = CANARY + "&next=" + extra
        steps = [{"method": "GET", "path": f"/preview?url={quote('/go?url=' + url, safe='')}",
                  "headers": {}, "body": None, "form": False}]
        problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
        assert "another destination" in problem, extra


def test_check_chain_plan_nested_redirect_must_be_in_the_path_not_a_header():
    steps = [{"method": "GET", "path": f"/preview?url={CANARY}",
              "headers": {"x-note": f"/go?url={CANARY}"}, "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert "/preview" in problem and "directly" in problem


def test_annotate_evidence_marks_a_strong_candidate_chain_finding_proven_in_result_and_ir():
    from proofpatch.ir import build_ir

    strong = path("open_redirect", "/go", pid="RED")
    strong.update({"discovery_confidence": "high", "flow_confidence": "high", "sink_confidence": "high"})
    strong["sink"].update({"tainted": True, "taint_certainty": "tainted"})
    red = {"vuln_type": "open_redirect", "exploitable": True, "parsed": True, "score": 8, "reason": "tainted",
           "path": strong}
    assert pipeline.finding_state(strong, None) == "strong_candidate"  # the early-return path
    ssrf = triaged("ssrf", "/preview", pid="SSRF")
    chain = chain_record(red, ssrf)
    chain.update(confirmed=True, proven=True, proof="chain_canary")
    exploit = {"chain": chain, "proven": None, "tried": []}
    result = {"findings": [red, ssrf]}
    pipeline._annotate_evidence(result, exploit)
    assert strong["evidence_state"] == "proven" and strong["execution_status"] == "proven"
    ir = build_ir([strong, ssrf["path"]], source_label="t", files=2, truncated=False, stack=None,
                  findings=result["findings"], exploit=exploit, metrics=None)
    cand = next(c for c in ir["finding_candidates"] if c["route_id"] == next(
        r["route_id"] for r in ir["routes"] if r["path"] == "/go"))
    assert cand["evidence_state"] == "proven"
    assert cand["execution_status"] == "proven" and cand["fix_status"] == "not_attempted"
    assert cand["verification"]["root_cause_verified"] is False


# second CodeRabbit round ----------------------------------------------------------------------
def test_check_chain_plan_rejects_a_loopback_url_after_the_canary():
    from proofpatch.families import other_destination
    assert other_destination(f"http://target:3000&url=http://127.0.0.1:3000/health", {"canary", "target"})
    inner = "/go?url=" + CANARY + "&url=http://127.0.0.1:3000/health"
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {}, "body": None,
              "form": False}]
    assert "another destination" in check_chain_plan(steps, REDIRECT, SSRF, TOKEN)


def test_check_chain_plan_accepts_a_nested_redirect_in_the_request_body():
    steps = [{"method": "POST", "path": "/preview", "headers": {}, "body": {"url": f"/go?url={CANARY}"},
              "form": False}]
    assert check_chain_plan(steps, REDIRECT, SSRF, TOKEN) == ""


def test_check_chain_plan_rejects_a_direct_canary_with_a_nested_decoy_parameter():
    steps = [{"method": "GET", "path": f"/preview?url={CANARY}&note=/go?url={CANARY}", "headers": {},
              "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert "directly" in problem


# third CodeRabbit round ----------------------------------------------------------------------
def test_check_chain_plan_accepts_an_encoded_nested_redirect_with_inner_parameters():
    inner = "/go?unused=1&url=" + CANARY
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {},
              "body": None, "form": False}]
    assert check_chain_plan(steps, REDIRECT, SSRF, TOKEN) == ""


def test_check_chain_plan_accepts_a_nested_redirect_behind_a_target_origin():
    inner = f"http://target:3000/go?url={CANARY}"
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {},
              "body": None, "form": False}]
    assert check_chain_plan(steps, REDIRECT, SSRF, TOKEN) == ""


def test_check_chain_plan_rejects_a_nested_redirect_behind_an_evil_origin():
    inner = f"http://target@evil.example/go?url={CANARY}"
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {},
              "body": None, "form": False}]
    assert "another destination" in check_chain_plan(steps, REDIRECT, SSRF, TOKEN)


# fourth CodeRabbit round ----------------------------------------------------------------------
def test_check_chain_plan_rejects_a_canary_origin_before_the_redirect_route():
    inner = f"http://canary:8080/go?url={CANARY}"
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {},
              "body": None, "form": False}]
    problem = check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    assert "directly" in problem  # fetching /go on the canary host is not the redirect route


def test_check_chain_plan_rejects_a_quoted_userinfo_authority():
    inner = f"http://target'@evil.example/go?url={CANARY}"
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {},
              "body": None, "form": False}]
    assert "another destination" in check_chain_plan(steps, REDIRECT, SSRF, TOKEN)


# fifth CodeRabbit round -----------------------------------------------------------------------
def test_check_chain_plan_rejects_userinfo_separated_from_a_quote():
    from proofpatch.families import other_destination
    assert other_destination("http://canary'x@evil.example/", {"canary", "target"})
    inner = f"/go?url={CANARY}&next=http://canary'x@evil.example/"
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {},
              "body": None, "form": False}]
    assert "another destination" in check_chain_plan(steps, REDIRECT, SSRF, TOKEN)


# sixth CodeRabbit round -----------------------------------------------------------------------
def test_check_chain_plan_rejects_scheme_relative_userinfo_with_quotes():
    from proofpatch.families import other_destination
    assert other_destination("//canary'x@evil.example/", {"canary", "target"})
    inner = f"/go?url={CANARY}&next=//canary'x@evil.example/"
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {},
              "body": None, "form": False}]
    assert "another destination" in check_chain_plan(steps, REDIRECT, SSRF, TOKEN)


def test_plan_validators_reject_json_escaped_quotes_in_userinfo():
    from proofpatch.families import check_plan
    inner = f'/go?url={CANARY}&next=http://canary"x@evil.example/'
    steps = [{"method": "GET", "path": f"/preview?url={quote(inner, safe='')}", "headers": {},
              "body": None, "form": False}]
    assert "another destination" in check_chain_plan(steps, REDIRECT, SSRF, TOKEN)
    ssrf_steps = [{"method": "GET", "path": f'/preview?url={CANARY}&next=http://canary"x@evil.example/',
                   "headers": {}, "body": None, "form": False}]
    assert "another destination" in check_plan("ssrf", ssrf_steps, TOKEN)
