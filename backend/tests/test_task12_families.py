"""Task 12: new vulnerability families (SSRF, open redirect, XSS, SSTI, unsafe deserialization,
prototype pollution) — CWE/ASVS tags and explanations, harness-owned proof oracles that never need
outbound network, plan rules enforced before anything is fired, and patch-verification variants."""
import json
import shutil

import pytest

from proofpatch import exploit as exploit_mod
from proofpatch import families
from proofpatch import patch as patch_mod
from proofpatch.exploit import STRICT_NONCE_KINDS, parse_plan, prove
from proofpatch.families import (
    CANARY_HOST,
    REDIRECT_HOST,
    attack_value,
    check_plan,
    family_hits,
    harness_marker,
    harness_variants,
)
from proofpatch.patch import patch_and_reprove
from proofpatch.sandbox import CANARY, HARDEN, PROBE_IMG, TargetSpec
from proofpatch.standards import tags_for
from proofpatch.verification import VARIANTS, payload_variants
from test_exploit import scripted_nexus

TOKEN = "ppdeadbeef0001"
NEW_KINDS = ("ssrf", "open_redirect", "xss", "ssti", "deserialization", "prototype_pollution")
TARGET = __import__("pathlib").Path(__file__).resolve().parents[2] / "targets" / "vuln-express"


def finding(kind, method="GET", route="/x", call="c"):
    return {"vuln_type": kind, "reason": kind,
            "path": {"id": f"{method} {route}:a.js:3:0", "file": "server.js", "route": route, "method": method,
                     "handler_line": 1, "sources": [{"expr": "req.query.url", "line": 2}], "via": "",
                     "sink": {"kind": kind, "call": call, "line": 3, "dynamic": True, "file": ""},
                     "lines": [3]}}


class Box:
    """Scripted sandbox: `respond(step) -> response dict`; optional canary log."""
    spec = TargetSpec(label="t", port=3000)

    def __init__(self, respond, canary=""):
        self.respond, self.canary, self.fired = respond, canary, []

    def fire(self, steps):
        self.fired.append(steps)
        return [{"method": s["method"], "path": s["path"], **self.respond(s)} for s in steps]

    def canary_log(self):
        return self.canary

    def running(self): return True
    def restart(self): pass
    def logs(self, tail=60): return ""
    def fresh(self): return self
    def __enter__(self): return self
    def __exit__(self, *a): pass


def plan_json(steps, marker="anything"):
    return json.dumps({"steps": steps, "marker": marker, "explanation": "x"})


NO = json.dumps({"confirmed": False, "reason": "no proof"})


# ---------- standards ----------

@pytest.mark.parametrize("kind", NEW_KINDS)
def test_every_new_family_has_cwe_asvs_and_an_explanation(kind):
    t = tags_for(kind)
    assert t["cwe"]["id"].startswith("CWE-") and t["asvs"]["id"].startswith("v5.0.0-")
    assert len(t["explanation"]) > 40


def test_cwe_ids_are_the_standard_ones():
    want = {"ssrf": "CWE-918", "open_redirect": "CWE-601", "xss": "CWE-79", "ssti": "CWE-1336",
            "deserialization": "CWE-502", "prototype_pollution": "CWE-1321"}
    assert {k: tags_for(k)["cwe"]["id"] for k in want} == want


# ---------- oracles ----------

def test_open_redirect_needs_a_3xx_location_not_an_echo():
    m = harness_marker("open_redirect", TOKEN)
    echo = [{"status": 200, "body": f"you asked for https://{REDIRECT_HOST}/{TOKEN}"}]
    local = [{"status": 302, "location": "/dashboard", "body": f"https://{REDIRECT_HOST}/{TOKEN}"}]
    off = [{"status": 302, "location": f"https://{REDIRECT_HOST}/{TOKEN}", "body": ""}]
    assert family_hits("open_redirect", echo, m) == []
    assert family_hits("open_redirect", local, m) == []
    assert family_hits("open_redirect", off, m) == [0]


def test_xss_needs_the_raw_tag_in_an_html_response():
    m = harness_marker("xss", TOKEN)
    tag = attack_value("xss", TOKEN)
    escaped = [{"status": 200, "content_type": "text/html", "body": "&lt;b data-pp='x'&gt;"}]
    as_json = [{"status": 200, "content_type": "application/json", "body": json.dumps({"q": tag})}]
    raw = [{"status": 200, "content_type": "text/html; charset=utf-8", "body": f"<h1>{tag}</h1>"}]
    assert family_hits("xss", escaped, m) == []
    assert family_hits("xss", as_json, m) == []
    assert family_hits("xss", raw, m) == [0]


def test_ssrf_reflected_or_blind_via_the_canary_log():
    m = harness_marker("ssrf", TOKEN)
    reflected = [{"status": 200, "body": f"price: pp-canary-{TOKEN}"}]
    nothing = [{"status": 200, "body": "ok"}]
    assert family_hits("ssrf", reflected, m) == [0]
    assert family_hits("ssrf", nothing, m) == []
    assert family_hits("ssrf", nothing, m, canary_log=f"CANARY GET /{TOKEN}") == [0]
    assert family_hits("ssrf", nothing, m, canary_log="CANARY GET /other") == []


# ---------- plan rules (enforced before firing) ----------

def test_ssrf_plan_may_only_target_the_canary():
    v = attack_value("ssrf", TOKEN)
    ok = [{"method": "GET", "path": f"/f?url={v}", "headers": {}, "body": None, "form": False}]
    metadata = [{"method": "GET", "path": "/f?url=http://169.254.169.254/latest/meta-data", "headers": {},
                 "body": None, "form": False}]
    mixed = [ok[0], {"method": "POST", "path": "/f", "headers": {}, "body": {"url": "http://example.com/"},
                     "form": False}]
    assert check_plan("ssrf", ok, TOKEN) == ""
    assert "exactly" in check_plan("ssrf", metadata, TOKEN)
    assert "another destination" in check_plan("ssrf", mixed, TOKEN)


def test_url_encoded_proof_values_are_accepted():
    from urllib.parse import quote
    v = attack_value("open_redirect", TOKEN)
    steps = [{"method": "GET", "path": "/r?next=" + quote(v, safe=""), "headers": {}, "body": None, "form": False}]
    assert check_plan("open_redirect", steps, TOKEN) == ""


def test_harness_marker_skips_the_echo_rule():
    v = attack_value("xss", TOKEN)
    steps = [{"method": "GET", "path": "/x", "body": {"q": v}}]
    plan, problem = parse_plan(plan_json(steps, marker=v))
    assert plan is None and "appears in the request" in problem
    plan, problem = parse_plan(plan_json(steps, marker="ignored"), harness_marker=v)
    assert problem == "" and plan["marker"] == v


# ---------- prove() with harness oracles ----------

def test_prove_rejects_a_non_canary_ssrf_plan_unfired_then_proves_blind_ssrf(tmp_path, monkeypatch):
    monkeypatch.setattr(families, "new_token", lambda: TOKEN)
    bad = [{"method": "GET", "path": "/f?url=http://169.254.169.254/", "headers": {}, "body": None, "form": False}]
    good = [{"method": "GET", "path": f"/f?url={attack_value('ssrf', TOKEN)}", "headers": {}, "body": None,
             "form": False}]
    nx = scripted_nexus(tmp_path, [plan_json(bad), plan_json(good)])
    box = Box(lambda s: {"status": 200, "body": "ok"}, canary=f"CANARY GET /{TOKEN}")
    rec = prove(finding("ssrf"), box, nx, TARGET, ["server.js"])
    assert rec["confirmed"] and rec["proof"] == "marker" and rec["proof_binding"] == "canary"
    assert len(box.fired) == 1 and "169.254" not in json.dumps(box.fired)  # the bad plan never ran
    assert "proof rule" in rec["attempts"][0]["problem"]
    assert rec["plan"]["harness"] == {"kind": "ssrf", "token": TOKEN}


def test_prove_open_redirect_by_location_header(tmp_path, monkeypatch):
    monkeypatch.setattr(families, "new_token", lambda: TOKEN)
    v = attack_value("open_redirect", TOKEN)
    steps = [{"method": "GET", "path": f"/learn?url={v}", "headers": {}, "body": None, "form": False}]
    nx = scripted_nexus(tmp_path, [plan_json(steps)])
    box = Box(lambda s: {"status": 302, "location": v, "body": f"Redirecting to {v}"})
    rec = prove(finding("open_redirect", route="/learn"), box, nx, TARGET, ["server.js"])
    assert rec["confirmed"] and rec["proof_binding"] == "redirect_location"


def test_prove_xss_rejects_an_escaped_reflection(tmp_path, monkeypatch):
    monkeypatch.setattr(families, "new_token", lambda: TOKEN)
    v = attack_value("xss", TOKEN)
    steps = [{"method": "GET", "path": "/x", "headers": {}, "body": {"q": v}, "form": False}]
    nx = scripted_nexus(tmp_path, [plan_json(steps), NO])
    import html
    box = Box(lambda s: {"status": 200, "content_type": "text/html", "body": html.escape(v)})
    rec = prove(finding("xss"), box, nx, TARGET, ["server.js"], attempts=1)
    assert not rec["confirmed"] and rec["failure_kind"] == "exploit_not_proven"


@pytest.mark.parametrize("kind", ["ssti", "deserialization"])
def test_ssti_and_deserialization_require_the_nonce(kind, tmp_path, monkeypatch):
    assert kind in STRICT_NONCE_KINDS
    monkeypatch.setattr(exploit_mod, "nonce_challenge", lambda: {"a": 123, "b": 456, "result": "56088"})
    legacy = [{"method": "GET", "path": "/t", "headers": {}, "body": {"tpl": "{{7*191}}"}, "form": False}]
    bound = [{"method": "GET", "path": "/t", "headers": {}, "body": {"tpl": "{{123*456}}"}, "form": False}]
    nx = scripted_nexus(tmp_path, [plan_json(legacy, "1337"), plan_json(bound, "56088")])
    # the app computes the value only when the expression is sent (the fresh baseline gets 'x')
    box = Box(lambda s: {"status": 200, "body": "56088" if "123*456" in json.dumps(s) else "hello"})
    rec = prove(finding(kind), box, nx, TARGET, ["server.js"])
    assert rec["confirmed"] and rec["proof_binding"] == "nonce"
    assert "nonce" in rec["attempts"][0]["problem"]  # the legacy 7*191 plan was rejected unfired
    assert all("7*191" not in json.dumps(f) for f in box.fired)


def test_prompt_explains_the_family_rule_and_the_nonce_howto():
    spec = TargetSpec(label="t", port=3000)
    p = exploit_mod._prompt(finding("ssrf"), spec, "", harness_token=TOKEN)
    assert f"http://{CANARY_HOST}:8080/{TOKEN}" in p and "rejected unfired" in p
    nonce = {"a": 11, "b": 13, "result": "143"}
    p2 = exploit_mod._prompt(finding("ssti"), spec, "", nonce=nonce)
    assert "{{11*13}}" in p2 and "MUST contain the nonce" in p2


# ---------- patch verification variants ----------

@pytest.mark.parametrize("kind", ["ssrf", "open_redirect", "xss"])
def test_harness_variants_swap_the_proof_value(kind):
    v = attack_value(kind, TOKEN)
    plan = {"steps": [{"method": "GET", "path": "/x", "headers": {}, "body": {"u": v}, "form": False}],
            "marker": harness_marker(kind, TOKEN), "harness": {"kind": kind, "token": TOKEN}}
    vs = payload_variants(plan, kind, [1])
    assert len(vs) == 5 and all(x["steps"][0]["body"]["u"] != v for x in vs)
    if kind == "ssrf":  # distinct canary tokens so the canary log tells variants apart
        assert len({x["marker"] for x in vs}) == 5
        assert all(CANARY_HOST in x["steps"][0]["body"]["u"].lower() for x in vs)
    if kind == "open_redirect":
        assert all(REDIRECT_HOST in x["steps"][0]["body"]["u"].lower() for x in vs)


def test_harness_variants_need_the_token():
    assert harness_variants({"steps": [], "marker": "m"}, "ssrf") == []


def test_ssti_has_expression_variants_and_deser_proto_have_none():
    assert len(VARIANTS["ssti"]) == 5
    plan = {"steps": [{"method": "GET", "path": "/t", "headers": {}, "body": {"tpl": "{{123*456}}"}, "form": False}],
            "marker": "56088"}
    assert len(payload_variants(plan, "ssti", [1])) == 5
    assert payload_variants(plan, "deserialization", [1]) == []
    assert payload_variants(plan, "prototype_pollution", [1]) == []


def test_patch_verification_uses_the_redirect_oracle(tmp_path, monkeypatch):
    """A patch that keeps echoing the URL in a body but no longer redirects off-site blocks the
    exploit and every variant (the marker-in-body check would have said it still works)."""
    src = tmp_path / "src"
    shutil.copytree(TARGET, src, ignore=shutil.ignore_patterns("node_modules"))
    v = attack_value("open_redirect", TOKEN)
    plan = {"steps": [{"method": "GET", "path": "/learn", "headers": {}, "body": {"url": v}, "form": False}],
            "marker": harness_marker("open_redirect", TOKEN), "explanation": "x",
            "harness": {"kind": "open_redirect", "token": TOKEN}}
    f = finding("open_redirect", route="/learn")
    proven = {"finding_id": f["path"]["id"], "plan": plan}
    vuln = "const rows = db.prepare(sql).all();"
    # normal use of the affected route: a local redirect still works after the patch
    fix = {"edits": [{"file": "server.js", "find": vuln, "replace": vuln + " // fixed"}],
           "explanation": "allow only local redirects",
           "check": {"steps": [{"method": "GET", "path": "/learn", "body": {"url": "/dashboard"}}],
                     "marker": "Redirecting to /dashboard"}}

    def redirect_to(s):  # the vulnerable app redirects wherever it is told
        url = (s.get("body") or {}).get("url", "/")
        return {"status": 302, "location": url, "body": f"Redirecting to {url}"}

    def patched(s):  # local paths only; off-site targets refused (the input is still echoed)
        url = (s.get("body") or {}).get("url", "/")
        if url.startswith("/") and not url.startswith(("//", "/\\")):
            return redirect_to(s)
        return {"status": 400, "body": f"refusing {json.dumps(s.get('body'))}"}
    monkeypatch.setattr(patch_mod, "Sandbox", lambda *a, **k: Box(patched))
    nx = scripted_nexus(tmp_path, [json.dumps(fix)])
    original = Box(redirect_to)
    rec = patch_and_reprove(f, proven, original, nx, src, ["server.js"], tmp_path / "work")
    att = rec["attempts"][-1]
    assert att["exploit_blocked"] and rec["payload_variants_blocked"] and rec["fixed"]
    assert len(rec["payload_variants"]) == 5 and rec["outcome"] == "root_cause_verified"


# ---------- sandbox canary ----------

def test_canary_service_is_hardened_and_uses_the_probe_image():
    assert CANARY.image == PROBE_IMG and CANARY.alias == CANARY_HOST
    for flag in HARDEN:
        assert flag in CANARY.args
    assert "--read-only" in CANARY.args and "1000:1000" in CANARY.args
    assert CANARY.cmd[:2] == ["node", "-e"] and "8080" in CANARY.cmd[2]
    assert "--network" not in CANARY.args  # joins the sandbox's --internal network only


def test_pipeline_adds_the_canary_only_for_ssrf_targets(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult
    seen = {}

    class FakeSB:
        def __init__(self, src, spec, *a, **k):
            seen["services"] = [s.name for s in spec.services]
        def __enter__(self): return self
        def __exit__(self, *a): pass

    monkeypatch.setattr(pipeline, "Sandbox", FakeSB)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: {"finding_id": f["path"]["id"], "confirmed": False,
                                                                "proof": None, "attempts": []})
    (tmp_path / "package.json").write_text('{"name": "x"}')
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    ranked = [{**finding("ssrf"), "exploitable": True, "parsed": True, "score": 9}]
    pipeline.run_exploits(ranked, ing, object(), tmp_path / "run", top=1)
    assert "canary" in seen["services"]
    ranked = [{**finding("xss"), "exploitable": True, "parsed": True, "score": 9}]
    pipeline.run_exploits(ranked, ing, object(), tmp_path / "run2", top=1)
    assert "canary" not in seen["services"]
