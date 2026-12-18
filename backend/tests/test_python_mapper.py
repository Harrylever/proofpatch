"""Python (FastAPI, Flask): routes, request input and risky calls map into the same paths as JS."""
from pathlib import Path

from proofpatch.ingest import collect_files
from proofpatch.mapper import map_repo

REPO = Path(__file__).parent / "route_repo"


def mapped(case):
    ing = collect_files(REPO / case, 200)
    return map_repo(ing.root, ing.files)


def found(paths):
    return {(p.method, p.route, p.sink.kind, p.sink.tainted) for p in paths}


def test_python_files_are_ingested():
    ing = collect_files(REPO / "py_fastapi", 200)
    assert "app/main.py" in ing.files and "app/routers/items.py" in ing.files


def test_fastapi_routes_inputs_and_risky_calls():
    got = found(mapped("py_fastapi"))
    assert ("GET", "/users/{user_id}", "sql", True) in got          # f-string SQL from a path param
    assert ("POST", "/ping", "shell", True) in got                  # shell=True with request input
    assert ("GET", "/files", "path", True) in got                   # FileResponse with a query param
    assert ("POST", "/api/items/calc", "eval", True) in got          # router prefix + include_router prefix
    assert not any(r == "/safe/{user_id}" for _, r, _, _ in got)    # parameterised query: no path
    assert not any(r == "/health" for _, r, _, _ in got)


def test_fastapi_typed_int_param_is_safe():
    # FastAPI coerces int, like NestJS's ParseIntPipe: the route has no user input, so no path
    assert not any(p.route == "/numeric/{user_id}" for p in mapped("py_fastapi"))


def test_one_hop_into_an_imported_module_function():
    p = next(p for p in mapped("py_fastapi") if p.route == "/api/items/search")
    assert p.sink.kind == "sql" and p.sink.tainted and p.via == "crud.find_items"
    assert p.sink.file == "app/crud.py"
    assert "term" in p.sink.trace


def test_flask_routes_blueprint_prefix_and_request_args():
    got = found(mapped("py_flask"))
    assert ("GET", "/lookup", "shell", True) in got and ("POST", "/lookup", "shell", True) in got
    assert ("GET", "/v1/admin/download/<path:name>", "path", True) in got   # register_blueprint prefix wins
    assert not any(p.route == "/v1/admin/report/<int:report_id>" for p in mapped("py_flask"))  # <int:> coerced


def test_python_findings_carry_their_language():
    assert {p.lang for p in mapped("py_fastapi")} == {"python"}


def test_python_only_repo_runs_in_the_python_sandbox(tmp_path, monkeypatch):
    import json as _json

    from proofpatch import pipeline
    from proofpatch.config import Settings

    seen = {}

    class FakeSandbox:
        def __init__(self, src, spec, *a, **k):
            seen["lang"] = spec.lang

        def __enter__(self): return self

        def __exit__(self, *a): ...

    class FakeNexus:
        on_call = None

        def chat(self, step, *a, **k):
            if step.startswith("triage"):
                return '{"exploitable": true, "vuln_type": "SQL injection", "score": 9, "reason": "f-string SQL"}'
            if step.startswith("exploit"):
                return _json.dumps({"steps": [{"method": "GET", "path": "/users/x' OR '1'='1"}],
                                    "marker": "admin-row", "explanation": "or-true"})
            return "{}"

    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: {
        "finding_id": f["path"]["id"], "confirmed": False, "proof": None, "attempts": []})
    settings = Settings("k", "https://x.test/v1", "auto", 200, tmp_path)
    res = pipeline.audit(str(REPO / "py_fastapi"), settings, mode="full", exploit=True, patch=True,
                         nexus=FakeNexus(), run_dir=tmp_path / "run")
    assert res["exploit"]["mode"] == "full" and seen["lang"] == "python"


def test_prefix_from_a_settings_constant_resolves():
    from proofpatch.pymapper import map_python
    files = {
        "app/core/config.py": b'class Settings:\n    API_V1_STR: str = "/api/v1"\n\nsettings = Settings()\n',
        "app/main.py": b"from fastapi import FastAPI\nfrom app.core.config import settings\nfrom app import routes\n"
                       b"app = FastAPI()\napp.include_router(routes.router, prefix=settings.API_V1_STR)\n",
        "app/routes.py": b"import os\nfrom fastapi import APIRouter\nrouter = APIRouter(prefix='/tools')\n\n"
                         b"@router.get('/run')\ndef run(cmd: str):\n    os.system(cmd)\n",
    }
    assert [p.route for p in map_python(files)] == ["/api/v1/tools/run"]


# --- CodeRabbit round on PR #19 ----------------------------------------------------------------

def test_mixed_repo_sends_only_js_findings_to_the_sandbox(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult

    def finding(fid, lang):
        return {"path": {"id": fid, "lang": lang, "method": "GET", "route": "/x", "file": "x",
                         "sink": {"kind": "sql", "call": "c", "line": 1, "file": "x"}},
                "exploitable": True, "parsed": True, "score": 9, "vuln_type": "sql"}

    class FakeSandbox:
        def __init__(self, *a, **k): ...
        def __enter__(self): return self
        def __exit__(self, *a): ...

    tried = []
    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: tried.append(f["path"]["id"]) or {
        "finding_id": f["path"]["id"], "confirmed": False, "proof": None, "attempts": []})
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    pipeline.run_exploits([finding("PY", "python"), finding("JS", "js")], ing, object(), tmp_path / "r", top=1)
    assert tried == ["JS"]  # the Python lead is not counted against top and never reaches the Node sandbox


def test_mixed_repo_with_only_python_leads_never_fires_them_at_the_js_sandbox(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult

    def finding(fid, lang, exploitable):
        return {"path": {"id": fid, "lang": lang, "method": "GET", "route": "/x", "file": "x",
                         "sink": {"kind": "sql", "call": "c", "line": 1, "file": "x"}},
                "exploitable": exploitable, "parsed": True, "score": 9, "vuln_type": "sql"}

    class FakeSandbox:
        def __init__(self, *a, **k): ...
        def __enter__(self): return self
        def __exit__(self, *a): ...

    tried = []
    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: tried.append(f["path"]["id"]) or {})
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    out = pipeline.run_exploits([finding("JS", "js", False), finding("PY", "python", True)], ing, object(),
                                tmp_path / "r", top=1)
    assert tried == [] and "Python findings" in out["error"]


def test_python_only_report_says_found_not_yet_proven():
    from proofpatch.report import build_facts
    facts = build_facts({"source": "s", "files": 1, "candidates": 1, "triaged": 0, "findings": [], "mode": "full",
                         "exploit": {"mode": "reason", "sandbox": None, "planned": [], "tried": [], "proven": None}})
    assert facts["mode"] == "reason"


def test_deeply_nested_code_does_not_hit_the_recursion_limit():
    from proofpatch.pymapper import map_python
    body = "x = " + "(" * 1500 + "1" + ")" * 1500 + "\n"
    src = (b"import os\nfrom fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/r')\ndef r(cmd: str):\n    "
           + body.encode() + b"    os.system(cmd)\n")
    assert [p.route for p in map_python({"main.py": src})] == ["/r"]


def test_cyclic_aliases_terminate():
    from proofpatch.pymapper import map_python
    src = (b"import os\nfrom fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/c')\ndef c(q: str):\n"
           b"    a = b\n    b = a\n    os.system(a)\n    os.system(q)\n")
    assert [p.sink.tainted for p in map_python({"main.py": src})] == [True]


def test_one_hop_carries_keyword_arguments_and_request_objects():
    from proofpatch.pymapper import map_python
    files = {
        "app/main.py": b"from fastapi import FastAPI, Request\nfrom app import crud\napp = FastAPI()\n\n"
                       b"@app.get('/kw')\ndef kw(q: str):\n    return crud.find(term=q)\n\n"
                       b"@app.get('/req')\nasync def req(request: Request):\n    return crud.from_request(request)\n",
        "app/crud.py": b"import sqlite3\nconn = sqlite3.connect(':memory:')\n\n"
                       b"def find(term):\n    return conn.execute('SELECT ' + term)\n\n"
                       b"def from_request(r):\n    return conn.execute('SELECT ' + r.query_params.get('x'))\n",
    }
    got = {p.route: p.sink.tainted for p in map_python(files)}
    assert got == {"/kw": True, "/req": True}


def test_router_included_twice_gets_both_prefixes():
    from proofpatch.pymapper import map_python
    files = {
        "main.py": b"from fastapi import FastAPI\nimport routes\napp = FastAPI()\n"
                   b"app.include_router(routes.router, prefix='/v1')\napp.include_router(routes.router, prefix='/v2')\n",
        "routes.py": b"import os\nfrom fastapi import APIRouter\nrouter = APIRouter()\n\n"
                     b"@router.get('/run')\ndef run(cmd: str):\n    os.system(cmd)\n",
    }
    assert sorted(p.route for p in map_python(files)) == ["/v1/run", "/v2/run"]


def test_same_named_constants_resolve_from_the_imported_module():
    from proofpatch.pymapper import map_python
    files = {
        "app/config.py": b"PREFIX = '/api'\n",
        "worker/config.py": b"PREFIX = '/internal'\n",
        "app/main.py": b"from fastapi import FastAPI\nfrom app.config import PREFIX\nfrom app import routes\n"
                       b"app = FastAPI()\napp.include_router(routes.router, prefix=PREFIX)\n",
        "app/routes.py": b"import os\nfrom fastapi import APIRouter\nrouter = APIRouter()\n\n"
                         b"@router.get('/run')\ndef run(cmd: str):\n    os.system(cmd)\n",
    }
    assert [p.route for p in map_python(files)] == ["/api/run"]


def test_python_routes_lists_every_decorated_route_including_safe_ones():
    from proofpatch.pymapper import python_routes
    files = {"main.py": b"from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/health')\ndef h():\n    return {}\n\n"
                          b"@app.post('/login')\ndef l():\n    return {}\n"}
    assert sorted((r.method, r.full_path) for r in python_routes(files)) == [("GET", "/health"), ("POST", "/login")]
    files = {"app/main.py": b"from fastapi import FastAPI\nfrom app.routers import items\napp = FastAPI()\n"
                            b"app.include_router(items.router, prefix='/api')\n",
             "app/routers/items.py": b"from fastapi import APIRouter\nrouter = APIRouter(prefix='/items')\n"
                                     b"@router.get('/{x}')\ndef g(x: str):\n    return x\n"}
    assert [(r.method, r.full_path) for r in python_routes(files)] == [("GET", "/api/items/{x}")]
