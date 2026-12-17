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


def test_python_repo_is_triaged_but_never_sent_to_the_node_sandbox(tmp_path, monkeypatch):
    import json as _json

    from proofpatch import pipeline
    from proofpatch.config import Settings

    class FailSandbox:
        def __init__(self, *a, **k):
            raise AssertionError("a Python repo must not be built in the Node sandbox")

    class FakeNexus:
        on_call = None

        def chat(self, step, *a, **k):
            if step.startswith("triage"):
                return '{"exploitable": true, "vuln_type": "SQL injection", "score": 9, "reason": "f-string SQL"}'
            if step.startswith("exploit"):
                return _json.dumps({"steps": [{"method": "GET", "path": "/users/x' OR '1'='1"}],
                                    "marker": "admin-row", "explanation": "or-true"})
            return "{}"

    monkeypatch.setattr(pipeline, "Sandbox", FailSandbox)
    events = []
    settings = Settings("k", "https://x.test/v1", "auto", 200, tmp_path)
    res = pipeline.audit(str(REPO / "py_fastapi"), settings, mode="full", exploit=True, patch=True,
                         nexus=FakeNexus(), run_dir=tmp_path / "run", emit=lambda *a, **k: events.append(k))
    assert res["exploit"]["mode"] == "reason" and res["exploit"]["planned"]
    skipped = {e["step"]: e["reason"] for e in events if e.get("status") == "skipped"}
    assert "Python" in skipped["verify"] and "Python" in skipped["patch"]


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
