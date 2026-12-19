"""Task 9: Python framework coverage (brief §4) — FastAPI dependency metadata and dependency graph,
Flask/FastAPI import aliases and framework provenance, Flask/FastAPI route forms (add_url_rule,
MethodView, app factories, add_api_route, WebSockets, routers), and the remaining Python taint
and shell/SQL semantics."""
from proofpatch.pymapper import map_python, python_routes


def py(files, stats=None):
    return map_python({k: v.encode() if isinstance(v, str) else v for k, v in files.items()}, stats=stats)


def routes(files):
    return {(r.method, r.full_path) for r in python_routes({k: v.encode() if isinstance(v, str) else v
                                                           for k, v in files.items()})}


# ---------- 4.1 FastAPI dependency injection ----------

def test_annotated_depends_with_request_derived_return_is_tainted():
    src = '''
import sqlite3
from typing import Annotated
from fastapi import FastAPI, Depends, Request
app = FastAPI()
conn = sqlite3.connect(":memory:")

def get_filter(request: Request):
    return request.query_params.get("q")

@app.get("/x")
def x(q: Annotated[str, Depends(get_filter)]):
    conn.execute("SELECT * FROM t WHERE q = '" + q + "'")
'''
    paths = py({"main.py": src})
    assert len(paths) == 1 and paths[0].sink.tainted
    dep = paths[0].dependencies[0]
    assert dep["parameter"] == "q" and dep["dependency"] == "get_filter"
    assert dep["kind"] == "request_derived" and dep["resolved"] is True


def test_annotated_security_principal_is_not_sanitization():
    src = '''
import sqlite3
from typing import Annotated
from fastapi import FastAPI, Security
app = FastAPI()
conn = sqlite3.connect(":memory:")

def get_current_user():
    return {"id": 1, "name": "alice"}

@app.get("/x")
def x(user: Annotated[dict, Security(get_current_user)], name: str):
    conn.execute("SELECT * FROM t WHERE n = '" + name + "'")
'''
    paths = py({"main.py": src})
    assert len(paths) == 1 and paths[0].sink.tainted
    dep = next(d for d in paths[0].dependencies if d["parameter"] == "user")
    assert dep["kind"] == "authenticated_principal" and dep["security"] is True
    assert "user" not in paths[0].sink.trace  # the principal is not the tainted argument


def test_nested_dependencies_are_resolved():
    src = '''
import sqlite3
from fastapi import FastAPI, Depends
app = FastAPI()
conn = sqlite3.connect(":memory:")

def oauth2_scheme():
    return "token"

def get_current_user(token = Depends(oauth2_scheme)):
    return {"user": "alice"}

def get_active_user(user = Depends(get_current_user)):
    return user

@app.get("/profile")
def profile(user = Depends(get_active_user), name: str = ""):
    conn.execute("SELECT * FROM t WHERE n = '" + name + "'")
'''
    paths = py({"main.py": src})
    assert len(paths) == 1
    dep = next(d for d in paths[0].dependencies if d["parameter"] == "user")
    assert dep["dependency"] == "get_active_user" and dep["kind"] == "authenticated_principal"
    nested = dep.get("dependencies") or []
    assert any(d["dependency"] == "get_current_user" for d in nested)
    inner = next(d for d in nested if d["dependency"] == "get_current_user")
    assert any(d["dependency"] == "oauth2_scheme" for d in inner.get("dependencies", []))


def test_callable_dependency_class_fields_are_tracked():
    src = '''
import sqlite3
from fastapi import FastAPI, Depends, Request
app = FastAPI()
conn = sqlite3.connect(":memory:")

class Filters:
    def __init__(self, request: Request):
        self.q = request.query_params.get("q")

@app.get("/x")
def x(f: Filters = Depends(Filters)):
    conn.execute("SELECT * FROM t WHERE q = '" + f.q + "'")
'''
    paths = py({"main.py": src})
    assert len(paths) == 1 and paths[0].sink.tainted
    dep = paths[0].dependencies[0]
    assert dep["dependency"].startswith("Filters") and dep["kind"] == "request_derived"


def test_router_and_app_level_dependencies_are_analysed():
    src = '''
import sqlite3
from fastapi import FastAPI, APIRouter, Depends, Request
conn = sqlite3.connect(":memory:")

def audit(request: Request):
    conn.execute("SELECT * FROM audit WHERE u = '" + request.headers.get("x-user") + "'")

router = APIRouter(prefix="/r", dependencies=[Depends(audit)])

@router.get("/x")
def x(q: str):
    return q

app = FastAPI(dependencies=[Depends(audit)])
app.include_router(router)
'''
    paths = py({"main.py": src})
    assert len(paths) == 1 and paths[0].route == "/r/x"
    assert paths[0].via == "audit" and paths[0].sink.tainted
    assert any(d["dependency"] == "audit" and d["scope"] == "route" for d in paths[0].dependencies)


def test_injected_request_alias_type_is_request_object():
    src = '''
import sqlite3
from fastapi import FastAPI, Request as IncomingRequest
app = FastAPI()
conn = sqlite3.connect(":memory:")

@app.get("/x")
def x(request: IncomingRequest):
    q = request.query_params.get("q")
    conn.execute("SELECT * FROM t WHERE q = '" + q + "'")
'''
    paths = py({"main.py": src})
    assert len(paths) == 1 and paths[0].sink.tainted


def test_unresolved_dependency_is_preserved_as_unknown():
    src = '''
import sqlite3
from fastapi import FastAPI, Depends
app = FastAPI()
conn = sqlite3.connect(":memory:")

@app.get("/x")
def x(q = Depends(external_filter_from_a_package)):
    conn.execute("SELECT * FROM t WHERE q = '" + q + "'")
'''
    paths = py({"main.py": src})
    assert len(paths) == 1
    p = paths[0]
    dep = p.dependencies[0]
    assert dep["dependency"] == "external_filter_from_a_package"
    assert dep["resolved"] is False and dep["kind"] == "unresolved"
    assert p.sink.taint_certainty == "unknown" and not p.sink.tainted


def test_security_dependency_does_not_suppress_injection_findings():
    src = '''
import sqlite3
from fastapi import FastAPI, Depends, Security
app = FastAPI()
conn = sqlite3.connect(":memory:")

def oauth2_scheme():
    return "t"

def get_current_user(token = Depends(oauth2_scheme)):
    return {"sub": "alice"}

@app.get("/x")
def x(user = Security(get_current_user), q: str = ""):
    conn.execute("SELECT * FROM t WHERE q = '" + q + "'")
'''
    paths = py({"main.py": src})
    assert len(paths) == 1 and paths[0].sink.tainted
    dep = next(d for d in paths[0].dependencies if d["parameter"] == "user")
    assert dep["kind"] == "authenticated_principal"


# ---------- 4.2 Python import aliases and framework provenance ----------

def test_flask_request_import_and_assignment_aliases():
    files = {"app.py": '''
import sqlite3
from flask import Flask, request as req
app = Flask(__name__)
db = sqlite3.connect(":memory:")
incoming = req

@app.get("/a")
def a():
    db.execute("SELECT " + req.args.get("q"))

@app.get("/b")
def b():
    db.execute("SELECT " + incoming.form.get("q"))
'''}
    paths = py(files)
    assert {(p.route, p.sink.tainted) for p in paths} == {("/a", True), ("/b", True)}


def test_flask_module_import_and_alias():
    files = {"app.py": '''
import sqlite3
import flask as fl
app = fl.Flask(__name__)
db = sqlite3.connect(":memory:")

@app.get("/a")
def a():
    db.execute("SELECT " + fl.request.args.get("q"))
'''}
    paths = py(files)
    assert len(paths) == 1 and paths[0].sink.tainted


def test_flask_request_reexported_through_a_module():
    files = {
        "myflask.py": "from flask import request\n",
        "app.py": '''
import sqlite3
from flask import Flask
from myflask import request as rq
app = Flask(__name__)
db = sqlite3.connect(":memory:")

@app.get("/a")
def a():
    db.execute("SELECT " + rq.args.get("q"))
''',
    }
    paths = py(files)
    assert len(paths) == 1 and paths[0].sink.tainted


def test_flask_lookalike_request_is_not_classified_as_input():
    files = {"app.py": '''
import sqlite3
from flask import Flask
app = Flask(__name__)
db = sqlite3.connect(":memory:")

class Fake:
    args = {"q": "safe"}

@app.get("/a")
def a():
    request = Fake()
    db.execute("SELECT " + request.args.get("q"))
'''}
    assert py(files) == []
    # module-level shadowing after the import removes the alias too
    files2 = {"app.py": '''
import sqlite3
from flask import Flask, request
app = Flask(__name__)
db = sqlite3.connect(":memory:")
class Fake:
    args = {"q": "safe"}
request = Fake()

@app.get("/a")
def a():
    db.execute("SELECT " + request.args.get("q"))
'''}
    assert py(files2) == []


def test_fastapi_depends_and_request_aliases():
    src = '''
import sqlite3
from fastapi import FastAPI, Request as IncomingRequest, Depends as D
app = FastAPI()
conn = sqlite3.connect(":memory:")

def get_filter(request: IncomingRequest):
    return request.query_params.get("q")

@app.get("/x")
def x(q = D(get_filter)):
    conn.execute("SELECT " + q)
'''
    paths = py({"main.py": src})
    assert len(paths) == 1 and paths[0].sink.tainted
    assert paths[0].dependencies[0]["dependency"] == "get_filter"


# ---------- 4.3 Flask route coverage ----------

def test_flask_add_url_rule_on_app_and_blueprint_multiple_methods():
    src = '''
import sqlite3
from flask import Flask, Blueprint, request
app = Flask(__name__)
bp = Blueprint("bp", __name__, url_prefix="/bp")
db = sqlite3.connect(":memory:")

def search():
    db.execute("SELECT " + request.args.get("q"))

def submit():
    db.execute("SELECT " + request.form.get("q"))

app.add_url_rule("/s", "search", search, methods=["GET", "POST"])
bp.add_url_rule("/t", view_func=submit, methods=["POST"])
app.register_blueprint(bp, url_prefix="/v1")
'''
    got = routes({"app.py": src})
    assert ("GET", "/s") in got and ("POST", "/s") in got
    assert ("POST", "/v1/t") in got  # register_blueprint url_prefix replaces the blueprint prefix
    paths = py({"app.py": src})
    assert all(p.sink.tainted for p in paths)
    assert {p.route for p in paths} >= {"/s", "/v1/t"}


def test_flask_methodview_as_view_and_blueprint():
    src = '''
import sqlite3
from flask import Flask, Blueprint, request
from flask.views import MethodView
app = Flask(__name__)
bp = Blueprint("items", __name__, url_prefix="/items")
db = sqlite3.connect(":memory:")

class ItemView(MethodView):
    def get(self):
        db.execute("SELECT " + request.args.get("q"))
    def post(self):
        db.execute("SELECT " + request.get_json().get("q"))

bp.add_url_rule("/", view_func=ItemView.as_view("items"))
app.register_blueprint(bp)
'''
    got = routes({"app.py": src})
    assert ("GET", "/items") in got and ("POST", "/items") in got
    paths = py({"app.py": src})
    assert {(p.method, p.route, p.sink.tainted) for p in paths} == {
        ("GET", "/items", True), ("POST", "/items", True)}


def test_flask_nested_blueprints_and_app_factory():
    src = '''
import sqlite3
from flask import Flask, Blueprint, request
db = sqlite3.connect(":memory:")

def create_app():
    app = Flask(__name__)
    parent = Blueprint("parent", __name__, url_prefix="/p")
    child = Blueprint("child", __name__, url_prefix="/c")
    @child.get("/x")
    def x():
        db.execute("SELECT " + request.args.get("q"))
    parent.register_blueprint(child)
    app.register_blueprint(parent)
    return app
'''
    got = routes({"app.py": src})
    assert ("GET", "/p/c/x") in got
    paths = py({"app.py": src})
    assert len(paths) == 1 and paths[0].route == "/p/c/x" and paths[0].sink.tainted


def test_flask_all_request_sources_and_uploaded_filename():
    src = '''
import sqlite3
from flask import Flask, request
app = Flask(__name__)
db = sqlite3.connect(":memory:")

@app.get("/args")
def a(): db.execute("SELECT " + request.args.get("q"))
@app.get("/form")
def f(): db.execute("SELECT " + request.form.get("q"))
@app.get("/values")
def v(): db.execute("SELECT " + request.values.get("q"))
@app.get("/json")
def j(): db.execute("SELECT " + request.get_json().get("q"))
@app.get("/data")
def d(): db.execute("SELECT " + request.data.decode())
@app.get("/cookies")
def c(): db.execute("SELECT " + request.cookies.get("q"))
@app.get("/headers")
def h(): db.execute("SELECT " + request.headers.get("X-Q"))
@app.get("/files")
def u(): db.execute("SELECT " + request.files["f"].filename)
@app.get("/int/<int:item_id>")
def i(item_id): db.execute("SELECT " + str(item_id))
@app.get("/path/<path:name>")
def p(name): db.execute("SELECT " + name)
'''
    paths = py({"app.py": src})
    by = {p.route: p for p in paths}
    for r in ("/args", "/form", "/values", "/json", "/data", "/cookies", "/headers", "/files", "/path/<path:name>"):
        assert r in by and by[r].sink.tainted, r
    assert "/int/<int:item_id>" not in by  # int converter coerces the path argument


# ---------- 4.4 FastAPI route coverage ----------

def test_fastapi_add_api_route_router_prefix_methods_and_dependencies():
    src = '''
import sqlite3
from fastapi import FastAPI, APIRouter, Depends, Request
conn = sqlite3.connect(":memory:")

def audit(request: Request):
    conn.execute("SELECT * FROM audit WHERE u = '" + request.headers.get("x-user") + "'")

router = APIRouter(prefix="/items")

def search(q: str):
    conn.execute("SELECT * FROM items WHERE q = '" + q + "'")

router.add_api_route("/s", search, methods=["GET", "POST"])
app = FastAPI()
app.include_router(router, prefix="/api", dependencies=[Depends(audit)])
'''
    got = routes({"main.py": src})
    assert ("GET", "/api/items/s") in got and ("POST", "/api/items/s") in got
    paths = py({"main.py": src})
    assert {p.route for p in paths} == {"/api/items/s"}
    assert any(p.sink.tainted and p.via == "" for p in paths)
    assert any(p.via == "audit" and p.sink.tainted for p in paths)


def test_fastapi_websocket_route_and_app_factory():
    src = '''
import sqlite3
from fastapi import FastAPI, WebSocket

def create_app():
    app = FastAPI()
    db = sqlite3.connect(":memory:")
    @app.websocket("/ws")
    async def ws(websocket: WebSocket):
        data = await websocket.receive_text()
        db.execute("SELECT * FROM t WHERE d = '" + data + "'")
    return app
'''
    got = routes({"main.py": src})
    assert ("WEBSOCKET", "/ws") in got
    paths = py({"main.py": src})
    assert len(paths) == 1 and paths[0].method == "WEBSOCKET" and paths[0].sink.tainted


def test_fastapi_dynamic_path_is_marked_unresolved():
    src = '''
import sqlite3
from fastapi import FastAPI, Request
app = FastAPI()
conn = sqlite3.connect(":memory:")
PREFIX = "/api"

def search(request: Request):
    conn.execute("SELECT " + request.query_params.get("q"))

app.add_api_route(PREFIX + "/dyn", search)
'''
    paths = py({"main.py": src})
    assert len(paths) == 1
    p = paths[0]
    assert p.route == "/<dynamic>" and p.confidence == "low" and p.discovery_confidence == "low"
    assert any("dynamic route path" in u for u in p.unresolved)
    assert p.sink.tainted


def test_pydantic_validation_is_not_universal_sanitization():
    src = '''
import sqlite3
from fastapi import FastAPI
from pydantic import BaseModel
app = FastAPI()
conn = sqlite3.connect(":memory:")

class Item(BaseModel):
    name: str
    qty: int

@app.post("/items")
def create(item: Item):
    conn.execute("SELECT * FROM items WHERE name = '" + item.name + "'")
    conn.execute("SELECT * FROM items WHERE qty = " + str(item.qty))
'''
    paths = py({"main.py": src})
    assert len(paths) == 2 and all(p.sink.tainted for p in paths)


# ---------- 4.5 Python taint semantics ----------

def test_dict_list_construction_unpacking_and_kwargs():
    src = '''
import sqlite3
from fastapi import FastAPI, Request
app = FastAPI()
conn = sqlite3.connect(":memory:")

def helper(**kw):
    conn.execute("SELECT " + kw["q"])

@app.get("/dict")
def d(request: Request):
    payload = {"q": request.query_params.get("q")}
    conn.execute("SELECT " + payload["q"])

@app.get("/list")
def l(request: Request):
    arr = [request.query_params.get("q")]
    conn.execute("SELECT " + arr[0])

@app.get("/kwargs")
def k(request: Request):
    helper(**{"q": request.query_params.get("q")})

@app.get("/tuple")
def t(request: Request):
    a, b = request.query_params.get("q"), "x"
    conn.execute("SELECT " + a)

@app.get("/comp")
def c(request: Request):
    vals = [x for x in [request.query_params.get("q")]]
    conn.execute("SELECT " + vals[0])
'''
    paths = py({"main.py": src})
    by = {p.route: p for p in paths}
    assert set(by) == {"/dict", "/list", "/kwargs", "/tuple", "/comp"}
    assert all(p.sink.tainted for p in by.values())


def test_formatting_operators_propagate_and_are_dynamic():
    src = '''
import sqlite3
from fastapi import FastAPI, Request
app = FastAPI()
conn = sqlite3.connect(":memory:")

@app.get("/f")
def f(request: Request):
    q = request.query_params.get("q")
    conn.execute(f"SELECT {q}")
    conn.execute("SELECT %s" % q)
    conn.execute("SELECT {}".format(q))
'''
    paths = py({"main.py": src})
    assert len(paths) == 3 and all(p.sink.tainted and p.sink.dynamic for p in paths)


def test_await_closures_global_and_nonlocal():
    src = '''
import sqlite3
from fastapi import FastAPI, Request
app = FastAPI()
conn = sqlite3.connect(":memory:")
G = "safe"

async def load(x):
    return x

@app.get("/await")
async def a(request: Request):
    q = await load(request.query_params.get("q"))
    conn.execute("SELECT " + q)

@app.get("/closure")
def c(request: Request):
    q = "safe"
    def set_q():
        nonlocal q
        q = request.query_params.get("q")
    set_q()
    conn.execute("SELECT " + q)

@app.get("/global")
def g(request: Request):
    global G
    G = request.query_params.get("q")
    conn.execute("SELECT " + G)
'''
    paths = py({"main.py": src})
    by = {p.route: p for p in paths}
    assert set(by) == {"/await", "/closure", "/global"}
    assert all(p.sink.tainted for p in by.values())


def test_os_path_join_pathlib_and_uploaded_filenames():
    src = '''
import sqlite3, os
from pathlib import Path
from fastapi import FastAPI, Request, UploadFile
app = FastAPI()
conn = sqlite3.connect(":memory:")

@app.get("/join")
def j(request: Request):
    p = os.path.join("/tmp", request.query_params.get("f"))
    conn.execute("SELECT " + p)

@app.get("/pathlib")
def p(request: Request):
    path = Path(request.query_params.get("f")) / "x"
    conn.execute("SELECT " + str(path))

@app.post("/upload")
def u(file: UploadFile):
    conn.execute("SELECT * FROM files WHERE name = '" + file.filename + "'")
'''
    paths = py({"main.py": src})
    by = {p.route: p for p in paths}
    assert set(by) == {"/join", "/pathlib", "/upload"}
    assert all(p.sink.tainted for p in by.values())


# ---------- 4.6 Python SQL and shell semantics ----------

def test_sql_bound_parameters_vs_interpolation():
    src = '''
import sqlite3
from fastapi import FastAPI
app = FastAPI()
conn = sqlite3.connect(":memory:")

@app.get("/safe/{user_id}")
def safe(user_id: str):
    conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))

@app.get("/bad/{user_id}")
def bad(user_id: str):
    conn.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
'''
    paths = py({"main.py": src})
    assert {(p.route, p.sink.tainted) for p in paths} == {("/bad/{user_id}", True)}


def test_sqlalchemy_text_and_session_execute():
    src = '''
from fastapi import FastAPI, Request
from sqlalchemy import text
from sqlalchemy.orm import Session
app = FastAPI()

def handler(session: Session, request: Request):
    session.execute(text("SELECT * FROM t WHERE q = '" + request.query_params.get("q") + "'"))

app.add_api_route("/x", handler)
'''
    paths = py({"main.py": src})
    assert paths and all(p.sink.kind == "sql" and p.sink.tainted for p in paths)


def test_subprocess_shell_semantics_and_import_aliases():
    src = '''
import os
import subprocess
from subprocess import run as run_cmd
from fastapi import FastAPI, Request
app = FastAPI()

@app.get("/list-safe")
def a(request: Request):
    q = request.query_params.get("q")
    subprocess.run(["ping", q], shell=False)

@app.get("/list-shell")
def b(request: Request):
    q = request.query_params.get("q")
    subprocess.run(["ping " + q], shell=True)

@app.get("/string-shell")
def c(request: Request):
    q = request.query_params.get("q")
    subprocess.run("ping " + q, shell=True)

@app.get("/string-noshell")
def d(request: Request):
    q = request.query_params.get("q")
    subprocess.run("ping " + q, shell=False)

@app.get("/alias")
def e(request: Request):
    q = request.query_params.get("q")
    run_cmd("ping " + q, shell=True)

@app.get("/os-alias")
def f(request: Request):
    q = request.query_params.get("q")
    os.system("ping " + q)
'''
    paths = py({"main.py": src})
    by = {p.route: p for p in paths}
    assert set(by) == {"/list-shell", "/string-shell", "/alias", "/os-alias"}
    assert all(p.sink.kind == "shell" and p.sink.tainted for p in by.values())


# ---------- CodeRabbit review: dependency attribution by mount and by declaring file ----------

def _deps_by_route(paths):
    out = {}
    for p in paths:
        out.setdefault(p.route, set()).update(d.get("dependency") for d in (p.dependencies or []))
    return out


def test_mount_dependency_applies_only_under_its_own_prefix():
    from proofpatch.pymapper import map_python
    files = {
        "items.py": b"from fastapi import APIRouter, Depends\n"
                    b"def router_dep(): return 1\n"
                    b"router = APIRouter(dependencies=[Depends(router_dep)])\n"
                    b"@router.get('/list')\ndef list_items(q: str):\n    cur.execute('SELECT ' + q)\n",
        "main.py": b"from fastapi import FastAPI, Depends\nfrom items import router\n"
                   b"def admin_only(): return 1\n"
                   b"app = FastAPI()\n"
                   b"app.include_router(router, prefix='/a', dependencies=[Depends(admin_only)])\n"
                   b"app.include_router(router, prefix='/b')\n",
    }
    deps = _deps_by_route(map_python(files))
    assert "admin_only" in deps["/a/list"] and "router_dep" in deps["/a/list"]
    assert "admin_only" not in deps["/b/list"] and "router_dep" in deps["/b/list"]


def test_dependencies_resolve_in_the_file_that_declares_them():
    from proofpatch.pymapper import map_python
    files = {
        "handlers.py": b"def check(): return 'handlers.check'\n"   # same name, unrelated callable
                       b"def endpoint(q: str):\n    cur.execute('SELECT ' + q)\n",
        "main.py": b"from fastapi import FastAPI, Depends, Request\nfrom handlers import endpoint\n"
                   b"def check(request: Request):\n    cur.execute('SELECT ' + request.query_params['x'])\n"
                   b"app = FastAPI()\n"
                   b"app.add_api_route('/e', endpoint, dependencies=[Depends(check)])\n",
    }
    paths = map_python(files)
    deps = [d for p in paths for d in (p.dependencies or []) if d.get("dependency") == "check"]
    assert deps and all(d["resolved"] for d in deps)
    # the dependency's own sink (in main.py) is found: it was analysed in its declaring file
    assert any(p.sink.file == "main.py" and p.sink.kind == "sql" for p in paths)
