"""Task 8: interprocedural analysis — Task 3 semantics across hops, argument binding (positional,
keyword, default, rest, destructured), return-value provenance, context sensitivity, Python
multi-hop, cycle bounds, call-depth/context limits marked partial, and the shared JS resolver."""
from proofpatch.mapper import RepoIndex, map_sources
from proofpatch.pymapper import map_python
from proofpatch.routes import discover


def js(files, stats=None):
    return map_sources({k: v.encode() if isinstance(v, str) else v for k, v in files.items()}, stats=stats)


def py(files, stats=None):
    return map_python({k: v.encode() if isinstance(v, str) else v for k, v in files.items()}, stats=stats)


# ---------- JS/TS ----------

def test_js_return_value_carries_taint_back_to_caller():
    files = {"a.js": """
    function make(x) { return 'SELECT ' + x; }
    app.get('/x', (req, res) => { const q = make(req.body.q); db.query(q); });
    """}
    paths = js(files)
    assert len(paths) == 1 and paths[0].sink.tainted and paths[0].sink.dynamic
    assert "make" not in paths[0].via  # sink is in the caller; the return value carried the taint


def test_js_imported_helper_chain_with_barrel_reexport():
    files = {
        "routes.js": "import { build } from './lib';\napp.get('/x', (req, res) => { db.query(build(req.body.q)); });\n",
        "lib/index.js": "export { build } from './build';\n",
        "lib/build.js": "export function build(q) { return 'SELECT ' + q; }\n",
    }
    paths = js(files)
    assert len(paths) == 1 and paths[0].sink.tainted


def test_js_imported_sink_chain_has_via_path():
    files = {
        "routes.js": "import { run } from './svc';\napp.get('/x', (req, res) => { run(req.body.q); });\n",
        "svc.js": "import { query } from './repo';\nexport function run(q) { return query(q); }\n",
        "repo.js": "export function query(v) { return db.query('SELECT ' + v); }\n",
    }
    paths = js(files)
    assert len(paths) == 1
    p = paths[0]
    assert p.via == "run -> query" and p.sink.file == "repo.js" and p.sink.tainted
    assert "repo.js" in p.snippet and "SELECT" in p.snippet


def test_js_commonjs_destructured_require_return_provenance():
    files = {
        "routes.js": "const { run } = require('./svc');\napp.get('/x', (req, res) => { db.query(run(req.body.q)); });\n",
        "svc.js": "module.exports = { run: (q) => 'SELECT ' + q };\n",
    }
    paths = js(files)
    assert len(paths) == 1 and paths[0].sink.tainted


def test_js_destructured_and_default_and_rest_parameters():
    files = {"a.js": """
    function fromObject({ q }) { return 'SELECT ' + q; }
    function withDefault(x, extra = 'safe') { return 'SELECT ' + x + extra; }
    function fixed(q = 'SELECT 1') { return q; }
    function joinAll(...parts) { return parts.join(''); }
    app.get('/obj', (req, res) => { db.query(fromObject(req.body)); });
    app.get('/def', (req, res) => { db.query(withDefault(req.body.q)); });
    app.get('/fixed', (req, res) => { res.json({ u: req.body.u }); db.query(fixed()); });
    app.get('/rest', (req, res) => { db.query(joinAll('SELECT ', req.body.q)); });
    """}
    by = {p.route: p for p in js(files)}
    assert by["/obj"].sink.tainted and by["/def"].sink.tainted and by["/rest"].sink.tainted
    assert not by["/fixed"].sink.tainted and not by["/fixed"].sink.dynamic


def test_js_hop_transfer_uses_statement_order_semantics():
    files = {
        "routes.js": "const users = require('./users');\n"
                     "app.get('/stale', (req, res) => { let id = req.params.id; id = 'SELECT 1'; users.show(id); });\n"
                     "app.get('/fresh', (req, res) => { let id = 'SELECT 1'; id = req.params.id; users.show(id); });\n",
        "users.js": "function show(id) { return db.query('SELECT ' + id); }\nmodule.exports = { show };\n",
    }
    by = {p.route: p for p in js(files)}
    assert not by["/stale"].sink.tainted
    assert by["/fresh"].sink.tainted


def test_two_routes_calling_one_service_do_not_leak_taint():
    files = {"a.js": """
    function lookup(q) { return db.query('SELECT ' + q); }
    app.get('/a', (req, res) => lookup(req.body.q));
    app.get('/b', (req, res) => { res.json({ u: req.body.u }); lookup('constant'); });
    """}
    by = {p.route: p for p in js(files)}
    assert by["/a"].sink.tainted and not by["/b"].sink.tainted


def test_js_recursion_terminates_and_keeps_taint():
    files = {"a.js": """
    function rec(x, n) { if (n) return rec(x, n - 1); return db.query('SELECT ' + x); }
    app.get('/r', (req, res) => rec(req.body.q, 2));
    """}
    paths = js(files)
    assert len(paths) == 1 and paths[0].sink.tainted and paths[0].via == "rec"


def test_js_call_depth_budget_is_recorded_as_partial(monkeypatch):
    import proofpatch.mapper as mapper
    monkeypatch.setattr(mapper, "MAX_CALL_DEPTH", 1)
    files = {"a.js": """
    function a(x) { return b(x); }
    function b(x) { return c(x); }
    function c(x) { return 'SELECT ' + x; }
    app.get('/x', (req, res) => { db.query(a(req.body.q)); });
    """}
    stats = {}
    paths = js(files, stats)
    assert stats.get("call_depth_hits", 0) >= 1
    assert paths and paths[0].analysis_partial
    assert any("call depth budget" in r for r in paths[0].partial_reasons)


def test_js_hop_cap_truncation_is_recorded_and_marks_paths_partial(monkeypatch):
    import proofpatch.mapper as mapper
    monkeypatch.setattr(mapper, "MAX_HOPS", 1)
    files = {"a.js": """
    function a(x) { return b(x); }
    function b(x) { return c(x); }
    function c(x) { return db.query('SELECT ' + x); }
    app.get('/deep', (req, res) => a(req.body.q));
    app.get('/own', (req, res) => { db.query('SELECT ' + req.body.q); a(req.body.q); });
    """}
    stats = {}
    paths = js(files, stats)
    assert stats.get("hop_cap_hits", 0) >= 1 and stats.get("hop_truncated_routes", 0) >= 1
    own = next(p for p in paths if p.route == "/own")
    assert own.analysis_partial and any("truncated" in r for r in own.partial_reasons)
    assert stats.get("partial_reasons")


def test_context_budget_is_bounded_and_marked_partial(monkeypatch):
    import proofpatch.mapper as mapper
    monkeypatch.setattr(mapper, "MAX_CONTEXTS_PER_FUNCTION", 1)
    files = {"a.js": """
    function lookup(q) { return 'SELECT ' + q; }
    app.get('/a', (req, res) => { db.query(lookup(req.body.a)); });
    app.get('/b', (req, res) => { db.query(lookup(req.query.b)); });
    """}
    stats = {}
    paths = js(files, stats)
    assert stats.get("context_cap_hits", 0) >= 1
    assert any(p.analysis_partial for p in paths)


# ---------- Python ----------

def test_python_multi_hop_with_via_and_return_provenance():
    files = {
        "app/main.py": "from fastapi import FastAPI, Request\nfrom app import service\napp = FastAPI()\n\n"
                       "@app.get('/x')\ndef handler(request: Request):\n    return service.process(request.query_params.get('q'))\n",
        "app/service.py": "from app import repo\n\ndef process(term):\n    return repo.find(term)\n",
        "app/repo.py": "import sqlite3\nconn = sqlite3.connect(':memory:')\n\ndef find(v):\n"
                       "    return conn.execute('SELECT ' + v)\n",
    }
    paths = py(files)
    assert len(paths) == 1
    p = paths[0]
    assert p.via == "service.process -> repo.find" and p.sink.file == "app/repo.py" and p.sink.tainted
    assert "repo.find" in p.snippet and "service.process" in p.snippet


def test_python_return_value_from_same_file_function():
    files = {"main.py": "import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                       "conn = sqlite3.connect(':memory:')\n\ndef build(x):\n    return 'SELECT ' + x\n\n"
                       "@app.get('/x')\ndef h(request: Request):\n    q = build(request.query_params.get('q'))\n    conn.execute(q)\n"}
    paths = py(files)
    assert len(paths) == 1 and paths[0].sink.tainted


def test_python_keyword_default_and_rest_arguments():
    files = {"main.py": "import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                       "conn = sqlite3.connect(':memory:')\n"
                       "def helper(term, mode='safe'):\n    conn.execute('SELECT ' + term + mode)\n"
                       "def fixed(q='SELECT 1'):\n    return q\n"
                       "def rest(*parts):\n    conn.execute(parts[1])\n\n"  # reads the request value (index 1)
                       "@app.get('/kw')\ndef kw(request: Request):\n    helper(term=request.query_params.get('q'))\n"
                       "@app.get('/fixed')\ndef fx(request: Request):\n    u = request.query_params.get('u')\n    conn.execute(fixed())\n"
                       "@app.get('/rest')\ndef rs(request: Request):\n    rest('SELECT ', request.query_params.get('q'))\n"}
    by = {p.route: p for p in py(files)}
    assert by["/kw"].sink.tainted and by["/rest"].sink.tainted
    assert "/fixed" not in by  # literal default query: not dynamic, not tainted


def test_python_two_routes_calling_one_helper_do_not_leak():
    files = {"main.py": "import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                       "conn = sqlite3.connect(':memory:')\n\ndef lookup(q):\n    conn.execute('SELECT ' + q)\n\n"
                       "@app.get('/a')\ndef a(request: Request):\n    lookup(request.query_params.get('q'))\n"
                       "@app.get('/b')\ndef b(request: Request):\n    u = request.query_params.get('u')\n    lookup('constant')\n"}
    by = {p.route: p for p in py(files)}
    assert by["/a"].sink.tainted and not by["/b"].sink.tainted


def test_python_class_method_hop_skips_self_and_keeps_taint():
    files = {"main.py": "import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                       "conn = sqlite3.connect(':memory:')\nclass Repo:\n    def find(self, v):\n"
                       "        return conn.execute('SELECT ' + v)\nrepo = Repo()\ndef service(q):\n"
                       "    return repo.find(q)\n\n@app.get('/x')\ndef h(request: Request):\n"
                       "    service(request.query_params.get('q'))\n"}
    paths = py(files)
    assert len(paths) == 1 and paths[0].via == "service -> repo.find" and paths[0].sink.tainted


def test_python_recursion_terminates_and_keeps_taint():
    files = {"main.py": "import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                       "conn = sqlite3.connect(':memory:')\ndef rec(x, n):\n    if n:\n        return rec(x, n - 1)\n"
                       "    return conn.execute('SELECT ' + x)\n\n@app.get('/r')\ndef h(request: Request):\n"
                       "    rec(request.query_params.get('q'), 2)\n"}
    paths = py(files)
    assert len(paths) == 1 and paths[0].sink.tainted and paths[0].via == "rec"


def test_python_call_depth_budget_is_recorded_as_partial(monkeypatch):
    import proofpatch.pymapper as pymapper
    monkeypatch.setattr(pymapper, "MAX_CALL_DEPTH", 1)
    files = {"main.py": "import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                       "conn = sqlite3.connect(':memory:')\ndef a(x):\n    return b(x)\ndef b(x):\n    return c(x)\n"
                       "def c(x):\n    return 'SELECT ' + x\n\n@app.get('/x')\ndef h(request: Request):\n"
                       "    conn.execute(a(request.query_params.get('q')))\n"}
    stats = {}
    paths = py(files, stats)
    assert stats.get("call_depth_hits", 0) >= 1
    assert paths and paths[0].analysis_partial
    assert any("call depth budget" in r for r in paths[0].partial_reasons)


def test_python_hop_cap_truncation_is_recorded(monkeypatch):
    import proofpatch.pymapper as pymapper
    monkeypatch.setattr(pymapper, "MAX_HOPS", 1)
    files = {"main.py": "import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                       "conn = sqlite3.connect(':memory:')\ndef a(x):\n    return b(x)\ndef b(x):\n"
                       "    return conn.execute('SELECT ' + x)\n\n@app.get('/x')\ndef h(request: Request):\n"
                       "    a(request.query_params.get('q'))\n"}
    stats = {}
    py(files, stats)
    assert stats.get("hop_cap_hits", 0) >= 1 and stats.get("hop_truncated_routes", 0) >= 1


# ---------- shared JS resolver (brief §3.2, §3.3) ----------

def test_resolver_reports_ambiguous_candidates_instead_of_guessing():
    files = {"a.js": b"import { f } from './mod';\napp.get('/x', (req, res) => f(req.body.q));\n",
             "mod.js": b"export function f(x) { return x; }\n",
             "mod.ts": b"export function f(x: string) { return x; }\n"}
    ri = RepoIndex(files)
    assert ri.resolve_module("a.js", "./mod") is None
    assert set(ri.resolver.ambiguous("a.js", "./mod")) == {"mod.js", "mod.ts"}


def test_route_discovery_and_mapper_share_one_resolver_and_follow_reexports():
    files = {
        "app.js": b"import express from 'express';\nimport api from './routes';\nconst app = express();\n"
                  b"app.use('/api', api);\n",
        "routes/index.js": b"export { default } from './users';\n",
        "routes/users.js": b"import { Router } from 'express';\nconst r = Router();\n"
                           b"r.get('/me', (req, res) => { db.query('SELECT ' + req.query.q); });\nexport default r;\n",
    }
    ri = RepoIndex(files)
    assert ri.resolve_module("app.js", "./routes") == "routes/index.js"
    routes = discover(ri)
    assert [(r.method, r.full_path) for r in routes] == [("GET", "/api/me")]
    paths = map_sources(files)
    assert len(paths) == 1 and paths[0].route == "/api/me" and paths[0].sink.tainted


def test_resolver_js_specifier_to_ts_and_directory_index():
    files = {"src/a.ts": b"import { f } from './lib/b.js';\nimport { g } from './pkg';\n",
             "src/lib/b.ts": b"export function f() {}\n",
             "src/pkg/index.ts": b"export function g() {}\n"}
    ri = RepoIndex(files)
    assert ri.resolve_module("src/a.ts", "./lib/b.js") == "src/lib/b.ts"
    assert ri.resolve_module("src/a.ts", "./pkg") == "src/pkg/index.ts"
