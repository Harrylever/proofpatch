"""CodeRabbit review of PR #36: hops follow only calls the analyzer reached, and route-level
truncation never leaks into cached sinks shared with other routes (both mappers)."""
from proofpatch import mapper, pymapper
from proofpatch.mapper import map_sources
from proofpatch.pymapper import map_python

JS = {"routes.js": b"const { helper } = require('./h');\nconst app = require('express')();\n"
                   b"app.get('/x', (req, res) => {\n  const q = req.query.q;\n  return res.json({});\n  helper(q);\n});\n"
                   b"app.get('/y', (req, res) => {\n  const q = req.query.q;\n  helper(q);\n});\n",
      "h.js": b"function helper(v) { db.query('SELECT ' + v); }\nmodule.exports = { helper };\n"}

PY_MAIN = (b"from fastapi import FastAPI\nfrom helpers import helper\napp = FastAPI()\n"
           b"@app.get('/x')\ndef x(q: str):\n    return {}\n    helper(q)\n"
           b"@app.get('/y')\ndef y(q: str):\n    helper(q)\n")
PY = {"main.py": PY_MAIN, "helpers.py": b"def helper(v):\n    cur.execute('SELECT ' + v)\n"}


def test_js_helper_after_an_unconditional_return_is_not_a_finding():
    assert [(p.route, p.via) for p in map_sources(JS)] == [("/y", "helper")]


def test_py_helper_after_an_unconditional_return_is_not_a_finding():
    assert [(p.route, p.via) for p in map_python(PY)] == [("/y", "helper")]


# /a reaches the shared helper AND a chain deeper than MAX_HOPS; /b reaches only the helper. Both
# call it with the same constant, so /b reuses the cached callee sinks of /a's context.
JS_LEAK = {"routes.js": b"const { shared, deep } = require('./h');\nconst app = require('express')();\n"
                        b"app.get('/a', (req, res) => {\n  const q = req.query.q;\n  shared('x');\n  deep(q);\n});\n"
                        b"app.get('/b', (req, res) => {\n  const q = req.query.q;\n  shared('x');\n});\n",
           "h.js": b"function shared(v) { db.query(buildSql(v)); }\n"
                   b"function deep(v) { deeper(v); }\nfunction deeper(v) { db.query('SELECT 1 ' + v); }\n"
                   b"module.exports = { shared, deep, deeper };\n"}
PY_LEAK = {"main.py": b"from fastapi import FastAPI\nfrom helpers import shared, deep\napp = FastAPI()\n"
                      b"@app.get('/a')\ndef a(q: str):\n    shared('x')\n    deep(q)\n"
                      b"@app.get('/b')\ndef b(q: str):\n    shared('x')\n",
           "helpers.py": b"def shared(v):\n    cur.execute(build_sql(v))\n"
                         b"def deep(v):\n    deeper(v)\n"
                         b"def deeper(v):\n    cur.execute('SELECT 1 ' + v)\n"}


def _check_no_leak(paths):
    a = [p for p in paths if p.route == "/a"]
    b = [p for p in paths if p.route == "/b"]
    assert any(p.analysis_partial for p in a)  # /a itself was truncated
    assert b and all(not p.analysis_partial and p.partial_reasons == [] for p in b)


def test_js_truncation_does_not_leak_to_another_route(monkeypatch):
    monkeypatch.setattr(mapper, "MAX_HOPS", 1)
    _check_no_leak(map_sources(JS_LEAK))


def test_py_truncation_does_not_leak_to_another_route(monkeypatch):
    monkeypatch.setattr(pymapper, "MAX_HOPS", 1)
    _check_no_leak(map_python(PY_LEAK))
