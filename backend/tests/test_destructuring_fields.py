"""Destructuring reads tracked fields only where they describe the value being destructured."""
import pytest

from proofpatch.mapper import map_sources


def _tainted(body: str) -> bool:
    src = ("const express = require('express');\n"
           "const { execSync } = require('child_process');\n"
           "const app = express();\n"
           "app.post('/run', (req, res) => {\n" + body + "\n  res.send('ok');\n});\n")
    shell = [p for p in map_sources({"server.js": src.encode()}) if p.sink.kind == "shell"]
    assert len(shell) == 1
    return shell[0].sink.tainted


@pytest.mark.parametrize("body", [
    # an array pattern reads an index, never the property that shares the binding's name
    "const rows = req.body; rows.command = 'safe'; const [command] = rows; execSync(command);",
    # replacing the object replaces what its fields describe
    "let input = {}; input.cmd = 'safe'; input = req.body; const { cmd } = input; execSync(cmd);",
    "let input = {}; input.cmd = 'safe'; input = req.body; const { cmd: c } = input; execSync(c);",
    "let input = {}; input.cmd = 'safe'; input = req.body; execSync(input.cmd);",
    # ... on one branch only
    "let input = {}; input.cmd = 'safe'; if (req.query.x) { input = req.body; } execSync(input.cmd);",
    # an object rebuilt from itself, or from another tracked object, keeps the tainted field
    "let input = {}; input.cmd = req.body.cmd; input = input || {}; execSync(input.cmd);",
    "let input = {}; input.cmd = req.body.cmd; input ||= {}; execSync(input.cmd);",
    "const o = {}; o.cmd = req.body.cmd; let input = {}; input.cmd = 'safe'; input = o; execSync(input.cmd);",
    # the old object is only nested in the new one, whose own field is request input
    "let input = {}; input.cmd = 'safe'; input = {cmd: req.body.cmd, previous: input}; "
    "const { cmd } = input; execSync(cmd);",
    "let input = {}; input.cmd = 'safe'; input = {cmd: 'safe', ...req.body}; execSync(input.cmd);",
    # destructuring that rebinds the same object keeps its fields; a swap moves them
    "let input = {}; input.cmd = req.body.cmd; [input] = [input]; execSync(input.cmd);",
    "let input = {}; input.cmd = req.body.cmd; ({ input } = { input }); execSync(input.cmd);",
    "let input = {}; input.cmd = req.body.cmd; ({ a: input } = { a: input }); execSync(input.cmd);",
    "let a = {}, b = {}; a.cmd = req.body.cmd; b.cmd = 'safe'; [a, b] = [b, a]; execSync(b.cmd);",
    "let input = {}; input.cmd = req.body.cmd; [, input] = [1, input]; execSync(input.cmd);",
    "let input = {}; input.cmd = req.body.cmd; input = Object.freeze(input); execSync(input.cmd);",
    # a spread copies the field when it is evaluated, before a later write to the source object
    "const o = req.body; let input = {}; input.cmd = 'safe'; "
    "input = {...o, after: (o.cmd = 'safe')}; execSync(input.cmd);",
    # a literal argument carries the field through a call
    "const keep = (x) => x; let input = {}; input.cmd = req.body.cmd; "
    "input = keep({...input}); execSync(input.cmd);",
    # a computed key can supply the selected property
    "const safe = {}; safe.cmd = 'safe'; let input = {}; input.cmd = 'safe'; "
    "({x: input} = {x: safe, ['x']: req.body}); execSync(input.cmd);",
    "const safe = {}; safe.cmd = 'safe'; let input = {}; input.cmd = 'safe'; const k = req.query.k; "
    "({x: input} = {x: safe, [k]: req.body}); execSync(input.cmd);",
    "let input = {}; input.cmd = 'safe'; input = {cmd: 'safe', ['cmd']: req.body.cmd}; execSync(input.cmd);",
    "const safe = {}; safe.cmd = 'safe'; let input = {}; input.cmd = 'safe'; "
    "({x: input} = {x: safe, ...req.body}); execSync(input.cmd);",
])
def test_request_taint_is_kept(body):
    assert _tainted(body)


@pytest.mark.parametrize("body", [
    "const input = req.body; input.cmd = 'safe'; const { cmd } = input; execSync(cmd);",
    "let input = {}; input.cmd = req.body.cmd; input = {}; const { cmd } = input; execSync(cmd);",
    # a tainted object nested under another key does not taint this one
    "const o = {}; o.cmd = req.body.cmd; let input = {}; input.cmd = 'safe'; "
    "input = { cmd: 'safe', other: o }; execSync(input.cmd);",
    # the replacement's own known field wins over its aggregate taint
    "const o = req.body; o.cmd = 'safe'; let input = {}; input.cmd = 'safe'; input = o; execSync(input.cmd);",
    "let input = {}; input.cmd = 'x'; input = {...req.body, cmd: 'safe'}; execSync(input.cmd);",
    "let a = {}, b = {}; a.cmd = req.body.cmd; b.cmd = 'safe'; [a, b] = [b, a]; execSync(a.cmd);",
    "let input = {}; input.cmd = req.body.cmd; const o = {}; [input] = [o]; execSync(input.cmd);",
    "const keep = (x) => x; const o = {}; o.cmd = req.body.cmd; let input = {}; input.cmd = 'safe'; "
    "input = keep({cmd: 'safe', other: o}); execSync(input.cmd);",
    "const safe = {}; safe.cmd = 'safe'; let input = {}; input.cmd = 'safe'; "
    "({x: input} = {['x']: req.body, x: safe}); execSync(input.cmd);",
])
def test_safe_fields_stay_safe(body):
    assert not _tainted(body)


def test_map_sources_records_go_stats():
    src = (b'package main\nimport ("net/http"; "os/exec")\n'
           b'func h(w http.ResponseWriter, r *http.Request) { exec.Command("sh", "-c", r.FormValue("c")).Run() }\n'
           b'func main() { http.HandleFunc("/run", h); http.ListenAndServe(":8080", nil) }\n')
    stats: dict = {}
    assert map_sources({"main.go": src}, stats=stats)
    assert stats["routes"] == 1 and stats["analysis_nodes"] > 0


@pytest.mark.parametrize("body", [
    "const { cmd = 'x' } = req.body; execSync(cmd);",
    "const { a: cmd = 'x' } = req.body; execSync(cmd);",
    "let cmd; ({ cmd = 'x' } = req.body); execSync(cmd);",
    "const { opts: { cmd = 'x' } = {} } = req.body; execSync(cmd);",
    "const input = {}; input.cmd = req.body.cmd; const { cmd = 'x' } = input; execSync(cmd);",
    "const o = {}; const { cmd = req.query.c } = o; execSync(cmd);",  # the default itself is input
    "const run = ({ cmd = 'x' }) => execSync(cmd); run(req.body);",
])
def test_a_default_value_keeps_request_taint(body):
    assert _tainted(body)


def test_a_default_value_over_a_safe_field_stays_safe():
    assert not _tainted("const input = req.body; input.cmd = 'safe'; const { cmd = 'x' } = input; execSync(cmd);")


@pytest.mark.parametrize("call, want", [
    ("run(req.body)", True),
    ("run({ cmd: req.body.cmd })", True),
    ("run({ cmd: 'safe', other: req.body.cmd })", False),
    ("const cmd = req.body.cmd; run({ cmd })", True),
    ("const cmd = 'safe', other = req.body.cmd; run({ cmd, other })", False),
    ("run({ cmd: 'safe', ...req.body })", True),  # a spread overrides what comes before it
    ("run({ ...req.body, cmd: 'safe' })", False),
])
def test_a_helper_parameter_with_a_default_follows_its_own_field(call, want):
    src = ("const express = require('express');\n"
           "const { execSync } = require('child_process');\n"
           "const app = express();\n"
           "function run({ cmd = 'x' } = {}) { execSync(cmd); }\n"
           "app.post('/run', (req, res) => { " + call + "; res.send('ok'); });\n")
    shell = [p for p in map_sources({"server.js": src.encode()}) if p.sink.kind == "shell"]
    assert [p.sink.tainted for p in shell] == [want]


def test_default_values_do_not_bind_the_names_they_mention():
    import tree_sitter_javascript
    from tree_sitter import Language, Parser

    from proofpatch.mapper import _bind_names, _pattern_vars
    from proofpatch.routes import _pattern_names
    tree = Parser(Language(tree_sitter_javascript.language())).parse(b"const { a = other, b: c = more } = x;")
    pat = tree.root_node.named_children[0].named_children[0].child_by_field_name("name")
    assert _bind_names(pat) == _pattern_vars(pat) == ["a", "c"] and _pattern_names(pat) == {"a", "c"}


def _shell_of(route: str, file: str = "server.js", head: str = "") -> list:
    src = ("const express = require('express');\n"
           "const { execSync } = require('child_process');\n"
           "const app = express();\n" + head + route)
    return [p for p in map_sources({file: src.encode()}) if p.sink.kind == "shell"]


@pytest.mark.parametrize("handler, source", [
    ("(req, res) => { const { body } = req; execSync(body.cmd); }", "req.body"),
    ("(req, res) => { const { body: b, query } = req; execSync(b.cmd); }", "req.body"),
    ("(req, res) => { const { body: { cmd } } = req; execSync(cmd); }", "req.body"),
    ("(req, res) => { const { body: { cmd = 'x' } = {} } = req; execSync(cmd); }", "req.body"),
    ("(request, reply) => { const { query } = request; execSync(query.cmd); }", "request.query"),
    ("(req, res) => { let params; ({ params } = req); execSync(params.id); }", "req.params"),
    ("({ body }, res) => { execSync(body.cmd); }", "body"),
    ("({ query: q = {} }, res) => { execSync(q.cmd); }", "q"),
    ("async ({ body: { cmd } }, res) => { execSync(cmd); }", "cmd"),
])
def test_input_destructured_from_the_request_is_mapped(handler, source):
    shell = _shell_of(f"app.post('/run', {handler});\n")
    assert [p.sink.tainted for p in shell] == [True]
    assert source in {s.expr for s in shell[0].sources}


def test_a_helper_that_destructures_the_request_is_followed():
    shell = _shell_of("app.post('/run', (req, res) => { const { query } = req; run(req); res.json(query); });\n",
                      head="function run(req) { const { body } = req; execSync(body.cmd); }\n")
    assert [p.sink.tainted for p in shell] == [True]


@pytest.mark.parametrize("handler", [
    "(req, res) => { const { user } = req; execSync(user.cmd); }",  # set by middleware, not request input
    "(req, res) => { const { body } = config; execSync(body.cmd); }",
    "({ app }, res) => { execSync(app.cmd); }",
    "(req, res) => { const { body } = req; const { cmd } = config; execSync(cmd); }",
])
def test_other_destructured_objects_are_not_request_input(handler):
    assert not any(p.sink.tainted for p in _shell_of(f"app.post('/run', {handler});\n"))


@pytest.mark.parametrize("body", [
    # a shorthand property holds the variable's value
    "const cmd = req.body.cmd; const o = { cmd }; execSync(o.cmd);",
    "const cmd = req.body.cmd; const run = (o) => execSync(o.cmd); run({ cmd });",
    "let cmd = req.body.cmd; let input = {}; input.cmd = 'safe'; "
    "input = { cmd, after: (cmd = 'safe') }; execSync(input.cmd);",
    # a default that may not run does not clear what it assigns
    "let command = req.body.cmd; const { value: v = (command = 'safe') } = req.body; execSync(command);",
    "let command = 'safe'; const { value: v = (command = req.body.cmd) } = config; execSync(command);",
    # a key only known at run time may read any field
    "const o = {}; o.cmd = req.body.cmd; const { [req.query.k]: c } = o; execSync(c);",
])
def test_literals_defaults_and_unknown_keys_keep_request_taint(body):
    assert _tainted(body)


@pytest.mark.parametrize("body", [
    "const { cmd = req.body.cmd } = { cmd: 'safe' }; execSync(cmd);",  # this default never runs
    "const o = req.body; o[''] = 'x'; const { ['cmd']: c } = { cmd: 'safe' }; execSync(c);",
])
def test_literals_and_defaults_that_are_safe_stay_safe(body):
    assert not _tainted(body)


@pytest.mark.parametrize("key, want", [("[key]", True), ("['']", False)])
def test_an_unknown_key_is_not_the_empty_key(key, want):
    shell = _shell_of("app.post('/run', (req, res) => run({ '': 'safe', cmd: req.body.cmd }, 'cmd'));\n",
                      head=f"function run(input, key) {{ const {{ {key}: cmd }} = input; execSync(cmd); }}\n")
    assert [p.sink.tainted for p in shell] == [want]


@pytest.mark.parametrize("setup, want", [
    ("const req = { body: { cmd: 'safe' } };", False),
    ("const req = { body: r.payload, ...r };", True),  # may hold the real request
    ("let req = { body: {} }; req = r;", True),
    ("let req = { body: {} }; if (r.ok) { req = r; }", True),
    ("const req = r;", True),
])
def test_a_local_object_named_req_is_not_the_request(setup, want):
    shell = _shell_of("app.post('/run', (r, res) => { " + setup + " const { body } = req; execSync(body.cmd); });\n")
    assert any(p.sink.tainted for p in shell) is want


def test_spreads_keep_only_the_state_they_read(monkeypatch):
    from proofpatch import mapper
    kept = []
    init = mapper._JsAnalyzer.__init__
    monkeypatch.setattr(mapper._JsAnalyzer, "__init__", lambda self, *a, **k: (init(self, *a, **k), kept.append(self))[0])
    body = "".join(f"const v{i} = {{ ...req.body }}; const w{i} = {{ v{i} }};" for i in range(200))
    assert _tainted(body + " execSync(w199.v199);")
    assert sum(len(s.values) + len(s.fields) for a in kept for s in a.spread_states.values()) <= 200 * len(kept)


@pytest.mark.parametrize("body, want", [
    # the literal has no `value`: the default always runs
    ("let c = req.body.cmd; const { value: v = (c = 'safe') } = {}; execSync(c);", False),
    ("let c = req.body.cmd; const { value: v = (c = 'safe') } = { value: undefined }; execSync(c);", False),
    ("let c = req.body.cmd; const [v = (c = 'safe')] = []; execSync(c);", False),
    ("const { cmd = 'safe' } = { other: req.body.cmd }; execSync(cmd);", False),
    ("const { cmd = req.body.cmd } = {}; execSync(cmd);", True),
    # ... or it may have one
    ("let c = req.body.cmd; const { value: v = (c = 'safe') } = { ...req.body }; execSync(c);", True),
    ("let c = req.body.cmd; const { value: v = (c = 'safe') } = { [req.query.k]: 1 }; execSync(c);", True),
    ("let c = req.body.cmd; const { value: v = (c = 'safe') } = { value() {} }; execSync(c);", True),
    ("let c = req.body.cmd; const { value: v = (c = 'safe') } = { __proto__: base }; execSync(c);", True),
    ("let c = req.body.cmd; const { toString: v = (c = 'safe') } = {}; execSync(c);", True),
    ("let c = req.body.cmd; const { __lookupGetter__: v = (c = 'safe') } = {}; execSync(c);", True),
    ("let undefined = 1; let c = req.body.cmd; const { value: v = (c = 'safe') } = { value: undefined }; "
     "execSync(c);", True),
    ("let c = req.body.cmd; const [v = (c = 'safe')] = [...req.body.list]; execSync(c);", True),
])
def test_a_default_runs_when_the_property_is_known_to_be_missing(body, want):
    assert _tainted(body) is want


@pytest.mark.parametrize("arg, want", [
    ("{ cmd, ...{ cmd: 'safe' } }", False),  # always overridden
    ("{ cmd, ...{ other: 'safe' } }", True),
    ("{ cmd, ...{ ['cm' + 'd']: 'safe' } }", True),
    ("{ cmd, ...config }", True),
    ("{ cmd: 'safe', ...{ cmd } }", True),
])
def test_a_spread_replaces_only_what_it_always_supplies(arg, want):
    shell = _shell_of("app.post('/run', (req, res) => { const cmd = req.body.cmd; run(" + arg + "); });\n",
                      head="function run({ cmd = 'x' } = {}) { execSync(cmd); }\n")
    assert [p.sink.tainted for p in shell] == [want]
    assert _tainted("const cmd = req.body.cmd; let input = {}; input.cmd = 'x'; input = " + arg
                    + "; execSync(input.cmd);") is want


@pytest.mark.parametrize("spread, want", [
    ("{ __proto__: null }", True), ("{ '__proto__': null }", True), ("{ ['__proto__']: { cmd: 'safe' } }", False),
    ("{ ['__proto__']: { cmd: 'safe' }, __proto__: null }", False),
    ("{ __proto__: null, ['__proto__']: { cmd: 'safe' } }", False)])
def test_a_spread_copies_a_proto_property_but_not_a_prototype(spread, want):
    body = ("let input = {}; input.__proto__ = req.body; "
            "input = { ['__proto__']: req.body, ..." + spread + " }; execSync(input.__proto__.cmd);")
    assert _tainted(body) is want


@pytest.mark.parametrize("literal, read, want", [
    ("{ ['__proto__']: req.body, __proto__: null }", "input.__proto__.cmd", True),
    ("{ ['__proto__']: { cmd: 'safe' }, __proto__: req.body }", "input.__proto__.cmd", False),
    ("{ __proto__: req.body }", "input.cmd", True),  # inherited
    ("{ __proto__: req.body, cmd: 'safe' }", "input.cmd", False),
])
def test_a_prototype_is_read_only_when_the_property_is_missing(literal, read, want):
    body = "let input = {}; input.cmd = 'x'; input.__proto__ = {}; input = " + literal + "; execSync(" + read + ");"
    assert _tainted(body) is want


@pytest.mark.parametrize("literal, want", [
    ("{ ['__proto__']: req.body, ...{ ['__proto__']: payload } }", True),
    ("{ ['__proto__']: req.body, ...{ ['__proto__']: other } }", False),
])
def test_a_property_holding_an_object_keeps_the_taint_of_its_fields(literal, want):
    assert _tainted("const payload = {}; payload.cmd = req.body.cmd; const other = {}; other.cmd = 'safe'; "
                    "let input = {}; input.__proto__ = req.body; input = " + literal
                    + "; execSync(input.__proto__.cmd);") is want


@pytest.mark.parametrize("arg, want", [
    ("{ cmd: 'safe', ['cmd']: cmd }", True),
    ("{ cmd: 'safe', [`cmd`]: cmd }", True),
    ("{ cmd: 'safe', [key]: cmd }", True),
    ("{ ['cmd']: 'safe', other: cmd }", False),
    ("{ [key]: cmd, cmd: 'safe' }", False),
])
def test_computed_keys_in_a_helper_argument(arg, want):
    shell = _shell_of("app.post('/run', (req, res) => { const key = pick(); const cmd = req.body.cmd; run(" + arg
                      + "); });\n", head="function run({ cmd = 'x' } = {}) { execSync(cmd); }\n")
    assert [p.sink.tainted for p in shell] == [want]


@pytest.mark.parametrize("arg, want", [
    ("{ cmd: 'safe', ...{ __proto__: req.body } }", False),
    ("{ cmd: 'safe', ...(ready ? { __proto__: req.body } : {}) }", False),
    ("{ cmd: 'safe', ...{ ...{ __proto__: req.body } } }", False),
    ("{ cmd: 'safe', ...req.body }", True),
])
def test_a_spread_does_not_copy_inherited_properties(arg, want):
    assert _tainted("let input = {}; input.cmd = 'x'; input = " + arg + "; execSync(input.cmd);") is want
    shell = _shell_of("app.post('/run', (req, res) => { run(" + arg + "); });\n",
                      head="function run({ cmd = 'x' } = {}) { execSync(cmd); }\n")
    assert [p.sink.tainted for p in shell] == [want]


@pytest.mark.parametrize("arg, want", [
    ("{ cmd: req.body, ['cmd']: payload }", True),
    ("{ cmd: payload }", True),
    ("{ cmd: 'safe', [key]: payload }", True),
    ("{ cmd: req.body, ['cmd']: other }", False),
])
def test_a_helper_argument_keeps_the_taint_of_an_objects_fields(arg, want):
    shell = _shell_of("app.post('/run', (req, res) => { const payload = {}; payload.cmd = req.body.cmd; "
                      "const other = {}; other.cmd = 'safe'; const key = pick(); run(" + arg + "); });\n",
                      head="function run({ cmd = 'x' } = {}) { execSync(cmd.cmd); }\n")
    assert [p.sink.tainted for p in shell] == [want]


def test_a_shorthand_helper_argument_keeps_the_taint_of_an_objects_fields():
    shell = _shell_of("app.post('/run', (req, res) => { const payload = {}; payload.cmd = req.body.cmd; "
                      "run({ payload }); });\n", head="function run({ payload }) { execSync(payload.cmd); }\n")
    assert [p.sink.tainted for p in shell] == [True]
