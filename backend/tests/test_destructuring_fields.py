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
