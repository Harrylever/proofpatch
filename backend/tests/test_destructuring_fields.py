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
])
def test_request_taint_is_kept(body):
    assert _tainted(body)


@pytest.mark.parametrize("body", [
    "const input = req.body; input.cmd = 'safe'; const { cmd } = input; execSync(cmd);",
    "let input = {}; input.cmd = req.body.cmd; input = {}; const { cmd } = input; execSync(cmd);",
])
def test_safe_fields_stay_safe(body):
    assert not _tainted(body)
