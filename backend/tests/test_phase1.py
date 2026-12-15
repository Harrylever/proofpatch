"""Offline tests: deterministic steps run for real, Nexus is faked (no credits used)."""
import json
from pathlib import Path

import httpx

from proofpatch.cli import audit
from proofpatch.config import Settings
from proofpatch.ingest import collect_files
from proofpatch.mapper import map_source
from proofpatch.nexus import Nexus
from proofpatch.triage import parse_verdict

TARGET = Path(__file__).resolve().parents[2] / "targets" / "vuln-express"


def settings(tmp_path, max_files=200):
    return Settings("k", "https://x.test/v1", "auto", max_files, tmp_path)


def fake_nexus(tmp_path, content, model="fake-model-1"):
    def handler(req):
        return httpx.Response(200, json={"model": model, "usage": {"total_tokens": 5},
                                         "choices": [{"message": {"content": content}}]})
    return Nexus(settings(tmp_path), log_path=tmp_path / "routing.jsonl",
                 transport=httpx.MockTransport(handler))


def test_ingest_skips_node_modules_and_caps(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("1")
    for i in range(5):
        (tmp_path / f"f{i}.js").write_text("1")
    (tmp_path / "readme.md").write_text("x")
    r = collect_files(tmp_path, max_files=3)
    assert len(r.files) == 3 and r.truncated
    assert not any("node_modules" in f for f in r.files)


def test_mapper_finds_sql_injection_with_line():
    paths = map_source((TARGET / "server.js").read_bytes(), "server.js")
    assert len(paths) == 1
    p = paths[0]
    assert (p.method, p.route, p.sink.kind) == ("POST", "/login", "sql")
    assert p.sink.dynamic and p.sink.line == 22
    assert {s.expr for s in p.sources} >= {"req.body"}


def test_mapper_ignores_routes_without_input_or_sink():
    code = b"app.get('/health',(req,res)=>res.json({ok:true}));"
    assert map_source(code, "a.js") == []


def test_mapper_flags_shell_and_path_and_parameterized_is_not_dynamic():
    code = b"""
    app.get('/a',(req,res)=>{ exec('ls ' + req.query.d); });
    app.get('/b',(req,res)=>{ res.sendFile(req.query.f); });
    app.get('/c',(req,res)=>{ db.prepare('select 1 where a=?').all(req.query.a); });
    """
    got = {(p.route, p.sink.kind, p.sink.dynamic) for p in map_source(code, "a.js")}
    assert ("/a", "shell", True) in got and ("/b", "path", False) in got
    assert ("/c", "sql", False) in got


def test_parse_verdict_handles_fences_and_garbage():
    v = parse_verdict('```json\n{"exploitable": true, "vuln_type": "sqli", "score": 15, "reason": "r"}\n```')
    assert v["exploitable"] and v["score"] == 10
    assert not parse_verdict("no json here")["parsed"]


def test_audit_end_to_end_logs_model(tmp_path):
    reply = '{"exploitable": true, "vuln_type": "SQL injection", "score": 9, "reason": "concat"}'
    res = audit(str(TARGET), settings(tmp_path), nexus=fake_nexus(tmp_path, reply), run_dir=tmp_path / "run")
    top = res["findings"][0]
    assert top["path"]["route"] == "/login" and top["path"]["sink"]["line"] == 22 and top["exploitable"]
    log = [json.loads(l) for l in (tmp_path / "routing.jsonl").read_text().splitlines()]
    assert log[0]["step"] == "triage" and log[0]["model"] == "fake-model-1"
    assert (tmp_path / "run" / "result.json").exists()
