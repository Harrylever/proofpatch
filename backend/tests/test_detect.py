"""Step 01 identifies the stack (language, framework, support level) and stops when nothing is supported."""
import json
from pathlib import Path

from proofpatch.detect import detect

ROOT = Path(__file__).resolve().parents[2]
REPO = Path(__file__).parent / "route_repo"


def pkg(tmp, deps, sub="."):
    d = tmp / sub
    d.mkdir(parents=True, exist_ok=True)
    (d / "package.json").write_text(json.dumps({"dependencies": deps}))


def test_express_and_nestjs_targets_are_fully_supported():
    express = detect(ROOT / "targets" / "vuln-express")
    assert express["supported"] and [(a["framework"], a["support"]) for a in express["apps"]] == [("Express", "full")]
    nest = detect(ROOT / "targets" / "vuln-nest")
    assert [(a["framework"], a["language"], a["support"]) for a in nest["apps"]] == [("NestJS", "TypeScript", "full")]


def test_fastapi_and_flask_are_fully_supported(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi==0.115\nuvicorn\n")
    d = detect(tmp_path)
    assert d["supported"] and [(a["framework"], a["support"]) for a in d["apps"]] == [("FastAPI", "full")]
    fl = tmp_path / "fl"
    fl.mkdir()
    (fl / "requirements.txt").write_text("flask>=3\n")
    assert [(a["framework"], a["support"]) for a in detect(fl)["apps"]] == [("Flask", "full")]


def test_source_imports_are_a_fallback_without_a_manifest():
    d = detect(REPO / "py_flask")
    assert [(a["framework"], a["support"]) for a in d["apps"]] == [("Flask", "full")]


def test_unsupported_stacks_say_so(tmp_path):
    (tmp_path / "go.mod").write_text("module example.com/x\n")
    d = detect(tmp_path)
    assert not d["supported"] and d["apps"][0]["language"] == "Go"
    assert "not supported yet" in d["message"] and "Express" in d["message"] and "FastAPI" in d["message"]
    dj = tmp_path / "dj"
    dj.mkdir()
    (dj / "requirements.txt").write_text("Django==5.0\n")
    assert [(a["framework"], a["support"]) for a in detect(dj)["apps"]] == [("Django", "full")]


def test_monorepo_lists_each_app(tmp_path):
    pkg(tmp_path, {"@nestjs/core": "^10", "express": "^4"}, "apps/api")
    pkg(tmp_path, {"@sveltejs/kit": "^2"}, "apps/web")
    d = detect(tmp_path)
    by = {a["path"]: (a["framework"], a["support"]) for a in d["apps"]}
    assert by == {"apps/api": ("NestJS", "full"), "apps/web": ("SvelteKit", "none")}
    assert d["supported"]


def test_frontend_only_repo_is_not_supported(tmp_path):
    pkg(tmp_path, {"react": "^18", "vite": "^5"})
    d = detect(tmp_path)
    assert not d["supported"] and d["apps"][0]["framework"] == "React (frontend)"


# --- the pipeline stops on an unsupported repo ------------------------------------------------

class NoNexus:
    on_call = None

    def chat(self, *a, **k):
        raise AssertionError("an unsupported repo must not spend model calls")


def test_pipeline_stops_on_an_unsupported_repo(tmp_path):
    from proofpatch import pipeline
    from proofpatch.config import Settings
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/x\n")
    (repo / "main.go").write_text("package main\n")
    events = []
    res = pipeline.audit(str(repo), Settings("k", "https://x", "auto", 200, tmp_path), nexus=NoNexus(),
                         run_dir=tmp_path / "run", emit=lambda *a, **k: events.append(k))
    assert res["stack"]["supported"] is False and res["candidates"] == 0
    steps = {e["step"]: e for e in events if "step" in e}
    assert steps["ingest"]["stack"]["apps"][0]["language"] == "Go"
    for s in ("map", "triage", "exploit", "verify", "patch"):
        assert steps[s]["status"] == "skipped" and "not supported yet" in steps[s]["reason"]


def test_unsupported_detection_still_continues_when_routes_are_mapped(tmp_path):
    from proofpatch import pipeline
    from proofpatch.config import Settings
    repo = tmp_path / "repo"
    repo.mkdir()
    pkg(repo, {"koa": "^2"})  # says Koa, but the code is Express
    (repo / "app.js").write_text("const app = require('express')();\n"
                                 "app.get('/x', (req, res) => { eval(req.query.c); });\n")

    class Triage(NoNexus):
        def chat(self, *a, **k):
            return '{"exploitable": false, "vuln_type": "eval", "score": 3, "reason": "r"}'

    events = []
    res = pipeline.audit(str(repo), Settings("k", "https://x", "auto", 200, tmp_path), nexus=Triage(),
                         run_dir=tmp_path / "run", emit=lambda *a, **k: events.append(k), exploit=False)
    assert res["candidates"] == 1 and res["stack"]["warning"]
    assert any(e.get("step") == "map" and e.get("status") == "done" for e in events)


def test_tooling_only_root_manifest_is_dropped_when_apps_are_found(tmp_path):
    pkg(tmp_path, {"prettier": "^3", "husky": "^9"})            # a monorepo root with tooling only
    pkg(tmp_path, {"@nestjs/core": "^10"}, "server")
    d = detect(tmp_path)
    assert [a["path"] for a in d["apps"]] == ["server"]
    assert d["message"] == "Detected NestJS (TypeScript) in server: fully supported"


def test_run_summary_carries_the_unsupported_message(tmp_path):
    from proofpatch import pipeline
    from proofpatch.config import Settings
    from proofpatch.server import summarize
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/x\n")
    res = pipeline.audit(str(repo), Settings("k", "https://x", "auto", 200, tmp_path), nexus=NoNexus(),
                         run_dir=tmp_path / "run")
    assert "not supported yet" in summarize(res)["unsupported"]


def test_php_source_files_are_detected_without_a_composer_manifest(tmp_path):
    (tmp_path / "index.php").write_text("<?php\nuse Illuminate\\Http\\Request;\n")
    d = detect(tmp_path)
    assert [(a["framework"], a["language"], a["support"]) for a in d["apps"]] == [("Laravel", "PHP", "full")]
    (tmp_path / "index.php").write_text("<?php\necho 1;\n")
    d = detect(tmp_path)
    assert [(a["framework"], a["language"], a["support"]) for a in d["apps"]] == [("Other PHP", "PHP", "none")]


def test_laravel_hints_do_not_match_non_php_source(tmp_path):
    (tmp_path / "tool.py").write_text('ROUTE_EXAMPLE = "Route::get"\n')
    d = detect(tmp_path)
    assert d["apps"] == []  # a Python string is not Laravel
