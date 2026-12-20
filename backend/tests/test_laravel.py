"""Laravel (PHP): routes, request input and risky calls map into the same candidate paths."""
import json
from pathlib import Path

import pytest

from proofpatch.detect import detect
from proofpatch.ingest import collect_files
from proofpatch.mapper import map_repo
from proofpatch.phpmapper import map_php, php_routes
from proofpatch.sandbox import SandboxError, default_dockerfile, detect_spec

TARGET = Path(__file__).resolve().parents[2] / "targets" / "vuln-laravel"


def found(files):
    return {(p.method, p.route, p.sink.kind, p.sink.tainted) for p in map_php(files)}


def test_laravel_routes_controllers_groups_and_guards():
    files = {
        "routes/web.php": b"""<?php
use Illuminate\\Support\\Facades\\Route;
use App\\Http\\Controllers\\UserController;
Route::get('/users/{id}', [UserController::class, 'show']);
Route::post('/run', function (Request $request) {
    shell_exec('echo ' . $request->input('cmd'));
});
Route::prefix('admin')->middleware('auth')->group(function () {
    Route::post('/exec', [UserController::class, 'exec']);
});
Route::get('/legacy', 'App\\Http\\Controllers\\UserController@show');
Route::match(['get', 'post'], '/multi', [UserController::class, 'show']);
Route::any('/any', [UserController::class, 'show']);
""",
        "app/Http/Controllers/UserController.php": b"""<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
class UserController {
    public function show(Request $request, $id) {
        $q = $request->query('q');
        return DB::raw("SELECT * FROM users WHERE id = $q");
    }
    public function exec(Request $request) {
        $name = request('name');
        exec("ls " . $name);
    }
}
""",
    }
    paths = map_php(files)
    got = {(p.method, p.route, p.sink.kind, p.sink.tainted) for p in paths}
    assert ("GET", "/users/{id}", "sql", True) in got
    assert ("POST", "/run", "shell", True) in got              # closure handler in routes/web.php
    assert ("POST", "/admin/exec", "shell", True) in got        # prefix + group
    assert ("GET", "/legacy", "sql", True) in got               # 'Controller@method' string
    assert ("GET", "/multi", "sql", True) in got and ("POST", "/multi", "sql", True) in got
    assert ("ANY", "/any", "sql", True) in got
    guarded = next(p for p in paths if p.route == "/admin/exec")
    assert guarded.guards == ["auth"]
    assert guarded.file == "app/Http/Controllers/UserController.php" and guarded.lang == "php"
    assert sorted((r.method, r.full_path) for r in php_routes(files)) == [
        ("ANY", "/any"), ("GET", "/legacy"), ("GET", "/multi"), ("GET", "/users/{id}"),
        ("POST", "/admin/exec"), ("POST", "/multi"), ("POST", "/run")]


def test_api_routes_get_the_api_prefix_and_resources_expand():
    files = {
        "bootstrap/app.php": b"<?php\nreturn Application::configure(basePath: dirname(__DIR__))\n"
                             b"    ->withRouting(web: __DIR__.'/../routes/web.php', api: __DIR__.'/../routes/api.php')\n"
                             b"    ->create();\n",
        "routes/api.php": b"<?php\nRoute::apiResource('items', 'App\\Http\\Controllers\\ItemController');\n",
        "app/Http/Controllers/ItemController.php": b"""<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
class ItemController {
    public function index() { return DB::table('items')->whereRaw('name = ' . $_GET['n'])->get(); }
    public function store(Request $request) { $d = $request->all(); return eval($d['code']); }
    public function show($id) { return DB::select('SELECT * FROM items WHERE id = ?', [$id]); }
}
""",
    }
    got = found(files)
    assert ("GET", "/api/items", "sql", True) in got
    assert ("POST", "/api/items", "eval", True) in got
    assert not any(r.startswith("/api/items/{id}") for _, r, _, _ in got)  # bound parameter: no path


def test_laravel_sinks_and_inputs():
    files = {
        "routes/web.php": b"<?php\nRoute::get('/s', 'S@go');\n",
        "app/Http/Controllers/S.php": b"""<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
class S {
    public function go(Request $request) {
        $a = $request->header('x-a');
        DB::statement("DELETE FROM t WHERE a = " . $a);
        unserialize($_POST['blob']);
        $f = request()->input('file');
        file_get_contents('/data/' . $f);
        $r = $request['r'];
        DB::select('SELECT * FROM t WHERE id = ?', [$r]);
    }
}
""",
    }
    got = found(files)
    assert ("GET", "/s", "sql", True) in got
    assert ("GET", "/s", "eval", True) in got
    assert ("GET", "/s", "path", True) in got


def test_vuln_laravel_target_is_detected_and_mapped():
    d = detect(TARGET)
    assert d["supported"] and [(a["framework"], a["language"], a["support"]) for a in d["apps"]] == [("Laravel", "PHP", "full")]
    ing = collect_files(TARGET, 200)
    assert "routes/api.php" in ing.files and "app/Http/Controllers/UserController.php" in ing.files
    got = {(p.method, p.route, p.sink.kind, p.sink.tainted, p.lang) for p in map_repo(ing.root, ing.files)}
    assert ("GET", "/api/users/search", "sql", True, "php") in got
    assert ("POST", "/api/ping", "shell", True, "php") in got


def test_other_php_projects_are_not_supported(tmp_path):
    (tmp_path / "composer.json").write_text(json.dumps({"require": {"symfony/console": "^7"}}))
    d = detect(tmp_path)
    assert not d["supported"] and [(a["framework"], a["language"], a["support"]) for a in d["apps"]] == [("PHP", "PHP", "none")]


def test_laravel_sandbox_spec_and_dockerfile(tmp_path):
    (tmp_path / "artisan").write_text("<?php\n")
    (tmp_path / "composer.json").write_text('{"name": "acme/shop"}')
    spec = detect_spec(tmp_path, lang="php")
    assert (spec.lang, spec.port, spec.label) == ("php", 8000, "acme/shop")
    assert spec.env["DB_CONNECTION"] == "sqlite" and spec.env["APP_KEY"].startswith("base64:")
    assert any(t.startswith("/app/bootstrap/cache") for t in spec.tmpfs)
    df = default_dockerfile(tmp_path, "php")
    assert "php artisan migrate --force" in df and "composer install" in df


def test_php_project_without_artisan_says_so(tmp_path):
    (tmp_path / "composer.json").write_text("{}")
    with pytest.raises(SandboxError, match="artisan"):
        detect_spec(tmp_path, lang="php")


def test_php_only_repo_runs_in_the_php_sandbox(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult

    seen = {}

    class FakeSandbox:
        def __init__(self, src, spec, *a, **k):
            seen["lang"] = spec.lang

        def __enter__(self): return self

        def __exit__(self, *a): ...

    (tmp_path / "artisan").write_text("<?php\n")
    (tmp_path / "composer.json").write_text('{"name": "acme/shop"}')
    finding = {"path": {"id": "P", "lang": "php", "method": "GET", "route": "/api/users/search", "file": "x.php",
                        "sink": {"kind": "sql", "call": "DB::select", "line": 14, "file": "x.php"}},
               "exploitable": True, "parsed": True, "score": 9, "vuln_type": "sql"}
    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: {"finding_id": "P", "confirmed": False, "proof": None, "attempts": []})
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    pipeline.run_exploits([finding], ing, object(), tmp_path / "r", top=1)
    assert seen["lang"] == "php"


def test_mixed_php_and_js_repo_keeps_php_findings_unproven(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult

    class FakeSandbox:
        def __init__(self, *a, **k): ...
        def __enter__(self): return self
        def __exit__(self, *a): ...

    def finding(fid, lang):
        return {"path": {"id": fid, "lang": lang, "method": "GET", "route": "/x", "file": "x",
                         "sink": {"kind": "sql", "call": "c", "line": 1, "file": "x"}},
                "exploitable": True, "parsed": True, "score": 9, "vuln_type": "sql"}

    tried = []
    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: tried.append(f["path"]["id"]) or {
        "finding_id": f["path"]["id"], "confirmed": False, "proof": None, "attempts": []})
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    out = pipeline.run_exploits([finding("PHP", "php"), finding("JS", "js")], ing, object(), tmp_path / "r", top=1)
    assert tried == ["JS"] and "PHP findings" in out["note"]


def test_laravel_in_a_subdirectory_installs_and_copies_there(tmp_path):
    app = tmp_path / "backend"
    app.mkdir()
    (app / "artisan").write_text("<?php\n")
    (app / "composer.json").write_text('{"name": "acme/shop"}')
    spec = detect_spec(tmp_path, lang="php")
    assert spec.env["SESSION_DRIVER"] == "file"  # sessions survive between proof requests (tmpfs)
    assert any(t.startswith("/app/backend/storage/framework/sessions") for t in spec.tmpfs)
    df = default_dockerfile(tmp_path, "php").splitlines()
    assert "WORKDIR /app/backend" in df
    assert "COPY backend/composer.json ./" in df and "COPY . /app" in df  # not /app/backend/backend
    assert any("composer install" in line for line in df)


def test_every_mapped_php_path_carries_a_stable_fingerprint():
    """The evidence contract expects a fingerprint on every finding, PHP included; the Laravel
    gallery run (20261220-200940-7374) is the regression this guards."""
    files = {
        "routes/web.php": b"""<?php
use Illuminate\\Support\\Facades\\Route;
Route::get('/search', 'App\\Http\\Controllers\\UserController@search');
""",
        "app/Http/Controllers/UserController.php": b"""<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
class UserController {
    public function search(Request $request) {
        $q = $request->query('q');
        return DB::select("SELECT * FROM users WHERE name = '$q'");
    }
}
""",
    }
    first = map_php(files)
    assert first and all(p.fingerprint.startswith("f_") for p in first)
    # line numbers are not part of the fingerprint: adding a blank line keeps it the same
    shifted = {k: (v.replace(b"class UserController {", b"class UserController {\n\n") if k.endswith("UserController.php") else v)
               for k, v in files.items()}
    assert [p.fingerprint for p in map_php(shifted)] == [p.fingerprint for p in first]
