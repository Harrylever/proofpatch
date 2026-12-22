"""Python targets in the sandbox: spec detection, app discovery, ports and the default Dockerfile."""
import pytest

from proofpatch.sandbox import SandboxError, _guess_python_port, detect_spec, python_app_dir, python_entry

FASTAPI_MAIN = (
    "import sqlite3\nfrom fastapi import FastAPI\nfrom pydantic import BaseModel\n\n"
    "app = FastAPI()\n\nclass Login(BaseModel):\n    username: str\n\n"
    "@app.post('/login')\ndef login(login: Login):\n    return {}\n"
)
FLASK_APP = (
    "import sqlite3\nfrom flask import Flask, request, jsonify\n\n"
    "app = Flask(__name__)\n\n@app.post('/login')\ndef login():\n    return jsonify({})\n"
)


def test_detect_spec_python_fastapi_repo(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "requirements.txt").write_text("fastapi==0.115\nuvicorn\n")
    spec = detect_spec(tmp_path, lang="python")
    assert (spec.lang, spec.port, spec.label) == ("python", 8000, tmp_path.name)
    assert spec.env["PORT"] == "8000" and spec.env["HOME"] == "/tmp"
    assert "FastAPI" in spec.notes


def test_detect_spec_python_flask_repo(tmp_path):
    (tmp_path / "app.py").write_text(FLASK_APP)
    (tmp_path / "requirements.txt").write_text("flask>=3\n")
    spec = detect_spec(tmp_path, lang="python")
    assert (spec.lang, spec.port) == ("python", 5000) and "Flask" in spec.notes


def test_python_entry_preferred_files_and_variable_names(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("from flask import Flask\napp = Flask(__name__)\n")
    assert python_entry(tmp_path, "flask") == ("app", "app")
    d = tmp_path / "src"
    d.mkdir()
    (d / "api.py").write_text("from fastapi import FastAPI\napi = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("api", "api")  # app dir is src/ (the entry's folder)


def test_python_app_in_a_subdirectory(tmp_path):
    (tmp_path / "backend" / "app").mkdir(parents=True)
    (tmp_path / "backend" / "requirements.txt").write_text("fastapi\nuvicorn\n")
    (tmp_path / "backend" / "app" / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "frontend").mkdir()
    assert python_app_dir(tmp_path) == tmp_path / "backend"
    assert python_entry(tmp_path, "fastapi") == ("app.main", "app")
    assert detect_spec(tmp_path, lang="python").port == 8000


def test_guess_python_port_sources(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN.replace(
        "app = FastAPI()", "app = FastAPI()\nif __name__ == '__main__':\n    uvicorn.run(app, port=9001)"))
    assert _guess_python_port(tmp_path, "fastapi") == 9001
    (tmp_path / "app.py").write_text(
        "import os\nPORT = int(os.environ.get('PORT', '5002'))\nfrom flask import Flask\n"
        "app = Flask(__name__)\napp.run(port=5003)\n")
    assert _guess_python_port(tmp_path, "flask") == 5003
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\nEXPOSE 7000\n")
    assert _guess_python_port(tmp_path, "fastapi") == 7000


def test_python_spec_without_an_entry_point_says_so(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi\n")
    (tmp_path / "helpers.py").write_text("x = 1\n")
    with pytest.raises(SandboxError, match="could not find a FastAPI app instance"):
        detect_spec(tmp_path, lang="python")


def test_factory_only_flask_app_is_not_started(tmp_path):
    # routes inside an app factory are mapped, but the sandbox starts a module-level instance
    (tmp_path / "requirements.txt").write_text("flask\n")
    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\n\n"
        "def create_app():\n"
        "    app = Flask(__name__)\n"
        "    @app.route('/login')\n"
        "    def login():\n"
        "        return request.args.get('q')\n"
        "    return app\n")
    assert python_entry(tmp_path, "flask") is None
    with pytest.raises(SandboxError, match="could not find a Flask app instance") as exc:
        detect_spec(tmp_path, lang="python")
    assert "app factory" in str(exc.value)


def test_factory_only_fastapi_app_is_not_started(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi\n")
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\n\n"
        "def create_app():\n"
        "    app = FastAPI()\n"
        "    return app\n")
    assert python_entry(tmp_path, "fastapi") is None
    with pytest.raises(SandboxError, match="could not find a FastAPI app instance"):
        detect_spec(tmp_path, lang="python")


def test_module_level_app_inside_a_top_level_block_still_starts(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n"
        "if True:\n"
        "    app = Flask(__name__)\n")
    assert python_entry(tmp_path, "flask") == ("app", "app")


def test_annotated_module_level_app_still_starts(tmp_path):
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app: FastAPI = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("main", "app")


def test_deeply_nested_expression_in_an_unrelated_file_does_not_abort_discovery(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "helpers.py").write_text("value = " + "+".join(["1"] * 20000) + "\n")
    assert python_entry(tmp_path, "fastapi") == ("main", "app")


def test_pep695_type_statement_does_not_hide_the_app(tmp_path):
    # parsed by tree-sitter, so the host Python grammar (3.11 worker, 3.12+ syntax) does not matter
    (tmp_path / "main.py").write_text("type Route = str\n" + FASTAPI_MAIN)
    assert python_entry(tmp_path, "fastapi") == ("main", "app")


def test_other_library_flask_call_is_not_an_entry(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask\n")
    (tmp_path / "app.py").write_text("import other_lib\napp = other_lib.Flask(__name__)\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("from flask import Flask\napp = Flask(__name__)\n")
    assert python_entry(tmp_path, "flask") == ("src.main", "app")


def test_module_level_app_inside_a_loop_still_starts(tmp_path):
    (tmp_path / "app.py").write_text("from fastapi import FastAPI\nfor _ in (0,): app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "app")


def test_module_level_app_inside_a_match_case_still_starts(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "match 1:\n"
        "    case 1:\n"
        "        app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "app")


def test_main_guard_binding_is_not_started(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "if __name__ == '__main__':\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") is None


def test_if_false_binding_is_skipped_but_its_else_is_scanned(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "if False:\n"
        "    app = FastAPI()\n"
        "else:\n"
        "    server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


def test_try_handlers_are_scanned_before_else(tmp_path):
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\n\n"
        "try:\n"
        "    import optional_extension\n"
        "except ImportError:\n"
        "    app = FastAPI()\n"
        "else:\n"
        "    alternate = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("main", "app")


def test_chained_assignment_to_the_app_is_found(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n"
        "application = \\\n"
        "app = Flask(__name__)\n")
    assert python_entry(tmp_path, "flask") == ("app", "app")


def test_main_guard_with_an_identifier_named_main_is_not_skipped(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "__main__ = __name__\n"
        "if __name__ == __main__:\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "app")


def test_elif_false_body_is_skipped_but_later_alternatives_are_scanned(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "if False:\n"
        "    app = FastAPI()\n"
        "elif False:\n"
        "    other = FastAPI()\n"
        "else:\n"
        "    server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


def test_module_level_app_from_a_factory_call_is_started(tmp_path):
    # the classic Flask pattern: create_app() defines the app, `app = create_app()` exposes it at import
    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\n\n"
        "def create_app():\n"
        "    app = Flask(__name__)\n"
        "    @app.route('/login')\n"
        "    def login():\n"
        "        return request.args.get('q')\n"
        "    return app\n\n"
        "app = create_app()\n")
    assert python_entry(tmp_path, "flask") == ("app", "app")


def test_module_level_call_to_a_helper_that_does_not_return_the_app_is_not_an_entry(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n\n"
        "def create_app():\n"
        "    app = Flask(__name__)\n"
        "    return app\n\n"
        "def other():\n"
        "    return None\n\n"
        "app = other()\n")
    assert python_entry(tmp_path, "flask") is None


def test_parenthesized_main_guard_binding_is_not_started(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "if (__name__ == '__main__'):\n"
        "    app = FastAPI()\n"
        "server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


@pytest.mark.parametrize("cond", ["''", '""', "0.0"])
def test_constant_falsy_condition_bindings_are_not_started(tmp_path, cond):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        f"if {cond}:\n"
        "    app = FastAPI()\n"
        "server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


def test_interpolated_string_condition_is_not_treated_as_falsy(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "if f'{1}':\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "app")


def test_factory_with_a_non_app_return_path_is_not_used(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n\n"
        "def create_app(enabled=False):\n"
        "    if enabled:\n"
        "        return FastAPI()\n"
        "    return None\n\n"
        "app = create_app()\n"
        "server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


def test_async_factory_call_is_not_used(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n\n"
        "async def create_app():\n"
        "    return FastAPI()\n\n"
        "app = create_app()\n"
        "server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


def test_else_after_a_constant_truthy_if_is_not_scanned(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "if True:\n"
        "    pass\n"
        "else:\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") is None


def test_alternatives_after_a_constant_truthy_elif_are_not_scanned(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "if unknown:\n"
        "    pass\n"
        "elif True:\n"
        "    pass\n"
        "else:\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") is None


def test_while_false_body_is_not_scanned(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "while False:\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") is None


def test_for_over_empty_list_body_is_not_scanned_but_its_else_is(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "for _ in []:\n"
        "    app = FastAPI()\n"
        "else:\n"
        "    server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


@pytest.mark.parametrize("cond", ["0x0", "0b0", "0o0", "0_0", "00"])
def test_non_decimal_zero_conditions_are_falsy(tmp_path, cond):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        f"if {cond}:\n"
        "    app = FastAPI()\n"
        "server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


@pytest.mark.parametrize("cond", ["[*[]]", "{**{}}"])
def test_unpacking_conditions_are_not_assumed_truthy(tmp_path, cond):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        f"if {cond}:\n"
        "    pass\n"
        "else:\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "app")


def test_comment_only_container_condition_is_falsy(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "if [  # nothing here\n"
        "]:\n"
        "    pass\n"
        "else:\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "app")


def test_factory_with_a_trailing_comment_is_still_used(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n\n"
        "def create_app():\n"
        "    return FastAPI()  # configured app\n\n"
        "app = create_app()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "app")


def test_factory_returning_a_reassigned_non_app_name_is_not_used(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n\n"
        "def create_app():\n"
        "    app = Flask(__name__)\n"
        "    app = None\n"
        "    return app\n\n"
        "app = create_app()\n"
        "server = Flask(__name__)\n")
    assert python_entry(tmp_path, "flask") == ("app", "server")


def test_decorated_factory_is_not_trusted(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n\n"
        "def noop(f):\n"
        "    return lambda: None\n\n"
        "@noop\n"
        "def create_app():\n"
        "    return FastAPI()\n\n"
        "app = create_app()\n"
        "server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


def test_factory_definition_in_a_skipped_branch_is_not_used(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n\n"
        "if False:\n"
        "    def create_app():\n"
        "        return FastAPI()\n"
        "else:\n"
        "    def create_app():\n"
        "        return None\n\n"
        "app = create_app()\n"
        "server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


def test_factory_redefined_by_a_non_factory_is_not_used(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n\n"
        "def create_app():\n"
        "    return FastAPI()\n\n"
        "def create_app():\n"
        "    return None\n\n"
        "app = create_app()\n"
        "server = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "server")


def test_truthy_inner_elif_keeps_an_enclosing_else(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "flag = False\n"
        "if flag:\n"
        "    if False:\n"
        "        pass\n"
        "    elif True:\n"
        "        pass\n"
        "else:\n"
        "    app = FastAPI()\n")
    assert python_entry(tmp_path, "fastapi") == ("app", "app")


def test_detect_spec_js_default_is_unchanged(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"express": "^4"}}')
    (tmp_path / "server.js").write_text("app.listen(3100)")
    assert detect_spec(tmp_path).lang == "js" and detect_spec(tmp_path).port == 3100


# --- the default Dockerfile and prepared-image ownership ------------------------------------

from proofpatch.sandbox import default_dockerfile  # noqa: E402


def test_python_dockerfile_requirements_and_uvicorn_added_when_missing(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "requirements.txt").write_text("fastapi==0.115\n")
    df = default_dockerfile(tmp_path, lang="python")
    assert df.startswith("FROM python:3.12-slim")
    assert "RUN pip install --no-cache-dir -r requirements.txt uvicorn" in df
    assert 'CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]' in df
    assert "USER 65534:65534" in df


def test_python_dockerfile_does_not_duplicate_uvicorn(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "requirements.txt").write_text("fastapi\nuvicorn[standard]==0.30\n")
    df = default_dockerfile(tmp_path, lang="python")
    assert "-r requirements.txt\n" in df and "requirements.txt uvicorn" not in df


def test_python_dockerfile_flask_and_subdirectory(tmp_path):
    (tmp_path / "backend" / "app").mkdir(parents=True)
    (tmp_path / "backend" / "requirements.txt").write_text("flask\n")
    (tmp_path / "backend" / "app" / "main.py").write_text(FLASK_APP)
    df = default_dockerfile(tmp_path, lang="python")
    assert "WORKDIR /app/backend" in df and "RUN pip install --no-cache-dir -r requirements.txt" in df
    assert "COPY . /app" in df
    assert 'CMD ["python", "-m", "flask", "--app", "app.main:app", "run", "--host", "0.0.0.0", "--port", "5000"]' in df


def test_python_dockerfile_without_manifest_installs_the_framework(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    assert "RUN pip install --no-cache-dir fastapi uvicorn" in default_dockerfile(tmp_path, lang="python")


def test_python_dockerfile_pyproject_installs_the_app(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo-api"\n')
    df = default_dockerfile(tmp_path, lang="python")
    assert df.index("COPY . /app") < df.index("RUN pip install --no-cache-dir .")
    assert detect_spec(tmp_path, lang="python").label == "demo-api"


def test_prebuilt_python_target_uses_numeric_chown(tmp_path, monkeypatch):
    from proofpatch import sandbox
    from proofpatch.sandbox import Sandbox, TargetSpec
    calls = []
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k: calls.append(a) or
                        type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    src = tmp_path / "src"
    src.mkdir()
    spec = TargetSpec("fastapi", 8000, prebuilt={"image": "proofpatch/cache:x", "workdir": "/app",
                                                  "user": "65534", "chown": "65534:65534"})
    Sandbox(src, spec, tag="p1").build()
    df = (tmp_path / "src.proofpatch.Dockerfile").read_text()
    assert "COPY --chown=65534:65534 . /app" in df and "USER 65534" in df


def test_run_exploits_python_only_uses_the_python_spec(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text(FASTAPI_MAIN)
    (repo / "requirements.txt").write_text("fastapi\nuvicorn\n")
    seen = {}

    class FakeSandbox:
        def __init__(self, src, spec, *a, **k):
            seen["spec"] = spec

        def __enter__(self): return self

        def __exit__(self, *a): ...

    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: {
        "finding_id": f["path"]["id"], "confirmed": False, "proof": None, "attempts": []})
    ing = IngestResult(root=repo, files=["main.py"], truncated=False)
    finding = {"path": {"id": "PY", "lang": "python", "method": "POST", "route": "/login", "file": "main.py",
                        "sink": {"kind": "sql", "call": "execute", "line": 3, "file": ""}},
               "exploitable": True, "parsed": True, "score": 9, "vuln_type": "sql"}
    pipeline.run_exploits([finding], ing, object(), tmp_path / "run", top=1)
    assert seen["spec"].lang == "python" and seen["spec"].port == 8000


# --- demo targets and prepared-target entries ------------------------------------------------

from pathlib import Path as _Path  # noqa: E402

ROOT = _Path(__file__).resolve().parents[2]


def test_demo_python_targets_are_detected_and_prepared():
    from proofpatch import targets
    t = targets.match("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-fastapi")
    assert t is not None and t.key == "vuln-fastapi"
    assert t.prebuilt() == {"image": "proofpatch/cache:vuln-fastapi", "workdir": "/app",
                            "user": "65534", "chown": "65534:65534"}
    assert targets.match("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-flask").key == "vuln-flask"
    fa = detect_spec(ROOT / "targets" / "vuln-fastapi", lang="python")
    assert (fa.lang, fa.port, fa.label) == ("python", 8000, "vuln-fastapi")
    fl = detect_spec(ROOT / "targets" / "vuln-flask", lang="python")
    assert (fl.lang, fl.port, fl.label) == ("python", 5000, "vuln-flask")


# --- final review fixes ----------------------------------------------------------------------

def test_default_dockerfile_follows_the_chosen_language_not_repo_contents(tmp_path):
    # C1: a mixed repo without a Dockerfile must build the Node image when the pipeline chose JS
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"express": "^4"}}')
    (tmp_path / "server.js").write_text("app.listen(3000)")
    (tmp_path / "ml").mkdir()
    (tmp_path / "ml" / "requirements.txt").write_text("fastapi\nuvicorn\n")
    (tmp_path / "ml" / "main.py").write_text(FASTAPI_MAIN)
    assert default_dockerfile(tmp_path).startswith("FROM node:22-slim")
    assert default_dockerfile(tmp_path, lang="python").startswith("FROM python:3.12-slim")
    # a stray import in a JS repo must not turn its build into a Python one (or raise)
    (tmp_path / "ml").rename(tmp_path / "tools")
    (tmp_path / "tools" / "requirements.txt").unlink()
    (tmp_path / "tools" / "main.py").write_text("import flask\n")
    assert default_dockerfile(tmp_path).startswith("FROM node:22-slim")


def test_sandbox_build_writes_the_dockerfile_for_the_spec_language(tmp_path, monkeypatch):
    from proofpatch import sandbox
    from proofpatch.sandbox import Sandbox, TargetSpec
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k:
                        type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    src = tmp_path / "src"
    src.mkdir()
    (src / "package.json").write_text('{"name": "x", "dependencies": {"express": "^4"}}')
    (src / "ml").mkdir()
    (src / "ml" / "requirements.txt").write_text("fastapi\nuvicorn\n")
    (src / "ml" / "main.py").write_text(FASTAPI_MAIN)
    Sandbox(src, TargetSpec("x", 3000, lang="js"), tag="l1").build()
    assert not (src / "Dockerfile").exists()
    assert (tmp_path / "src.generated.Dockerfile").read_text().startswith("FROM node:22-slim")


def test_python_dockerfile_ignores_comments_when_checking_for_uvicorn(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "requirements.txt").write_text("fastapi\n# served with uvicorn in prod\n")
    df = default_dockerfile(tmp_path, lang="python")
    assert "RUN pip install --no-cache-dir -r requirements.txt uvicorn" in df


def test_python_dockerfile_copies_the_repo_before_installing_requirements(tmp_path):
    # `-r requirements/base.txt` and `-e .` need the rest of the repo present when pip runs
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "requirements").mkdir()
    (tmp_path / "requirements" / "base.txt").write_text("fastapi\nuvicorn\n")
    (tmp_path / "requirements.txt").write_text("-r requirements/base.txt\n")
    df = default_dockerfile(tmp_path, lang="python")
    assert df.index("COPY . /app") < df.index("RUN pip install --no-cache-dir -r requirements.txt")


def test_run_exploits_uses_the_mapped_candidate_language_not_the_triaged_subset(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult
    seen = {}

    class FakeSandbox:
        def __init__(self, *a, **k): raise AssertionError("no sandbox should start for the triaged-only Python subset")

    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: seen.setdefault("tried", []).append(f["path"]["id"]) or {})
    py = {"path": {"id": "PY", "lang": "python", "method": "POST", "route": "/login", "file": "ml/main.py",
                   "sink": {"kind": "sql", "call": "db.execute", "line": 3, "file": ""}},
          "exploitable": True, "parsed": True, "score": 9, "vuln_type": "sql"}
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    out = pipeline.run_exploits([py], ing, object(), tmp_path / "r", top=1, python_only=False)
    assert "tried" not in seen and "Python findings" in out["error"]


def test_a_mixed_repo_without_javascript_keeps_a_sandbox_for_a_language_it_has():
    from types import SimpleNamespace

    from proofpatch.pipeline import pick_lang

    def pick(*langs):
        return pick_lang([SimpleNamespace(lang=x) for x in langs])

    assert pick("python", "go") == pick("go", "python") == "python"  # Go support must not move a Python repo
    assert pick("go", "php") == "php"
    assert pick("go", "js") == pick("js", "python", "go") == "js"
    assert pick("go") == "go" and pick() == "js"


# --- CodeRabbit review on PR #30 ---------------------------------------------------------------

def test_entry_outside_the_manifest_dir_uses_the_entrys_own_directory(tmp_path):
    # root main.py defines the app; docs/requirements.txt is unrelated to where the code lives
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "requirements.txt").write_text("fastapi\nuvicorn\n")
    assert python_app_dir(tmp_path) == tmp_path
    assert python_entry(tmp_path, "fastapi") == ("main", "app")
    df = default_dockerfile(tmp_path, lang="python")
    assert "WORKDIR /app\n" in df
    assert "RUN pip install --no-cache-dir -r docs/requirements.txt\n" in df
    assert 'CMD ["python", "-m", "uvicorn", "main:app"' in df


def test_package_manifest_keeps_the_package_importable(tmp_path):
    # app/__init__.py is the package itself: the import base is the parent, even with app/requirements.txt
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    (tmp_path / "app" / "requirements.txt").write_text("fastapi\nuvicorn\n")
    assert python_app_dir(tmp_path) == tmp_path
    assert python_entry(tmp_path, "fastapi") == ("app", "app")
    df = default_dockerfile(tmp_path, lang="python")
    assert "WORKDIR /app\n" in df
    assert "RUN pip install --no-cache-dir -r app/requirements.txt\n" in df
    assert 'CMD ["python", "-m", "uvicorn", "app:app"' in df


def test_uvicorn_behind_an_environment_marker_is_not_counted(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "requirements.txt").write_text('fastapi\nuvicorn>=0.30; sys_platform == "win32"\n')
    df = default_dockerfile(tmp_path, lang="python")
    assert "RUN pip install --no-cache-dir -r requirements.txt uvicorn" in df


def test_pyproject_fastapi_app_gets_uvicorn_installed(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo-api"\ndependencies = ["fastapi>=0.115"]\n')
    df = default_dockerfile(tmp_path, lang="python")
    assert "RUN pip install --no-cache-dir . uvicorn" in df
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo-api"\ndependencies = ["fastapi", "uvicorn[standard]"]\n')
    df = default_dockerfile(tmp_path, lang="python")
    assert "RUN pip install --no-cache-dir .\n" in df and "RUN pip install --no-cache-dir . uvicorn" not in df
