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


def test_detect_spec_js_default_is_unchanged(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"express": "^4"}}')
    (tmp_path / "server.js").write_text("app.listen(3100)")
    assert detect_spec(tmp_path).lang == "js" and detect_spec(tmp_path).port == 3100
