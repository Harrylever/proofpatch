# Python Proving and Fixing in the Sandbox — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Python-only repo (FastAPI or Flask) runs the full seven-step pipeline: exploit proven in the Docker sandbox, patched, and the same exploit re-fired and shown to fail — with two new demo targets proven, fixed and added to the gallery and prepared public targets.

**Architecture:** `sandbox.py` learns a Python `TargetSpec` and a Python default Dockerfile (app discovery, port, uvicorn/flask runner); `pipeline.py` stops diverting Python-only repos to `plan_leads` and passes its language decision into `detect_spec`; `exploit.py` and `patch.py` pick a language-aware system prompt and accept `.py` edits; `pymapper.py` gains a route list for context; two demo targets, prepared-target entries, frontend text, gallery runs and docs complete it.

**Tech Stack:** Python 3.11+, uv/pytest, tree-sitter-python, Docker (`python:3.12-slim`, `node:22-slim` probe), FastAPI/Flask demo apps, Next.js frontend (text-only change), bash prepare scripts, GitHub Actions YAML.

**Spec:** `docs/superpowers/specs/2026-12-18-python-sandbox-design.md` (read it first; this plan argues from it).

## Global Constraints

- Deadline: submit Sunday 20 Dec 2026 (Lagos time). Existing JavaScript/TypeScript/NestJS/NodeGoat behaviour must be unchanged.
- Backend tests: `cd backend && uv run pytest` (offline; no Docker or Nexus needed). Frontend: `cd frontend && bun run lint && bun run build` (bun only, never npm).
- Python base image `python:3.12-slim`; app user/group `65534:65534` (no `app` user exists; Debian's group is `nogroup`); `ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp`.
- Default ports: FastAPI 8000, Flask 5000. `ENV` passed to the app: `PORT`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, `HOME=/tmp`.
- Patches may edit only source files: `JS_EXTS | {".py"}`; never `Dockerfile`, `requirements.txt`, `pyproject.toml`, `Pipfile`, `setup.py`.
- Language authority: `py_only = bool(ranked) and all(f["path"].get("lang") == "python" for f in ranked)` over **mapped candidates**; `detect_spec(src, lang="python" if py_only else "js")`.
- The mixed-repo skip note must contain the words `Python findings` (the frontend step-rail regex keys on it).
- Commit after every task with the repo's message style (imperative, short). Do not push.

## Review Focus

1. **Repo with the app in a subfolder** (`backend/requirements.txt`, `backend/app/main.py`, no root manifest): module must be `app.main`, `WORKDIR /app/backend`, `COPY . /app` keeps the repo root at `/app`, install reads `backend/requirements.txt`. A wrong guess here fails the build or starts nothing.
2. **Mixed repo whose only exploitable leads are Python** (e.g. `package.json` with express plus a FastAPI app): `py_only` is computed from all mapped candidates, so the run must use the JS sandbox and leave Python leads unproven — never fire a Python plan at a Node app.
3. **Manifest-less FastAPI/Flask repo**: detection falls back to imports, so the default Dockerfile must `pip install fastapi uvicorn` (or `flask`) or the container dies on import.
4. **`requirements.txt` that already lists `uvicorn`** (or pins it): the FastAPI install line must not duplicate it; when absent it must add `uvicorn`.
5. **Patch safety for Python repos**: edits naming `requirements.txt`, `pyproject.toml` or `Dockerfile` are refused with `PatchError("...only change source files...")`; a `.py` edit applies and its diff is generated.

---

### Task 1: Python target spec, app discovery and port (`sandbox.py`)

**Files:**
- Modify: `backend/proofpatch/sandbox.py`
- Test: `backend/tests/test_python_sandbox.py` (create)

**Interfaces:**
- Consumes: existing `TargetSpec`, `SandboxError` in `sandbox.py`.
- Produces:
  - `TargetSpec.lang: str = "js"` (new field, after `prebuilt`).
  - `python_app_dir(root: Path) -> Path`
  - `python_entry(root: Path, framework: str) -> tuple[str, str] | None` — `(module, var)`
  - `_guess_python_port(root: Path, framework: str) -> int`
  - `_py_framework(root: Path) -> str | None` — `"fastapi" | "flask" | None`
  - `python_spec(root: Path) -> TargetSpec` — raises `SandboxError` when no entry is found
  - `detect_spec(root: Path, lang: str = "js") -> TargetSpec` — when `lang == "python"` returns `python_spec(root)`; `lang == "js"` is today's code unchanged.

**Behaviour pinned:**
- `PY_SKIP_DIRS = {"tests", "test", "migrations", "__pycache__", ".venv", "venv", "node_modules", ".git", "site-packages", "dist", "build", ".pytest_cache"}`.
- `_py_framework`: check manifests `requirements.txt`, `pyproject.toml`, `Pipfile`, `setup.py` (any dir within depth 3, skipping `PY_SKIP_DIRS`) for `fastapi` then `flask` using the boundary regex from `detect.py` (`(^|[\s"'\[,])fastapi([\s=<>~!\[;,"']|$)`, case-insensitive); if no manifest mentions either, scan `.py` files (first 300) for `from fastapi import` / `import fastapi` then `from flask import` / `import flask`. FastAPI wins if both.
- `python_app_dir`: shallowest dir (depth ≤ 3, skipping `PY_SKIP_DIRS`) holding a manifest that mentions fastapi or flask; else the parent of the file `python_entry` finds; else `root`.
- `python_entry`: over `.py` files under `root` (skipping `PY_SKIP_DIRS`), regex `^\s*([A-Za-z_]\w*)\s*=\s*(?:fastapi\.)?FastAPI\s*\(` for `"fastapi"` or `^\s*([A-Za-z_]\w*)\s*=\s*(?:flask\.)?Flask\s*\(` for `"flask"` (MULTILINE). Candidate files ranked relative to the app dir: `main.py`, `app.py`, `server.py`, `api.py`, `asgi.py`, `wsgi.py`, `app/main.py`, `src/main.py`, `src/app.py`, then others by `(depth, path)`. Module = path relative to app dir, `.py` dropped, `/` → `.`; `__init__.py` directly in the app dir is the package itself (`app/__init__.py` with app dir `app` → `app`), and a trailing `/__init__` is stripped (`app/api/__init__.py` → `app.api`).
- `_guess_python_port`: (1) `EXPOSE n` in `root/Dockerfile`; (2) in the entry file then other `.py` files under the app dir: `(?:uvicorn\.run|app\.run|application\.run)\s*\([^)]*\bport\s*=\s*(\d{4,5})`, then `(?:environ\.get|getenv)\s*\(\s*['"]PORT['"]\s*,\s*['"]?(\d{4,5})`; (3) `8000` for fastapi, `5000` for flask.
- `python_spec`: `label` = `[project]` `name` from `pyproject.toml` if present else `root.name`; `port` as above; `env={"PORT": str(port), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", "HOME": "/tmp"}`; `lang="python"`; `notes=f"The app is a Python {framework name} app."` (`FastAPI` / `Flask`); `health_path="/"`; `cmd=[]`.
- Error text when no entry: `could not find a FastAPI app instance (for example \`app = FastAPI()\`) in this repo to start` (Flask likewise).

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_python_sandbox.py`

```python
from pathlib import Path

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
    (tmp_path / "main.py").write_text(FASTAPI_MAIN.replace("app = FastAPI()", "app = FastAPI()\nif __name__ == '__main__':\n    uvicorn.run(app, port=9001)"))
    assert _guess_python_port(tmp_path, "fastapi") == 9001
    (tmp_path / "app.py").write_text("import os\nPORT = int(os.environ.get('PORT', '5002'))\nfrom flask import Flask\napp = Flask(__name__)\napp.run(port=5003)\n")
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
```

- [ ] **Step 2: Run tests, expect ImportError/failure**

Run: `cd backend && uv run pytest tests/test_python_sandbox.py -v`

- [ ] **Step 3: Implement in `backend/proofpatch/sandbox.py`**

Add `lang: str = "js"` to `TargetSpec`; add `PY_SKIP_DIRS`, `_py_framework`, `python_app_dir`, `python_entry`, `_guess_python_port`, `python_spec`; change `detect_spec(root: Path, lang: str = "js")` to return `python_spec(root)` when `lang == "python"` before the NodeGoat check. Walk directories with a small depth-bounded helper so depth 3 and `PY_SKIP_DIRS` are honoured.

- [ ] **Step 4: Run tests, expect PASS**

Run: `cd backend && uv run pytest tests/test_python_sandbox.py tests/test_sandbox_generic.py tests/test_exploit.py -q`

- [ ] **Step 5: Commit**

```bash
git add backend/proofpatch/sandbox.py backend/tests/test_python_sandbox.py
git commit -m "Detect a Python target spec: app dir, entry module, port"
```

---

### Task 2: Python default Dockerfile, COPY_SKIP and numeric chown

**Files:**
- Modify: `backend/proofpatch/sandbox.py`
- Modify: `backend/proofpatch/targets.py` (AllowedTarget chown + prebuilt)
- Test: `backend/tests/test_python_sandbox.py`

**Interfaces:**
- Consumes: Task 1's `_py_framework`, `python_app_dir`, `python_entry`, `_guess_python_port`.
- Produces:
  - `default_dockerfile(root: Path) -> str` — returns the Python template when `_py_framework(root)` is not None, else today's Node template.
  - `_python_dockerfile(root: Path, framework: str) -> str` — raises `SandboxError` if `python_entry` is None.
  - `AllowedTarget.chown: str = ""`; `AllowedTarget.prebuilt() -> {"image", "workdir", "user", "chown"}` with `chown = self.chown or f"{self.user}:{self.user}"`.
  - `Sandbox.build` prebuilt path writes `COPY --chown={pre['chown']} . {pre['workdir']}` and `USER {pre['user']}` (NodeGoat/Node targets unchanged: `node:node` / `node`).

**Behaviour pinned — Python template** (`rel` = app dir relative to root, `prefix` = `""` if app dir is root else `f"{rel}/"`):

```
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app/{rel}
<install>
COPY . /app
USER 65534:65534
CMD <runner JSON>
```

- requirements branch (app dir has `requirements.txt`): `<install>` is `COPY {prefix}requirements.txt ./` + `RUN pip install --no-cache-dir -r requirements.txt` + (` uvicorn` appended for FastAPI when `uvicorn` is not already in the file, case-insensitive).
- pyproject branch (app dir has `pyproject.toml`, no requirements.txt): `COPY . /app` comes first, then `RUN pip install --no-cache-dir .` (WORKDIR is the app dir, so `.` is the app).
- no manifest branch: `RUN pip install --no-cache-dir fastapi uvicorn` (FastAPI) or `RUN pip install --no-cache-dir flask` (Flask), before `COPY . /app`.
- runner: FastAPI `["python", "-m", "uvicorn", f"{module}:{var}", "--host", "0.0.0.0", "--port", str(port)]`; Flask `["python", "-m", "flask", "--app", f"{module}:{var}", "run", "--host", "0.0.0.0", "--port", str(port)]` — serialised with `json.dumps`.
- `COPY_SKIP` gains `__pycache__`, `.venv`, `venv`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.tox`, `*.pyc`.
- A repo with its own Dockerfile is untouched (existing `Sandbox.build` branch).

- [ ] **Step 1: Add failing tests**

```python
from proofpatch.sandbox import default_dockerfile

def test_python_dockerfile_requirements_and_uvicorn_added_when_missing(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "requirements.txt").write_text("fastapi==0.115\n")
    df = default_dockerfile(tmp_path)
    assert df.startswith("FROM python:3.12-slim")
    assert "RUN pip install --no-cache-dir -r requirements.txt uvicorn" in df
    assert 'CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]' in df
    assert "USER 65534:65534" in df

def test_python_dockerfile_does_not_duplicate_uvicorn(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "requirements.txt").write_text("fastapi\nuvicorn[standard]==0.30\n")
    df = default_dockerfile(tmp_path)
    assert "-r requirements.txt\n" in df and "requirements.txt uvicorn" not in df

def test_python_dockerfile_flask_and_subdirectory(tmp_path):
    (tmp_path / "backend" / "app").mkdir(parents=True)
    (tmp_path / "backend" / "requirements.txt").write_text("flask\n")
    (tmp_path / "backend" / "app" / "main.py").write_text(FLASK_APP)
    df = default_dockerfile(tmp_path)
    assert "WORKDIR /app/backend" in df and "COPY backend/requirements.txt ./" in df
    assert "COPY . /app" in df
    assert 'CMD ["python", "-m", "flask", "--app", "app.main:app", "run", "--host", "0.0.0.0", "--port", "5000"]' in df

def test_python_dockerfile_without_manifest_installs_the_framework(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    assert "RUN pip install --no-cache-dir fastapi uvicorn" in default_dockerfile(tmp_path)

def test_python_dockerfile_pyproject_installs_the_app(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI_MAIN)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo-api"\n')
    df = default_dockerfile(tmp_path)
    assert df.index("COPY . /app") < df.index("RUN pip install --no-cache-dir .")
    assert detect_spec(tmp_path, lang="python").label == "demo-api"

def test_prebuilt_python_target_uses_numeric_chown(tmp_path, monkeypatch):
    from proofpatch import sandbox
    from proofpatch.sandbox import Sandbox, TargetSpec
    calls = []
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k: calls.append(a) or
                        type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    src = tmp_path / "src"; src.mkdir()
    spec = TargetSpec("fastapi", 8000, prebuilt={"image": "proofpatch/cache:x", "workdir": "/app",
                                                  "user": "65534", "chown": "65534:65534"})
    Sandbox(src, spec, tag="p1").build()
    df = (tmp_path / "src.proofpatch.Dockerfile").read_text()
    assert "COPY --chown=65534:65534 . /app" in df and "USER 65534" in df
```

- [ ] **Step 2: Run tests, expect failure**

- [ ] **Step 3: Implement** `_python_dockerfile`, language dispatch in `default_dockerfile`, `COPY_SKIP` additions, `AllowedTarget.chown`/`prebuilt()`, `Sandbox.build` prebuilt line.

- [ ] **Step 4: Run** `cd backend && uv run pytest tests/test_python_sandbox.py tests/test_exploit.py tests/test_sandbox_generic.py -q` — PASS (the existing `test_prepared_target_builds_from_its_image_with_no_network` must still pass).

- [ ] **Step 5: Commit** `git commit -m "Add the Python default Dockerfile and numeric-uid prepared builds"`

---

### Task 3: Pipeline gate removal and `detect.py` support level

**Files:**
- Modify: `backend/proofpatch/pipeline.py`, `backend/proofpatch/detect.py`
- Test: `backend/tests/test_python_mapper.py`, `backend/tests/test_detect.py`, `backend/tests/test_python_sandbox.py`

**Interfaces:**
- Consumes: `detect_spec(root, lang=...)` from Task 1.
- Produces:
  - `pipeline.MIXED_PYTHON_NOTE = 'Python findings stay "found, not yet proven" in a repo that also has JavaScript findings: the sandbox runs the JavaScript app'`
  - `run_exploits(...)` unchanged signature; computes `py_only` over `ranked`, filters accordingly, calls `detect_spec(src, lang="python" if py_only else "js")` inside the `try`.
  - `detect.py`: `PY_FRAMEWORKS` fastapi/flask and the two `SOURCE_HINTS` entries become `"full"`; `SUPPORTED_TEXT = "proofpatch maps Express, NestJS, FastAPI and Flask (all proven and fixed in a sandbox)"`.

**Behaviour pinned:**
- `audit`: delete the `python_only` branch and `PYTHON_SKIP`; `exploit and mode == "full"` always calls `run_exploits`.
- `run_exploits`: `py_only = bool(ranked) and all(f["path"].get("lang") == "python" for f in ranked)`; `exploitable = [f for f in ranked if f["parsed"] and f["exploitable"] and (py_only or f["path"].get("lang") != "python")]`. If not `py_only` and some exploitable finding is Python, set `out["note"] = MIXED_PYTHON_NOTE`; if that leaves `targets` empty, set `out["error"] = MIXED_PYTHON_NOTE` instead of `_nothing_to_prove`. Move `src = copy_source(...)`, `spec = detect_spec(src, lang=...)`, `spec.prebuilt = prebuilt`, `out["sandbox"] = ...` and the `emit("step", step="exploit", status="start", ...)` inside the existing `try:` (before `with host`); `step` is already `"exploit"` there, so a discovery/build error is recorded on the exploit step and verify/patch are marked skipped by the existing `except`.
- `detect.py` level messages: `full` → `"fully supported"`; keep `map` key text for future levels; `none` unchanged.

- [ ] **Step 1: Update tests**
  - In `backend/tests/test_python_mapper.py`, replace `test_python_repo_is_triaged_but_never_sent_to_the_node_sandbox` with `test_python_only_repo_runs_in_the_python_sandbox(tmp_path, monkeypatch)`: a `FakeSandbox` recording `spec.lang`; `FakeNexus` triage says exploitable and exploit returns a marker plan; after `pipeline.audit(str(REPO / "py_fastapi"), settings, mode="full", exploit=True, patch=True, ...)` assert the sandbox got `lang == "python"` (monkeypatch `pipeline.prove` to return a not-confirmed record so no real patch runs, or let `scripted_nexus` replies cover it). Keep `test_mixed_repo_sends_only_js_findings_to_the_sandbox` as is; add `test_mixed_repo_with_only_python_leads_never_fires_them_at_the_js_sandbox` (ranked = one JS finding not exploitable + one exploitable Python finding → `tried == []` and `MIXED_PYTHON_NOTE` in `out["error"]`).
  - In `backend/tests/test_detect.py`: `test_fastapi_is_map_only` → `test_fastapi_and_flask_are_fully_supported` expecting `"full"`; `test_source_imports_are_a_fallback_without_a_manifest` expects `"full"`.
  - Add in `test_python_sandbox.py`: a `run_exploits` test that monkeypatches `pipeline.copy_source` and `pipeline.Sandbox`/`pipeline.prove` and asserts `detect_spec` was called with `lang="python"` for a Python-only ranked list (assert on the `TargetSpec` captured by the fake sandbox).

- [ ] **Step 2: Run** `cd backend && uv run pytest tests/test_python_mapper.py tests/test_detect.py tests/test_python_sandbox.py -q` — new tests fail.

- [ ] **Step 3: Implement** the pipeline and detect changes above.

- [ ] **Step 4: Run the full backend suite** `cd backend && uv run pytest -q` — all PASS (fix any other test that asserted the old "map" text or Python skip).

- [ ] **Step 5: Commit** `git commit -m "Run Python-only repos through the sandbox pipeline"`

---

### Task 4: Language-aware exploit prompt and Python context

**Files:**
- Modify: `backend/proofpatch/exploit.py`, `backend/proofpatch/pymapper.py`
- Test: `backend/tests/test_exploit.py`, `backend/tests/test_python_mapper.py`

**Interfaces:**
- Consumes: `_Repo`, `mounts()`, `full_prefixes()`, `_File.objs`, `_str`, `_kwarg`, `_pos`, `_t`, `_line`, `_join` in `pymapper.py`.
- Produces:
  - `pymapper.PyRoute(NamedTuple)`: `method: str`, `full_path: str`, `file: str`, `line: int`.
  - `pymapper.python_routes(sources: dict[str, bytes]) -> list[PyRoute]` — every decorated route on a known app/router/blueprint, including safe ones (shares a `_iter_routes(repo)` generator extracted from `map_python`'s decorator loop; `map_python` uses the same generator).
  - `exploit.system(lang: str = "js") -> str`: `SYSTEM` for JS; for `"python"`, `SYSTEM + " " + PYTHON_NOTE`.
  - `exploit.PYTHON_NOTE` text (exact): `"The target is a Python app (FastAPI or Flask): FastAPI parses JSON bodies (Pydantic models or dict), Flask routes may read JSON or urlencoded forms; sqlite3 execute() runs one statement at a time, so no stacked queries; to make the server compute a marker for code injection send an expression such as 7*191 and expect 1337, or in a shell $(echo $((7*191)))."` (prefix `SYSTEM` unchanged for JS tests).
  - `prove(...)` and `plan_only(...)` call `system(finding["path"].get("lang", "js"))` instead of `SYSTEM` (and the retry uses `system(...) + STRICT`).
  - `build_context`: `SETUP_RE` extended with `FastAPI\(|Flask\(|include_router|register_blueprint|add_middleware|uvicorn\.run|app\.run\(|sqlite3\.connect|create_engine|BaseModel|CORS\(|Blueprint\(`; route section runs `discover(RepoIndex(js_files))` on non-`.py` files and `python_routes({rel: bytes for rel in py_files})` on `.py` files, formatting both as `"{method} {full_path}  ({file}:{line})"`.

- [ ] **Step 1: Write failing tests**
  - `test_python_mapper.py`: `python_routes({"main.py": b"from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef h(): return {}\n@app.post('/login')\ndef l(): return {}\n"})` returns both `("GET", "/health")` and `("POST", "/login")`; a router with `include_router(prefix=...)` gets the full path.
  - `test_exploit.py`: `system("python")` contains `"Python"` and `"FastAPI"` and `"sqlite3"`; `system("js")` equals `SYSTEM`; `build_context` on a FastAPI fixture (tmp dir with `main.py` containing `app = FastAPI()`, `@app.post('/login')`, `sqlite3.connect(...)`) includes `"POST /login"` and `"FastAPI()"`.

- [ ] **Step 2: Run** `cd backend && uv run pytest tests/test_exploit.py tests/test_python_mapper.py -q` — new tests fail.

- [ ] **Step 3: Implement** `PyRoute`/`python_routes`/`_iter_routes` in `pymapper.py`; `PYTHON_NOTE`/`system()` and context changes in `exploit.py`.

- [ ] **Step 4: Run** the two test files — PASS.

- [ ] **Step 5: Commit** `git commit -m "Make the exploit prompt and context Python-aware"`

---

### Task 5: Python edits and patch prompt

**Files:**
- Modify: `backend/proofpatch/patch.py`
- Test: `backend/tests/test_patch.py`

**Interfaces:**
- Consumes: `JS_EXTS` from `ingest.py`.
- Produces:
  - `SOURCE_EXTS = JS_EXTS | {".py"}`; `_safe` checks `p.suffix not in SOURCE_EXTS`.
  - `patch.PYTHON_NOTE` text (exact): `"This app is Python (FastAPI or Flask): fix the root cause the standard way (parameterized queries with placeholders such as ? for sqlite3 or %s for psycopg, argument lists or shlex.quote instead of os.system/shell=True, int() or an allowlist instead of eval/exec on input)."`; `patch.system(lang: str = "js") -> str` returns `SYSTEM` or `SYSTEM + " " + PYTHON_NOTE`.
  - `patch_and_reprove` uses `sys_prompt = system(finding["path"].get("lang", "js"))` for both `nexus.chat("patch", ...)` and `nexus.chat("patch_retry", ...)` calls.

- [ ] **Step 1: Failing tests** in `backend/tests/test_patch.py`

```python
def test_python_source_edits_apply_and_non_source_is_refused(tmp_path):
    (tmp_path / "main.py").write_text("sql = f\"SELECT * FROM users WHERE name = '{name}'\"\n")
    (tmp_path / "requirements.txt").write_text("fastapi\n")
    texts = apply_edits(tmp_path, [{"file": "main.py",
                                    "find": "sql = f\"SELECT * FROM users WHERE name = '{name}'\"",
                                    "replace": "sql = \"SELECT * FROM users WHERE name = ?\""}])
    assert "name = ?" in (tmp_path / "main.py").read_text() and "a/main.py" in unified_diff(texts)
    with pytest.raises(PatchError, match="only change source files"):
        apply_edits(tmp_path, [{"file": "requirements.txt", "find": "fastapi", "replace": "evil"}])

def test_patch_prompt_is_python_aware():
    from proofpatch.patch import PYTHON_NOTE, SYSTEM, system
    assert system("js") == SYSTEM and system("python") == SYSTEM + " " + PYTHON_NOTE
    assert "placeholder" in system("python").lower() and "Python" in system("python")
```

- [ ] **Step 2: Run** `cd backend && uv run pytest tests/test_patch.py -q` — new tests fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `tests/test_patch.py tests/test_exploit.py -q` — PASS.
- [ ] **Step 5: Commit** `git commit -m "Allow Python source edits and a Python fix prompt"`

---

### Task 6: Demo targets, prepared-target entries and scripts

**Files:**
- Create: `targets/vuln-fastapi/{main.py,requirements.txt,Dockerfile,README.md}`, `targets/vuln-flask/{app.py,requirements.txt,Dockerfile,README.md}`
- Modify: `backend/proofpatch/targets.py`, `scripts/public_prepare.sh`, `scripts/prepare_images.sh`, `.github/workflows/deploy-worker.yml`
- Test: `backend/tests/test_python_sandbox.py`, `backend/tests/test_worker_deploy.py`

**Interfaces:**
- Consumes: `AllowedTarget` with `chown` from Task 2; `detect_spec(..., lang="python")` from Task 1.
- Produces:
  - `targets.ALLOWED` gains two entries: `key="vuln-fastapi"`, `label="FastAPI app"`, `urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-fastapi",)`, `path=REPO_ROOT/"targets"/"vuln-fastapi"`, `workdir="/app"`, `user="65534"`, `chown="65534:65534"`; and the Flask twin `key="vuln-flask"`, `label="Flask app"`, url `.../targets/vuln-flask`.
  - `targets.ready(t)` returns `(t.path / "package.json").is_file() or (t.path / "requirements.txt").is_file() or (t.path / "pyproject.toml").is_file()` and `image_ready(t)`.

**Demo app content (mirror `targets/vuln-express/server.js`):**
- `vuln-fastapi/main.py`: `sqlite3.connect(":memory:")` seeded with `alice/correct-horse/user` and `admin/s3cret-admin-pw/admin`; `app = FastAPI()`; `GET /health` → `{"ok": True}`; `class Login(BaseModel): username: str; password: str`; `POST /login` builds `sql = f"SELECT id, username, role FROM users WHERE username = '{login.username}' AND password = '{login.password}'"`, runs `db.execute(sql).fetchall()`, returns 401 `{"error": "invalid credentials"}` when empty, else `{"ok": True, "users": [...]}` (dicts with id/username/role), 500 `{"error": str(e)}` on exception.
- `vuln-fastapi/requirements.txt`: `fastapi==0.115.*` and `uvicorn==0.30.*` (plain lines). `Dockerfile`: `FROM python:3.12-slim`, `ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp`, `WORKDIR /app`, `COPY requirements.txt ./`, `RUN pip install --no-cache-dir -r requirements.txt`, `COPY main.py ./`, `USER 65534:65534`, `EXPOSE 8000`, `CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]`. `README.md` one paragraph like vuln-express's ("Deliberately vulnerable: SQL injection on `POST /login`. Fixture for the proofpatch demo. Written fresh for this project. Never deploy it.").
- `vuln-flask/app.py`: same schema and users; `app = Flask(__name__)`; `GET /health`; `POST /login` reads `data = request.get_json(silent=True) or {}`, same f-string SQL via `sqlite3` `db.execute(sql).fetchall()`, returns `jsonify(...)` 401/200/500 with the same shapes. `requirements.txt`: `flask==3.0.*`. `Dockerfile`: `python:3.12-slim`, same ENV/WORKDIR/install, `COPY app.py ./`, `USER 65534:65534`, `EXPOSE 5000`, `CMD ["python", "-m", "flask", "--app", "app:app", "run", "--host", "0.0.0.0", "--port", "5000"]`.
- `scripts/public_prepare.sh`: pull `python:3.12-slim` with the base images; build `proofpatch/cache:vuln-fastapi` and `proofpatch/cache:vuln-flask`; `check()` takes four args `key dir workdir owner` and writes `COPY --chown=$owner . $workdir` + `USER ${owner%%:*}`; calls become `check vuln-express targets/vuln-express /app node:node`, `check vuln-nest targets/vuln-nest /app node:node`, `check nodegoat workdir/nodegoat /home/node/app node:node`, `check vuln-fastapi targets/vuln-fastapi /app 65534:65534`, `check vuln-flask targets/vuln-flask /app 65534:65534`.
- `scripts/prepare_images.sh`: pull `python:3.12-slim`; build `proofpatch/vuln-fastapi:latest` and `proofpatch/vuln-flask:latest`; include `python` in the final `docker images | grep -E` line.
- `.github/workflows/deploy-worker.yml` health check: expected names tuple becomes `("vuln-express", "vuln-nest", "vuln-fastapi", "vuln-flask", "NodeGoat")`.

- [ ] **Step 1: Failing tests**
  - `test_python_sandbox.py`: `targets.match("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-fastapi")` → `key == "vuln-fastapi"`; `.prebuilt()` equals `{"image": "proofpatch/cache:vuln-fastapi", "workdir": "/app", "user": "65534", "chown": "65534:65534"}`; `detect_spec(REPO/"targets"/"vuln-fastapi", lang="python")` gives port 8000 and label `"vuln-fastapi"` (the directory name; the targets have no pyproject); `detect_spec(...vuln-flask..., lang="python")` port 5000; `detect.py` reports both as `full` (extend `test_detect.py` or here).
  - `test_worker_deploy.py`: a test that reads `deploy-worker.yml` and asserts each name in `targets.ALLOWED` keys (or at least `vuln-fastapi`, `vuln-flask`) appears in the health-check expected list.

- [ ] **Step 2: Run** those tests — fail.
- [ ] **Step 3: Create the target files and update scripts/workflow/targets.py.**
- [ ] **Step 4: Run** `cd backend && uv run pytest -q` — PASS.
- [ ] **Step 5: Build the images locally** `docker build -q -t proofpatch/vuln-fastapi:latest targets/vuln-fastapi && docker build -q -t proofpatch/vuln-flask:latest targets/vuln-flask` — both succeed.
- [ ] **Step 6: Commit** `git commit -m "Add FastAPI and Flask demo targets and prepare them for the public worker"`

---

### Task 7: Frontend support text

**Files:**
- Modify: `frontend/src/components/stack-badge.tsx`, `frontend/src/components/step-rail.tsx`

**Interfaces:**
- `SUPPORTED` entries for FastAPI and Flask become `support: "full"`; `home.tsx` already renders `full` as "proven and fixed".
- `step-rail.tsx` skip-note regex becomes `/Python findings|no sandbox in this mode/` (the old `/Python apps/` text no longer exists; pasted/reason-mode notes keep "No sandbox here", the mixed-repo note gets the same label).

- [ ] **Step 1: Edit the two files** (text only; no layout or style changes).
- [ ] **Step 2: Verify** `cd frontend && bun run lint && bun run build` — both pass.
- [ ] **Step 3: Commit** `git commit -m "Show FastAPI and Flask as fully supported in the UI"`

---

### Task 8: Real runs, gallery entries and docs

**Files:**
- Create: `gallery/<run-id>/` for each demo target run (copy of `events.jsonl`, `result.json`, `report.md`, `routing.jsonl`)
- Modify: `README.md`, `docs/DEPLOY.md`, `BUILD_LOG.md`

**Interfaces:**
- Consumes: everything above; `.env` holds the Fireworks key (`cd backend && uv run python -m proofpatch audit ...` reads it); Docker is running locally.

- [ ] **Step 1: Run FastAPI demo target end to end**
  ```bash
  cd backend && uv run python -m proofpatch audit ../targets/vuln-fastapi --patch --events \
    --label https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-fastapi
  ```
  Expect `result.json`: `exploit.proven.confirmed == true`, `exploit.patch.fixed == true`, the diff touches `main.py` only. If the model fails twice, read the run's `attempts` feedback and fix the bug in the pipeline (not the target's vulnerability).

- [ ] **Step 2: Run Flask demo target end to end** (same command with `vuln-flask` and its URL). Expect the same.

- [ ] **Step 3: Copy both run folders into `gallery/`** (only the four replay files: `events.jsonl`, `result.json`, `report.md`, `routing.jsonl`), keeping the run-id directory names.

- [ ] **Step 4: Generic-Dockerfile check** — copy each target to a scratch dir **without** its Dockerfile, run the same `audit --patch --events --label "generic fastapi (no Dockerfile)"` (and flask) from that copy; confirm the generated default Dockerfile builds, starts, proves and fixes. Do not add these to the gallery. Also re-run `uv run python -m proofpatch audit ../targets/vuln-express --patch` (or `--top 1`) to confirm the JS path still proves and fixes.

- [ ] **Step 5: Update docs**
  - `README.md`: Limits first bullet → Python FastAPI and Flask are mapped, triaged, proven and fixed; note mixed JS+Python repos keep the JS sandbox, app-factory and Django are not supported; saved-runs paragraph lists the two new gallery runs; CLI examples add `audit ../targets/vuln-fastapi --patch` and `audit ../targets/vuln-flask --patch`; prepared targets sentence lists them.
  - `docs/DEPLOY.md`: prepared targets list and offline-check output line (`vuln-fastapi: builds offline`, `vuln-flask: builds offline`).
  - `BUILD_LOG.md`: one entry under the current day describing the Python sandbox support, targets and gallery runs.

- [ ] **Step 6: Full verification** `cd backend && uv run pytest -q` and `cd frontend && bun run lint && bun run build` — all pass.
- [ ] **Step 7: Commit** `git add gallery targets README.md docs/DEPLOY.md BUILD_LOG.md && git commit -m "Add Python demo runs to the gallery and document Python sandbox support"`

---

## Self-review notes

- Spec coverage: spec §1 → Tasks 1–2; §2 → Tasks 4–5; §3 → Task 3; §4 → Task 6; §5 → Task 8; frontend call → Task 7; testing section → tests in Tasks 1–6 plus Task 8 integration.
- Known follow-up outside this plan: pushing to `main` triggers the deploy workflow, which runs `public_prepare.sh` in the Railway sandbox (needs internet there); if the deploy fails on the new targets, re-run it from the Actions tab after checking the build log.
