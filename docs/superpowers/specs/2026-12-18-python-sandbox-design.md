# Python proving and fixing in the sandbox

**Date:** 2026-12-18
**Status:** approved approach (user: "Lets go with 1. Generic Python support. Yes FastAPI + Flask + demo targets also added to gallery")
**Scope:** `backend/proofpatch/`, `backend/tests/`, `targets/`, `scripts/`, `gallery/`, `.github/workflows/deploy-worker.yml`, a small `frontend/` text update (stack badge and skip note), README / BUILD_LOG / docs.

**Builder-check calls settled in this revision** (flagged "call" below): the Python app may live in a
subdirectory (e.g. `backend/app/main.py` with `backend/requirements.txt`); the pipeline's mapped
candidates decide the language and are passed into `detect_spec` so the two cannot disagree; a
manifest-less FastAPI/Flask repo pip-installs the detected framework; the frontend's hard-coded
support levels are updated with the backend.

## Intent and why

Today Python (FastAPI, Flask) is mapped and triaged, then stops: the pipeline sends Python-only
repos to `plan_leads` with a "the sandbox runs Node apps only" note, and `run_exploits` filters
Python leads out. The build plan had this on the cut list; the user chose to lift it so a Python
repo gets the same seven-step run as Express/NestJS: exploit proven in the Docker sandbox, minimal
patch, same exploit re-fired and shown to fail.

## Goals

- A Python-only repo whose candidates are FastAPI or Flask runs through the full sandbox flow:
  generic Dockerfile (when the repo has none), app startup, exploit proof (marker or judged),
  patch, re-prove with the normal-use check — the same guarantees as Node.
- Two new demo targets, `targets/vuln-fastapi` and `targets/vuln-flask` (SQL injection on
  `POST /login`, mirroring `vuln-express`), proven and fixed end to end, recorded as gallery runs,
  and added as prepared targets so the public worker can run them offline.
- Existing JavaScript, NestJS and NodeGoat behaviour is unchanged.

## Non-goals

- Django, Starlette, Tornado, aiohttp and the other Python frameworks stay `none` in `detect.py`.
- Mixed JS + Python repos keep today's behaviour: the JS app runs in the sandbox and Python leads
  stay "found, not yet proven". A repo whose mapped candidates are all Python runs Python.
- No app-factory (`create_app()`) support; only module-level `app = FastAPI(...)` / `app = Flask(...)`
  instances (the same shape the mapper recognizes as route origins).
- No lockfile pinning for pip; `pip install -r requirements.txt` (or `pip install .` for a PEP 621
  `pyproject.toml`) is enough for the sandbox.

## Approaches

1. **Generic Python support + demo targets (chosen).** Sandbox learns Python specs and a default
   Dockerfile; patch and exploit prompts become language-aware; demo targets and gallery runs.
   The only option that makes "paste any FastAPI/Flask repo" true.
2. **Demo target first, generic later.** Smaller, but generic Python repos would still stop at
   "found, not yet proven". Rejected by the user.
3. **Hold until after submission.** Rejected by the user.

## Design

### 1. Python target spec (`sandbox.py`)

- `TargetSpec` gains `lang: str = "js"` (`"python"` for Python specs), so exploit/patch can pick
  their stack prompt from the spec or the finding (`path["lang"]`).
- **Call: the pipeline decides the language and tells `detect_spec`.** `detect_spec(root, lang="js")`
  takes the language chosen by `pipeline.run_exploits` from the same mapped candidates it filters
  on (`py_only = bool(paths) and all(p.lang == "python" for p in paths)`, the same rule `audit`
  already used for `python_only`), so the spec and the finding filter can never disagree. With
  `lang="js"` the Node behaviour is byte-for-byte today's (NodeGoat profile, express/nest deps,
  generic Node fallback). With `lang="python"` it goes straight to `python_spec(root)`.
- **Call: the app may live in a subdirectory.** `python_app_dir(root)` picks the shallowest
  directory (within depth 3, skipping tests/migrations/venvs/`node_modules`/`__pycache__`) that has
  a manifest mentioning fastapi/flask, else the directory of the entry-point file, else the root.
  The build context stays the repo root (`COPY . .`), `WORKDIR` is `/app/<app dir>`, the install
  line reads that directory's manifest, and the entry module is computed relative to that
  directory (`backend/requirements.txt` + `backend/app/main.py` → `WORKDIR /app/backend`, module
  `app.main`). This covers the common `backend/` + `frontend/` layout at almost no extra cost.
- Python detection (only used when `lang="python"`): the same manifest/import signals `detect.py`
  uses — `fastapi` or `flask` in `requirements.txt` / `pyproject.toml` / `Pipfile` / `setup.py`,
  else `from fastapi import` / `from flask import` in `.py` files. FastAPI wins if both appear.
- `python_spec(root)`:
  - `label`: `[project].name` from pyproject, else `root.name`.
  - `port` via `_guess_python_port(root, framework)`: Dockerfile `EXPOSE` first; then an explicit
    `uvicorn.run(..., port=N)` / `app.run(..., port=N)`; then a `PORT` env default
    (`os.environ.get("PORT", 8000)` / `getenv("PORT", "8000")`); then the framework default
    (FastAPI 8000, Flask 5000).
  - `env`: `PORT`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, `HOME=/tmp` (read-only rootfs).
  - `cmd`: empty, so the image's own CMD runs (works for the demo targets' Dockerfiles and for the
    prepared cache images).
  - `notes`: framework name for the exploit prompt.
- `python_entry(root, framework) -> (module, var) | None`: regex for a module-level assignment
  `^\s*([A-Za-z_]\w*)\s*=\s*(FastAPI|Flask)\s*\(`. Files ranked: `main.py`, `app.py`, `server.py`,
  `api.py`, `asgi.py`, `wsgi.py`, `app/main.py`, `src/main.py`, `src/app.py`, then others by depth;
  skip tests, migrations, venvs, `node_modules`, `__pycache__`. Module path is the relative file
  without `.py` with `/` → `.` (`app/main.py` → `app.main`; `__init__.py` drops the suffix).
  If none is found, `detect_spec` raises `SandboxError` with a plain message ("could not find a
  FastAPI app instance (for example `app = FastAPI()`) to start"); `run_exploits` moves
  `detect_spec` inside its try block so this is recorded as a run error, not a crash.
- `default_dockerfile(root)` becomes language-aware. Python template:

  ```
  FROM python:3.12-slim
  ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
  WORKDIR /app
  <install>
  COPY . .
  USER 65534:65534
  CMD <runner>
  ```

  - install, from the app directory's manifest: `requirements.txt` → `COPY <dir>/requirements.txt ./`
    + `RUN pip install --no-cache-dir -r requirements.txt` (plus ` uvicorn` for FastAPI when uvicorn
    is not already listed, because it is our runner); else `pyproject.toml` → `COPY . .` +
    `RUN pip install --no-cache-dir .` (a Poetry/PDM pyproject that pip cannot install fails here
    with the normal build-error message); else **call:** no manifest at all → install the detected
    framework and its runner (`fastapi uvicorn` or `flask`), since detection found the imports but
    the slim image ships neither.
  - runner (FastAPI): `["python", "-m", "uvicorn", "<module>:<var>", "--host", "0.0.0.0", "--port", "<port>"]`.
  - runner (Flask): `["python", "-m", "flask", "--app", "<module>:<var>", "run", "--host", "0.0.0.0", "--port", "<port>"]`.
  - `USER 65534:65534` (`nobody`) because the slim image has no `app` user and the group is
    `nogroup`, so numeric ids are used; `HOME=/tmp` gives Python a writable home under `--read-only`.
- `COPY_SKIP` adds `__pycache__`, `.venv`, `venv`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`,
  `.tox`, `*.pyc`.
- A repo with its own Dockerfile keeps using it (as Node does); `EXPOSE` picks the port.
- The probe container is unchanged: it only speaks HTTP.

### 2. Exploit and patch prompts become stack-aware

- `exploit.py`: `SYSTEM` is split into the shared rules plus a stack paragraph chosen by language.
  The Python paragraph tells the model the target is FastAPI or Flask: FastAPI parses JSON bodies
  (Pydantic models / `dict`), Flask endpoints here read JSON or urlencoded forms; `sqlite3`
  `execute()` runs one statement at a time (no stacked queries); shell/code injection can make
  the server compute a marker (`7*191` → `1337`, or `$(echo $((7*191)))` in a shell); never
  destructive. `plan_only` and `prove` pass the finding's language.
- `exploit.py::build_context`: `SETUP_RE` also matches Python setup lines (`FastAPI(`, `Flask(`,
  `include_router`, `register_blueprint`, `add_middleware`, `uvicorn.run`, `app.run(`, `sqlite3.connect`,
  `create_engine`, `BaseModel`, `CORS(`); the routes section lists Python routes (all decorated
  routes from `pymapper`, including safe ones) alongside JS routes, instead of feeding `.py` files
  to the JS route discoverer.
- `patch.py`: `_safe` accepts `SOURCE_EXTS = JS_EXTS | {".py"}` (still never Dockerfile,
  requirements.txt, pyproject.toml or build files). The system prompt is chosen by language: the
  Python variant asks for the smallest root-cause fix in FastAPI/Flask code — placeholders
  (`?` for sqlite3, `%s` for psycopg) instead of string-built SQL, argument lists or
  `shlex.quote` instead of `os.system`, no `eval`/`exec` on input — with the same `check` contract
  (normal-use request steps + marker, validated on the original app first).

### 3. Pipeline

- `pipeline.audit`: drop the `python_only` branch that calls `plan_leads`; a Python-only repo
  goes to `run_exploits` like any other.
- `pipeline.run_exploits`: compute `py_only = bool(ranked) and all(f["path"].get("lang") == "python" for f in ranked)`
  over the mapped candidates (the authoritative rule, matching `audit`'s old `python_only`). If
  `py_only`, try the Python leads and call `detect_spec(src, lang="python")`; otherwise keep the
  current filter (Python leads in a mixed repo are not counted against `top` and stay unproven,
  with a skip note saying why) and call `detect_spec(src, lang="js")`.
  `detect_spec` moves inside the try so a "cannot start this app" error is recorded cleanly.
- `detect.py`: FastAPI and Flask support level `map` → `full`; `SUPPORTED_TEXT` and the per-level
  message text updated ("fully supported" for all four frameworks). `pipeline.PYTHON_SKIP` is
  replaced by a mixed-repo note.
- `ingest.py`: comment updates only (`SCAN_EXTS` already includes `.py`).
- **Call: frontend text follows the backend.** `frontend/src/components/stack-badge.tsx` lists
  FastAPI and Flask as `support: "map"`; they become `"full"` (so `home.tsx` shows "proven and
  fixed" in the supported list and the stack badge reads "Fully supported").
  `step-rail.tsx` maps any skip note matching `/Python apps/` to "No sandbox here"; the mixed-repo
  skip note is worded so it still matches (or the regex is updated), and pasted/reason-mode notes
  keep their label. No layout or design changes.

### 4. Demo targets and prepared targets

- `targets/vuln-fastapi/`: `main.py` (FastAPI + `sqlite3` in-memory, same users as `vuln-express`,
  `GET /health`, `POST /login` taking a Pydantic `Login` body and building the SQL with an
  f-string), `requirements.txt` (`fastapi`, `uvicorn`), `Dockerfile` (`python:3.12-slim`, pip
  install, `USER 65534:65534`, CMD uvicorn `main:app` on 8000), `README.md`.
- `targets/vuln-flask/`: `app.py` (Flask + `sqlite3`, `GET /health`, `POST /login` reading
  `request.get_json()`, f-string SQL), `requirements.txt` (`flask`), `Dockerfile` (CMD
  `python -m flask --app app run --host 0.0.0.0 --port 5000`), `README.md`.
- `targets.py`: both added to `ALLOWED` (labels "FastAPI app", "Flask app", GitHub tree URLs,
  `workdir="/app"`, `user="65534:65534"`). `ready(t)` accepts `package.json`, `requirements.txt`
  or `pyproject.toml` as the manifest.
- `scripts/public_prepare.sh`: pull `python:3.12-slim`; build `proofpatch/cache:vuln-fastapi` and
  `proofpatch/cache:vuln-flask`; the offline check takes the user so the Python targets use
  `--chown=65534:65534` / `USER 65534:65534`.
- `scripts/prepare_images.sh`: build the two new demo images alongside the Node ones.
- `.github/workflows/deploy-worker.yml`: the health check's expected target names gain
  `vuln-fastapi` and `vuln-flask`.
- `docs/DEPLOY.md` and README: prepared targets list, limits section (Python now proven and fixed;
  FastAPI/Flask; mixed repos note; app-factory and Django limits).

### 5. Gallery runs

Run both demo targets with the real key from `.env`, `--patch --events --label <their GitHub URL>`,
confirm the patch is fixed, and copy `runs/<id>/{events.jsonl,result.json,report.md,routing.jsonl}`
into `gallery/<id>/`. README's saved-runs paragraph lists them.

## Testing

- Unit (`backend/tests/test_python_sandbox.py`): `detect_spec(root, lang="python")` for a FastAPI
  repo and a Flask repo (label, port, env, `lang`); `detect_spec(root, lang="js")` unchanged;
  port detection from `EXPOSE`, `uvicorn.run(port=)`, `app.run(port=)`, `PORT` env default,
  framework default; `python_entry`/`python_app_dir` for root `main.py`, `app/main.py`,
  `src/app.py`, `backend/app/main.py` + `backend/requirements.txt`, custom variable name, Flask,
  `__init__.py`; default Dockerfile contents (base image, install line for requirements /
  pyproject / no manifest, runner CMD, user); no entry point → `SandboxError`; `patch._safe`
  accepts `.py` and rejects `requirements.txt` / `Dockerfile` / `pyproject.toml`; patch and exploit
  system prompts differ by language; `build_context` includes Python routes and setup lines.
- Update existing tests: `test_python_mapper.py` (the "never sent to the Node sandbox" test becomes
  "a Python-only repo runs in the Python sandbox spec"; mixed-repo test stays), `test_detect.py`
  (`map` → `full`), any `targets`/`deploy` tests.
- Integration (manual, Docker + Nexus): `audit ../targets/vuln-fastapi --patch --events` and
  `../targets/vuln-flask --patch --events` both prove and fix; one generic run of each target
  copied without its Dockerfile (default Dockerfile path) proves and fixes too; the existing
  `vuln-express` / `vuln-nest` runs still pass.
- Full `cd backend && uv run pytest` green.

## Constraints and risks

- Deadline: Sunday 20 Dec (Lagos). This is a scope addition; the JS flow must stay untouched and
  the new work is isolated to the paths above.
- App discovery (`module:var`) is the main failure mode for arbitrary repos; the design fails with
  a clear message rather than a bad build, and the demo targets cover the common layouts.
- Public-worker generic Python repos depend on the remote Railway sandbox build (existing
  `REMOTE_SANDBOX` path); the prepared demo targets run offline.
