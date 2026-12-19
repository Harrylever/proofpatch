"""The generic sandbox profile for a Node repo without its own Dockerfile (TypeScript starters)."""
import json

import pytest

from proofpatch import sandbox
from proofpatch.sandbox import (
    MONGO,
    Sandbox,
    TargetSpec,
    _guess_port,
    default_dockerfile,
    detect_spec,
)


def write_pkg(root, **pkg):
    (root / "package.json").write_text(json.dumps(pkg))


def test_default_dockerfile_builds_projects_with_a_build_script(tmp_path):
    write_pkg(tmp_path, scripts={"build": "tsc", "start": "node dist/server.js"},
              devDependencies={"typescript": "^5.6.0"})
    lines = default_dockerfile(tmp_path).splitlines()
    assert "RUN npm install --no-audit --no-fund" in lines  # dev dependencies, so tsc exists
    assert "RUN npm run build" in lines
    assert lines.index("COPY . .") < lines.index("RUN npm run build") < lines.index('CMD ["npm", "start"]')


def test_default_dockerfile_without_a_build_script_is_unchanged(tmp_path):
    write_pkg(tmp_path, scripts={"start": "node server.js"})
    df = default_dockerfile(tmp_path)
    assert "RUN npm install --omit=dev --no-audit --no-fund" in df
    assert "npm run build" not in df


def test_sandbox_build_writes_the_build_dockerfile_when_the_repo_has_none(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k: calls.append(a) or
                        type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    src = tmp_path / "src"
    src.mkdir()
    write_pkg(src, scripts={"build": "tsc", "start": "node dist/server.js"})
    Sandbox(src, TargetSpec("ts-app", 3001), tag="g1").build()
    # generated beside the source, never inside it (a patched copy must build the same way)
    assert not (src / "Dockerfile").exists()
    assert "RUN npm run build" in (tmp_path / "src.generated.Dockerfile").read_text()
    assert calls and calls[0][0] == "build"


def test_guess_port_reads_typescript_entry_files(tmp_path):
    (tmp_path / "src" / "config").mkdir(parents=True)
    (tmp_path / "src" / "config" / "env.ts").write_text("const config = { port: process.env.PORT || 3001 };")
    assert _guess_port(tmp_path) == 3001


def test_guess_port_reads_a_listen_call_in_a_typescript_server(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "server.ts").write_text("server.listen(4100, () => {});")
    assert _guess_port(tmp_path) == 4100


def test_detect_spec_ts_mongoose_project(tmp_path):
    write_pkg(tmp_path, name="ts-api", scripts={"build": "tsc", "start": "node dist/server.js"},
              dependencies={"express": "^4.21.0", "mongoose": "^8.10.1"})
    (tmp_path / "src" / "config").mkdir(parents=True)
    (tmp_path / "src" / "config" / "env.ts").write_text("export default { port: process.env.PORT || 3001 };")
    spec = detect_spec(tmp_path)
    assert spec.port == 3001
    assert spec.services == [MONGO]
    assert spec.env.get("MONGO_URI") == "mongodb://mongo:27017/app"


def test_zero_candidates_explains_that_there_was_nothing_to_prove(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import collect_files
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.js").write_text("const app = require('express')();\napp.get('/', (req, res) => res.send('ok'));\n")
    ing = collect_files(repo, 200)
    events = []
    out = pipeline.run_exploits([], ing, object(), tmp_path / "run", 3, emit=lambda *a, **k: events.append(k),
                                candidates=0)
    assert out["error"] == "no candidate path: no risky call reachable from user input was found"
    skipped = [e for e in events if e.get("status") == "skipped"]
    assert skipped and all("no candidate path" in e["reason"] for e in skipped)


def test_guess_port_handles_number_fallbacks_and_quoted_defaults(tmp_path):
    for code, expected in [
        ("const port = Number(process.env.PORT) || 4100;", 4100),   # Number(...) fallback
        ("const port = process.env.PORT ?? 4200;", 4200),           # nullish coalescing
        ("var port = normalizePort(process.env.PORT || '4300');", 4300),  # quoted, bin/www style
        ("app.listen(process.env.PORT || 4400);", 4400),
    ]:
        entry = tmp_path / f"src_{expected}"
        entry.mkdir()
        (entry / "server.ts").write_text(code)
        assert _guess_port(entry) == expected, code


def test_guess_port_reads_a_configured_listen_port(tmp_path):
    # the number lives in a config object, not next to listen() itself
    entry = tmp_path / "configured"
    (entry / "src").mkdir(parents=True)
    (entry / "src" / "server.ts").write_text("server.listen(config.port, () => {});")
    (entry / "src" / "config.ts").write_text("export default { port: 4500, dbPort: 5432 };")
    assert _guess_port(entry) == 4500


def test_generic_targets_get_port_set_so_env_port_apps_listen_where_probed(tmp_path):
    write_pkg(tmp_path, name="env-port-app", scripts={"start": "node server.js"},
              dependencies={"express": "^4.21.0"})
    (tmp_path / "server.js").write_text("const app = require('express')();\n"
                                        "app.listen(process.env.PORT || 3000);\n")
    spec = detect_spec(tmp_path)
    assert spec.port == 3000
    assert spec.env.get("PORT") == "3000"  # the app reads PORT, so it listens where we probe


def test_guess_port_prefers_listen_over_a_earlier_config_port(tmp_path):
    entry = tmp_path / "dbport"
    (entry / "src").mkdir(parents=True)
    (entry / "src" / "server.ts").write_text(
        "import config from './config';\n"
        "const db = { port: 5432 };\n"          # earlier in the file, by position
        "server.listen(3000, () => {});\n")
    assert _guess_port(entry) == 3000  # a listen() call outranks a config-style port


def test_guess_port_reads_nestjs_main_ts(tmp_path):
    entry = tmp_path / "nest"
    (entry / "src").mkdir(parents=True)
    (entry / "src" / "main.ts").write_text("await app.listen(4000, '0.0.0.0');\n")
    assert _guess_port(entry) == 4000

def test_default_dockerfile_uses_npm_ci_when_a_lockfile_exists(tmp_path):
    write_pkg(tmp_path, scripts={"start": "node server.js"})
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}')
    lines = default_dockerfile(tmp_path).splitlines()
    assert "COPY package*.json ./" in lines          # the lockfile is copied too
    run = next(l for l in lines if l.startswith("RUN npm"))
    assert "npm ci --omit=dev --no-audit --no-fund" in run


def test_default_dockerfile_falls_back_to_npm_install_when_the_lockfile_is_out_of_sync(tmp_path):
    # npm ci fails outright on a lockfile that does not match package.json, which is common in
    # quick projects; the build must fall back to npm install instead of dying
    write_pkg(tmp_path, scripts={"start": "node server.js"})
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3, "mismatched": true}')
    run = next(l for l in default_dockerfile(tmp_path).splitlines() if l.startswith("RUN npm"))
    assert "npm ci --omit=dev" in run and "|| npm install --omit=dev" in run


def test_build_dockerfile_falls_back_too_and_keeps_dev_dependencies(tmp_path):
    write_pkg(tmp_path, scripts={"build": "tsc", "start": "node dist/server.js"})
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}')
    run = next(l for l in default_dockerfile(tmp_path).splitlines() if l.startswith("RUN npm"))
    assert "npm ci --no-audit --no-fund" in run and "|| npm install --no-audit --no-fund" in run
    assert "--omit=dev" not in run


def test_default_dockerfile_keeps_npm_install_without_a_lockfile(tmp_path):
    write_pkg(tmp_path, scripts={"start": "node server.js"})
    df = default_dockerfile(tmp_path)
    assert "npm ci" not in df
    assert "RUN npm install --omit=dev --no-audit --no-fund" in df


def test_build_failure_on_missing_copy_files_says_to_try_the_repo_root(tmp_path, monkeypatch):
    # immich/server/Dockerfile copies pnpm-lock.yaml and packages/ from the monorepo root; built
    # from the server/ folder alone, docker stops at "COPY failed: file not found"
    log = ("Step 5/96 : COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./\n"
           "COPY failed: file not found in build context or excluded by .dockerignore: "
           "stat pnpm-lock.yaml: file does not exist")
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k:
                        type("R", (), {"returncode": 1, "stdout": "", "stderr": log})())
    src = tmp_path / "src"
    src.mkdir()
    write_pkg(src, scripts={"build": "nest build", "start": "node dist/main.js"})
    # a Dockerfile the static check can't catch (e.g. .dockerignore excludes it): the hint after the
    # docker failure still applies
    (src / "Dockerfile").write_text("FROM node:22-slim\nCOPY . .\n")
    with pytest.raises(sandbox.SandboxError) as e:
        Sandbox(src, TargetSpec("immich-server", 3000), tag="mono1").build()
    msg = str(e.value)
    assert "COPY failed" in msg
    assert "outside" in msg.lower() and "repository root" in msg.lower()


def test_dockerfile_copy_sources_are_checked_before_building(tmp_path, monkeypatch):
    # immich/server/Dockerfile: pnpm-lock.yaml and packages/ live at the monorepo root, so building
    # the server/ folder can never work — fail fast instead of a remote sandbox build
    from proofpatch.sandbox import missing_copy_sources
    (tmp_path / "Dockerfile").write_text(
        "FROM node:22-slim\n"
        "COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .pnpmfile.cjs ./\n"
        "COPY --from=builder /out /out\n"
        "COPY packages/sdk ./packages/sdk/\n"
        "COPY . .\n")
    write_pkg(tmp_path)
    missing = missing_copy_sources((tmp_path / "Dockerfile").read_text(), tmp_path)
    assert missing == ["pnpm-lock.yaml", "pnpm-workspace.yaml", ".pnpmfile.cjs", "packages/sdk"]


def test_dockerfile_copy_check_ignores_wildcards_and_present_files(tmp_path):
    from proofpatch.sandbox import missing_copy_sources
    write_pkg(tmp_path, scripts={"start": "node server.js"})
    (tmp_path / "package-lock.json").write_text("{}")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.ts").write_text("x")
    text = ("COPY package*.json ./\nCOPY src ./src\n"
            "COPY --chown=node:node --from=builder /app/dist ./dist\n")
    assert missing_copy_sources(text, tmp_path) == []


def test_sandbox_fails_fast_when_the_dockerfile_needs_files_outside_the_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k: pytest.fail("must not build"))
    src = tmp_path / "src"
    src.mkdir()
    (src / "Dockerfile").write_text("FROM node:22-slim\nCOPY pnpm-lock.yaml ./\n")
    write_pkg(src)
    with pytest.raises(sandbox.SandboxError) as e:
        Sandbox(src, TargetSpec("immich-server", 3000), tag="mono2").build()
    msg = str(e.value)
    assert "pnpm-lock.yaml" in msg and "repository root" in msg
    assert "before building" in msg or "not in this folder" in msg
