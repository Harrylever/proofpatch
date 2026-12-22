"""Step 5 (plain code): build the target from a copy of its source, run it under the sandbox
rules, fire a request plan from a probe container on the same internal network, collect evidence.

Sandbox rules: internal Docker network (no internet, nothing published to the host), memory
caps, read-only root filesystems with tmpfs scratch, all capabilities dropped, no new
privileges, pid limits, and a hard timeout on every probe. The source copy, not the user's
checkout, is what gets built, so the patch step can edit it freely.
"""
import fnmatch
import json
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter_python as tspy
from tree_sitter import Language, Node, Parser

PROBE_IMG = "node:22-slim"
GO_IMAGE = "golang:1.22-bookworm"
HARDEN = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256"]
PROBE_TIMEOUT_S = 60
# Public mode builds only prepared targets: FROM the image scripts/public_prepare.sh built, then
# COPY the source in. No RUN step executes and the build has no network.
OFFLINE_BUILD = os.environ.get("PUBLIC_MODE") == "1" or os.environ.get("SANDBOX_OFFLINE_BUILD") == "1"
COPY_SKIP = shutil.ignore_patterns("node_modules", ".git", ".next", "coverage", "dist", "__pycache__",
                                   ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", "*.pyc")

DEFAULT_DOCKERFILE = """FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN {install}
COPY . .
USER node
CMD ["npm", "start"]
"""

# A repo with a build script (TypeScript starters, say) needs dev dependencies and a build
# before `npm start`, which usually runs the compiled output.
BUILD_DOCKERFILE = """FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN {install}
COPY . .
RUN npm run build
USER node
CMD ["npm", "start"]
"""


def _install_cmd(root: Path, dev: bool) -> str:
    """`npm ci` when the repo carries a lockfile (COPY package*.json already includes it), so the
    build is reproducible — falling back to `npm install`, because ci fails outright when the
    lockfile is out of sync with package.json, which quick projects often have."""
    flags = ("" if dev else " --omit=dev") + " --no-audit --no-fund"
    install = f"npm install{flags}"
    return f"npm ci{flags} || {install}" if (root / "package-lock.json").exists() else install


def default_dockerfile(root: Path, lang: str = "js") -> str:
    """The generic image for a repo without its own Dockerfile, for the language the pipeline chose
    (never guessed from a stray import: a mixed repo's JS run must build the Node image)."""
    if lang == "python":
        return _python_dockerfile(root, _py_framework(root) or "fastapi")
    if lang == "php":
        return _php_dockerfile(root)
    if lang == "go":
        return _go_dockerfile(root)
    scripts = _pkg(root).get("scripts") or {}
    dev = bool(scripts.get("build"))
    template = BUILD_DOCKERFILE if dev else DEFAULT_DOCKERFILE
    return template.format(install=_install_cmd(root, dev))


class SandboxError(RuntimeError):
    pass


COPY_RE = re.compile(r"^(COPY|ADD)\s+(.+)$")


def missing_copy_sources(dockerfile: str, root: Path) -> list[str]:
    """COPY/ADD sources in the Dockerfile that do not exist in the build context. Skips flags,
    `--from` stages and variables. Catches a monorepo folder whose Dockerfile needs the repo root
    (workspace lockfiles, packages/, ...) before any docker build is attempted."""
    logical = re.sub(r"\\\s*\n", " ", dockerfile)  # join continuation lines
    missing: list[str] = []
    for line in logical.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = COPY_RE.match(line)
        if not m:
            continue
        tokens = m.group(2).split()
        if any(t.startswith("--from=") or t == "--from" for t in tokens):
            continue  # copies from another stage or image, not from the build context
        paths = [t for t in tokens if not t.startswith("--")]
        for src in paths[:-1]:
            if src.startswith(("http://", "https://")) or "$" in src or src in {".", "./"}:
                continue
            pattern = src.lstrip("./")
            if not list(root.glob(pattern)):
                missing.append(src)
    return missing


@dataclass
class Service:
    name: str
    image: str
    alias: str
    args: list[str] = field(default_factory=list)
    ready_cmd: list[str] = field(default_factory=list)  # docker exec check, retried until it passes
    cmd: list[str] = field(default_factory=list)  # command after the image (empty: the image's own)


@dataclass
class TargetSpec:
    """How to run one target. `notes` go to the exploit prompt (seeded accounts and the like)."""
    label: str
    port: int
    health_path: str = "/"
    env: dict[str, str] = field(default_factory=dict)
    cmd: list[str] = field(default_factory=list)  # empty: the image's own CMD
    services: list[Service] = field(default_factory=list)
    notes: str = ""
    prebuilt: dict | None = None  # {"image", "workdir", "user"}: copy the source onto a prepared image
    docker_env: dict | None = None  # Docker CLI settings for a remote host (a throwaway Railway sandbox)
    lang: str = "js"  # js | python | php: which stack prompts and app discovery to use
    tmpfs: list[str] = field(default_factory=list)  # extra writable mounts on the read-only app container

    @property
    def base_url(self) -> str:
        return f"http://target:{self.port}"


MONGO = Service(
    name="mongo", image="mongo:4.4", alias="mongo",
    args=["--memory", "512m", "--memory-swap", "512m", *HARDEN, "--cap-add", "SETUID", "--cap-add", "SETGID",
          "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--read-only",
          "--tmpfs", "/data/db:uid=999,gid=999,size=256m",
          "--tmpfs", "/data/configdb:uid=999,gid=999,size=64m", "--tmpfs", "/tmp:rw,size=64m"],
    ready_cmd=["mongo", "--quiet", "--eval", "db.runCommand({ping:1}).ok"],
    # The data dir is a size-limited tmpfs: WiredTiger's journal preallocation filled 256 MB and
    # mongod exited 100 ("No space left on device") at startup. A journal buys nothing for a
    # throwaway in-memory database, and tmpfs pages count against --memory, so cap the cache too.
    cmd=["mongod", "--nojournal", "--wiredTigerCacheSizeGB", "0.25"],
)

# SSRF canary (Task 12): answers every request with `pp-canary-<last path segment>` and logs the
# request line, so the harness can prove SSRF (reflected or blind) without any outbound network.
# It lives on the same --internal network as the target and runs as hardened as the probe.
CANARY_JS = r"""
require('http').createServer((req, res) => {
  console.log('CANARY ' + req.method + ' ' + req.url);
  const seg = (req.url.split('?')[0].split('/').filter(Boolean).pop() || '');
  res.writeHead(200, {'content-type': 'text/plain'});
  res.end('pp-canary-' + seg);
}).listen(8080, '0.0.0.0');
"""
CANARY = Service(
    name="canary", image=PROBE_IMG, alias="canary",
    args=["--memory", "64m", "--memory-swap", "64m", *HARDEN, "--read-only", "--user", "1000:1000"],
    cmd=["node", "-e", CANARY_JS],
)


def _pkg(root: Path) -> dict:
    try:
        return json.loads((root / "package.json").read_text())
    except (OSError, json.JSONDecodeError):
        return {}


# A port wherever a Node app usually states one: `listen(4000)`, `PORT || 4100` (including
# `Number(process.env.PORT) || 4100`, `?? 4100` and a quoted default), or a config object
# (`port: 4500`, `const port = 4500`). `\bport\b` keeps dbPort and friends out of it.
PORT_RE = re.compile(
    r"""listen\(\s*['"]?(\d{4,5})['"]?
    |\bport\b\s*\)?\s*(?:\|\||\?\?)\s*['"]?(\d{4,5})['"]?
    |\bport\b['"]?\s*[:=]\s*['"]?(\d{4,5})['"]?
    """, re.IGNORECASE | re.VERBOSE)


def _first_port(text: str) -> int | None:
    """The app's own port: a listen() call outranks a PORT fallback, which outranks a config-style
    entry, so a database port declared earlier in the file cannot win by position."""
    for group in (1, 2, 3):
        for m in PORT_RE.finditer(text):
            if m.group(group):
                return int(m.group(group))
    return None


def _guess_port(root: Path) -> int:
    df = root / "Dockerfile"
    if df.exists() and (m := re.search(r"^EXPOSE\s+(\d+)", df.read_text(), re.M)):
        return int(m.group(1))
    for f in ("server.js", "app.js", "index.js", "bin/www", "server.ts", "app.ts", "index.ts",
              "main.ts", "src/server.ts", "src/app.ts", "src/index.ts", "src/main.ts",
              "src/config/env.ts", "src/config.ts", "src/config/env.js", "config.ts", "config.js"):
        p = root / f
        if p.exists() and (port := _first_port(p.read_text(errors="replace"))) is not None:
            return port
    return 3000


# --- Python apps -----------------------------------------------------------------------------
PY_FRAMEWORK_NAMES = {"fastapi": "FastAPI", "flask": "Flask", "django": "Django"}
PY_SKIP_DIRS = {"tests", "test", "migrations", "__pycache__", ".venv", "venv", "node_modules", ".git",
                "site-packages", "dist", "build", ".pytest_cache"}
PY_MANIFESTS = ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py")
PY_ENTRY_NAMES = ("main.py", "app.py", "server.py", "api.py", "asgi.py", "wsgi.py",
                  "app/main.py", "src/main.py", "src/app.py")
PY_DEFAULT_PORT = {"fastapi": 8000, "flask": 5000, "django": 8000}
_PY_FW_RE = {fw: re.compile(rf"(^|[\s\"'\[,]){fw}([\s=<>~!\[;,\"']|$)", re.I) for fw in PY_FRAMEWORK_NAMES}
_PY_APP_CTOR = {"fastapi": "FastAPI", "flask": "Flask"}
_PY_PARSER = Parser(Language(tspy.language()))
# statements whose bodies do not run when the module is imported
_PY_NOT_IMPORT_SCOPE = {"function_definition", "class_definition", "decorated_definition", "lambda"}
_PY_IMPORT_RE = {
    "fastapi": re.compile(r"^\s*(?:from fastapi import|import fastapi)", re.M),
    "flask": re.compile(r"^\s*(?:from flask import|import flask)", re.M),
    "django": re.compile(r"^\s*(?:from django\b|import django\b|DJANGO_SETTINGS_MODULE)", re.M),
}
DJANGO_SETTINGS_RE = re.compile(r"""DJANGO_SETTINGS_MODULE['"]\s*(?:,\s*|\]\s*=\s*)['"]([\w.]+)['"]""")
_PY_RUN_PORT_RE = re.compile(r"(?:uvicorn\.run|app\.run|application\.run)\s*\([^)]*\bport\s*=\s*(\d{4,5})")
_PY_ENV_PORT_RE = re.compile(r"(?:environ\.get|getenv)\s*\(\s*['\"]PORT['\"]\s*,\s*['\"]?(\d{4,5})")


def _py_files(root: Path, limit: int = 500) -> list[Path]:
    out: list[Path] = []

    def walk(d: Path, depth: int) -> None:
        if depth > 4 or len(out) >= limit:
            return
        try:
            entries = sorted(d.iterdir())
        except OSError:
            return
        for p in entries:
            if p.is_dir():
                if p.name not in PY_SKIP_DIRS and not p.name.startswith("."):
                    walk(p, depth + 1)
            elif p.suffix == ".py":
                out.append(p)

    walk(root, 0)
    return out


def _py_manifests(root: Path) -> list[tuple[Path, Path]]:
    """(dir, manifest) within depth 3, shallowest first."""
    found: list[tuple[int, str, Path, Path]] = []

    def walk(d: Path, depth: int) -> None:
        try:
            entries = sorted(d.iterdir())
        except OSError:
            return
        for p in entries:
            if p.is_dir():
                if depth < 3 and p.name not in PY_SKIP_DIRS and not p.name.startswith("."):
                    walk(p, depth + 1)
            elif p.name in PY_MANIFESTS:
                found.append((depth, d.relative_to(root).as_posix(), d, p))

    walk(root, 0)
    found.sort(key=lambda t: (t[0], t[1]))
    return [(d, m) for _, _, d, m in found]


def _django_manage(root: Path) -> Path | None:
    """manage.py of a Django project: the shallowest one, skipping vendored and test folders."""
    found = [f for f in _py_files(root) if f.name == "manage.py"]
    return min(found, key=lambda f: (len(f.relative_to(root).parts), f.relative_to(root).as_posix())) if found else None


def _django_settings(root: Path, manage: Path) -> str | None:
    """The dotted settings module manage.py starts with, else the settings.py of the app package."""
    if m := DJANGO_SETTINGS_RE.search(_read(manage)):
        return m.group(1)
    app_dir = manage.parent
    hits = [f for f in _py_files(root) if f.name == "settings.py" and f.is_relative_to(app_dir)]
    for f in sorted(hits, key=lambda f: len(f.relative_to(app_dir).parts)):
        if (f.parent / "__init__.py").is_file():
            parts = list(f.relative_to(app_dir).with_suffix("").parts)
            return ".".join(parts)
    return None


def _py_framework(root: Path) -> str | None:
    """FastAPI, Flask or Django from a manifest mentioning it, else from the imports; FastAPI wins."""
    manifests = "\n".join(_read(m).lower() for _, m in _py_manifests(root))
    for fw in ("fastapi", "flask", "django"):
        if _PY_FW_RE[fw].search(manifests):
            return fw
    files = _py_files(root)[:300]
    for fw in ("fastapi", "flask", "django"):
        if any(_PY_IMPORT_RE[fw].search(_read(f)) for f in files):
            return fw
    if _django_manage(root) is not None:
        return "django"
    return None


def _manifest_app_dir(root: Path) -> Path | None:
    for d, m in _py_manifests(root):
        text = _read(m).lower()
        if any(_PY_FW_RE[fw].search(text) for fw in PY_FRAMEWORK_NAMES):
            return d
    return None


def _py_parse(source: str) -> Node:
    """Tree-sitter parse: independent of the host Python grammar (a 3.11 worker still reads
    PEP 695 `type` statements) and of Python recursion limits."""
    return _PY_PARSER.parse(source.encode("utf-8", "replace")).root_node


def _py_text(node: Node) -> str:
    return (node.text or b"").decode("utf-8", "replace")


def _py_is_ctor(node: Node, framework: str) -> bool:
    """True for `FastAPI(...)` / `fastapi.FastAPI(...)` (and Flask) — the framework's own class."""
    if node.type != "call":
        return False
    fn = node.child_by_field_name("function")
    if fn is None:
        return False
    if fn.type == "identifier":
        return _py_text(fn) == _PY_APP_CTOR[framework]
    if fn.type == "attribute":
        obj, attr = fn.child_by_field_name("object"), fn.child_by_field_name("attribute")
        return (obj is not None and obj.type == "identifier" and _py_text(obj) == framework
                and attr is not None and _py_text(attr) == _PY_APP_CTOR[framework])
    return False


def _py_unparen(node: Node) -> Node:
    while node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    return node


def _py_constant_truth(node: Node) -> bool | None:
    """True/False for a literal whose truthiness is known without running code, else None.
    An f-string with an interpolation is unknown; a plain empty string is falsy."""
    node = _py_unparen(node)
    if node.type == "true":
        return True
    if node.type in {"false", "none"}:
        return False
    if node.type == "integer":
        text = _py_text(node)
        try:
            value = int(text, 0)
        except ValueError:
            try:
                value = int(text, 10)  # `00`: valid Python zero, but rejected by base 0
            except ValueError:
                return None
        return value != 0
    if node.type == "float":
        try:
            return float(_py_text(node)) != 0.0
        except ValueError:
            return None
    if node.type == "string":
        if any(c.type == "interpolation" for c in node.named_children):
            return None
        return any(c.type == "string_content" and _py_text(c) for c in node.named_children)
    if node.type in {"list", "tuple", "dictionary", "set"}:
        elements = [c for c in node.named_children if c.type != "comment"]
        if any(c.type not in {"list_splat", "dictionary_splat"} for c in elements):
            return True  # at least one element is guaranteed to be there
        if elements:
            return None  # unpacking may expand to nothing (`[*[]]`, `{**{}}`)
        return False
    return None


def _py_function_returns_app(fn: Node, framework: str) -> bool:
    """True when every return path of `fn` produces a FastAPI()/Flask() instance: `return Flask(...)`
    or `return app` where `app` is bound to one at that point in the function body. A function with
    any other return (or that can fall off the end) is not treated as a factory — a possible app
    return is not enough. A nested function's return does not count."""
    bound: set[str] = set()
    returns = 0

    def walk(node: Node) -> bool:
        nonlocal returns
        for c in node.named_children:
            if c.type == "comment":
                continue
            if c.type in {"function_definition", "lambda", "class_definition", "decorated_definition"}:
                continue  # a nested function's returns and bindings do not count
            if c.type == "assignment":
                targets: list[str] = []
                right: Node | None = c
                while right is not None and right.type == "assignment":
                    left = right.child_by_field_name("left")
                    if left is not None and left.type == "identifier":
                        targets.append(_py_text(left))
                    right = right.child_by_field_name("right")
                if right is not None and _py_is_ctor(right, framework):
                    bound.update(targets)
                else:
                    bound.difference_update(targets)  # reassigned to something other than an app
                continue
            if c.type == "return_statement":
                returns += 1
                kids = [k for k in c.named_children if k.type != "comment"]
                val = _py_unparen(kids[0]) if kids else None
                if val is None or not (_py_is_ctor(val, framework)
                                       or (val.type == "identifier" and _py_text(val) in bound)):
                    return False
                continue
            if not walk(c):
                return False
        return True

    body = fn.child_by_field_name("body")
    stmts = [c for c in body.named_children if c.type != "comment"] if body is not None else []
    if not stmts or stmts[-1].type != "return_statement" or not walk(fn):
        return False  # can fall off the end and return None
    return returns > 0


def _py_is_async(fn: Node) -> bool:
    return any(c.type == "async" for c in fn.children)


def _py_import_scope(root: Node) -> Iterator[Node]:
    """Nodes in `root`'s body reached when the module is imported, in source order.

    Descends into compound statements (`if`/`try`/`with`/`for`/`while`/`match`), skipping
    function, class and lambda bodies and branches that cannot run on import (a `__main__`
    guard, constant-falsy tests, `while False`, `for` over a literal empty container)."""
    stack = list(reversed(root.named_children))
    while stack:
        child = stack.pop()
        if child.type in _PY_NOT_IMPORT_SCOPE:
            if child.type != "lambda":
                yield child  # a module-scope definition; its body is not import scope
            continue
        if child.type == "if_statement":
            cond = child.child_by_field_name("condition")
            truth = _py_constant_truth(cond) if cond is not None else None
            if truth is False or (truth is None and cond is not None and not _py_if_runs_on_import(cond)):
                kids = [c for c in child.named_children if c.type in {"elif_clause", "else_clause"}]
                stack.extend(reversed(kids))
                continue
            if truth is True:  # the alternatives never run
                consequence = child.child_by_field_name("consequence")
                if consequence is not None:
                    stack.append(consequence)
                continue
        if child.type == "elif_clause":
            cond = child.child_by_field_name("condition")
            truth = _py_constant_truth(cond) if cond is not None else None
            if truth is False or (truth is None and cond is not None and not _py_if_runs_on_import(cond)):
                continue  # its body is skipped on import; later elif/else siblings are separate nodes
            if truth is True:  # its body runs; drop the following elif/else siblings still on the stack
                while stack and stack[-1].type in {"elif_clause", "else_clause"} \
                        and stack[-1].parent == child.parent:
                    stack.pop()
                consequence = child.child_by_field_name("consequence")
                if consequence is not None:
                    stack.append(consequence)
                continue
        if child.type in {"for_statement", "while_statement"}:
            cond = child.child_by_field_name("right" if child.type == "for_statement" else "condition")
            if cond is not None and _py_constant_truth(cond) is False:
                # the body never runs on import; an else clause (if any) still does
                alternative = child.child_by_field_name("alternative")
                if alternative is not None:
                    stack.append(alternative)
                continue
        yield child
        stack.extend(reversed(child.named_children))


def _py_module_factories(root: Node, framework: str) -> dict[str, Node]:
    """Module-scope synchronous functions that return a FastAPI()/Flask() instance, by name.

    Only definitions reached at import time count, and a later definition of a name replaces an
    earlier one (including a non-factory definition). Decorated definitions are not trusted: the
    decorator may return something other than the app."""
    out: dict[str, Node] = {}
    for child in _py_import_scope(root):
        if child.type == "function_definition":
            name = child.child_by_field_name("name")
            if name is None:
                continue
            key = _py_text(name)
            if not _py_is_async(child) and _py_function_returns_app(child, framework):
                out[key] = child
            else:
                out.pop(key, None)
        elif child.type == "decorated_definition":
            fns = [c for c in child.named_children if c.type == "function_definition"]
            if fns:
                name = fns[0].child_by_field_name("name")
                if name is not None:
                    out.pop(_py_text(name), None)
        elif child.type == "class_definition":
            name = child.child_by_field_name("name")
            if name is not None:
                out.pop(_py_text(name), None)
    return out


def _py_is_factory_result(node: Node, factories: dict[str, Node]) -> bool:
    """True for a call to a module function that returns the app (`app = create_app()`)."""
    if node.type != "call":
        return False
    fn = node.child_by_field_name("function")
    return fn is not None and fn.type == "identifier" and _py_text(fn) in factories


def _py_bound_name(stmt: Node, framework: str, factories: dict[str, Node]) -> str | None:
    """Variable bound by `name = FastAPI()`, `name: FastAPI = FastAPI()`, `name = create_app()`
    (a module function returning the app) or a chained `other = name = FastAPI()`, else None.
    The innermost target is the name that is started."""
    if stmt.type != "assignment":
        return None
    right, inner = stmt.child_by_field_name("right"), None
    while right is not None and right.type == "assignment":
        left = right.child_by_field_name("left")
        if left is not None and left.type == "identifier":
            inner = _py_text(left)
        right = right.child_by_field_name("right")
    if right is None or not (_py_is_ctor(right, framework) or _py_is_factory_result(right, factories)):
        return None
    if inner is not None:
        return inner
    left = stmt.child_by_field_name("left")
    return _py_text(left) if left is not None and left.type == "identifier" else None


def _py_if_runs_on_import(cond: Node) -> bool:
    """False for `if __name__ == "__main__":` and constant-falsy tests (the body is skipped on import)."""
    cond = _py_unparen(cond)
    truth = _py_constant_truth(cond)
    if truth is not None:
        return truth
    if cond.type == "comparison_operator":
        parts = list(cond.named_children)
        ops = cond.child_by_field_name("operators")
        if len(parts) == 2 and ops is not None and _py_text(ops) == "==":
            a, b = parts

            def is_name(n: Node) -> bool:
                return n.type == "identifier" and _py_text(n) == "__name__"

            def is_main_string(n: Node) -> bool:
                return n.type == "string" and any(
                    c.type == "string_content" and _py_text(c) == "__main__" for c in n.named_children)

            return not ((is_name(a) and is_main_string(b)) or (is_name(b) and is_main_string(a)))
    return True


def _py_module_scope(root: Node, framework: str, factories: dict[str, Node]) -> str | None:
    """First module-scope binding of a FastAPI()/Flask() instance, in source order.

    Descends into compound statements whose bodies run at import (`if`/`try`/`with`/`for`/
    `while`/`match`), in source order (so a `try` handler comes before its `else`), skipping
    function and class bodies and `if` bodies that cannot run on import."""
    for child in _py_import_scope(root):
        if child.type == "expression_statement":
            for st in child.named_children:
                name = _py_bound_name(st, framework, factories)
                if name:
                    return name
    return None


def _py_contains_ctor(node: Node, framework: str) -> bool:
    stack = [node]
    while stack:
        n = stack.pop()
        if _py_is_ctor(n, framework):
            return True
        stack.extend(n.named_children)
    return False


def _py_app_binding(root: Node, framework: str) -> tuple[str | None, bool]:
    """(variable name, factory) for the first FastAPI()/Flask() call in `root`.

    Only a binding that exists when the module is imported counts as the variable to start
    (`app = FastAPI()`, `app: FastAPI = FastAPI()`, also inside a top-level `if`/`try`/`with`/
    `for`/`while`/`match` block, whose body runs at import — but not inside an
    `if __name__ == "__main__":` or `if False:` body). A call inside a function body — an app
    factory — is reported only as `factory=True`: it does not exist at import time, so
    `module:name` would fail to start. The variable name is None when only a factory exists."""
    name = _py_module_scope(root, framework, _py_module_factories(root, framework))
    if name:
        return name, False
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in {"function_definition", "lambda"}:
            if _py_contains_ctor(n, framework):
                return None, True
            continue
        stack.extend(n.named_children)
    return None, False


def _py_factory_only(root: Path, framework: str) -> bool:
    """True when the framework app is created only inside a function (an app factory)."""
    for f in _py_files(root):
        if _py_app_binding(_py_parse(_read(f)), framework)[1]:
            return True
    return False


def _no_python_app(root: Path, framework: str) -> SandboxError:
    name = PY_FRAMEWORK_NAMES[framework]
    example = "app = FastAPI()" if framework == "fastapi" else "app = Flask(__name__)"
    factory = ("; the app is created inside a function (an app factory) — the sandbox starts a "
               "module-level app instance, so define it at the top of the module"
               if _py_factory_only(root, framework) else "")
    return SandboxError(
        f"could not find a {name} app instance (for example `{example}`) in this repo to start{factory}")


def _py_entry_file(root: Path, framework: str) -> Path | None:
    app_dir = _manifest_app_dir(root) or root
    hits = [f for f in _py_files(root) if _py_app_binding(_py_parse(_read(f)), framework)[0] is not None]
    if not hits:
        return None

    def rank(f: Path) -> tuple:
        if f.is_relative_to(app_dir):
            rel = f.relative_to(app_dir).as_posix()
            if rel in PY_ENTRY_NAMES:
                return (0, PY_ENTRY_NAMES.index(rel), 0, rel)
        rel_root = f.relative_to(root).as_posix()
        if rel_root in PY_ENTRY_NAMES:
            return (1, PY_ENTRY_NAMES.index(rel_root), len(rel_root.split("/")), rel_root)
        return (2, 0, len(f.relative_to(root).parts), rel_root)

    return min(hits, key=rank)


def python_app_dir(root: Path) -> Path:
    """The import base (the image's WORKDIR) the entry module is importable from: the manifest dir
    when the entry lives inside it, else the entry's own package dir (its parent, or the parent's
    parent for an `__init__.py` package), else the repo root. Kept apart from the manifest dir so a
    stray requirements.txt (docs/, say) never moves WORKDIR away from the code."""
    manifest = _manifest_app_dir(root)
    for fw in ("fastapi", "flask"):
        f = _py_entry_file(root, fw)
        if f is None:
            continue
        if f.name == "__init__.py":
            return f.parent.parent if f.parent != root else root
        if manifest is not None and f.is_relative_to(manifest):
            return manifest
        return f.parent
    return manifest or root


def python_entry(root: Path, framework: str) -> tuple[str, str] | None:
    """(module, variable) to start: `app = FastAPI()` in app/main.py with app dir backend -> app.main, app."""
    f = _py_entry_file(root, framework)
    if f is None:
        return None
    var = _py_app_binding(_py_parse(_read(f)), framework)[0]
    if var is None:
        return None
    app_dir = python_app_dir(root)
    rel = f.relative_to(app_dir).as_posix() if f.is_relative_to(app_dir) else f.relative_to(root).as_posix()
    parts = rel[:-3].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1] or [app_dir.name]
    return ".".join(parts), var


def _guess_python_port(root: Path, framework: str) -> int:
    if (m := re.search(r"^EXPOSE\s+(\d+)", _read(root / "Dockerfile"), re.M)):
        return int(m.group(1))
    if framework == "django":
        return PY_DEFAULT_PORT["django"]
    entry = _py_entry_file(root, framework)
    files = ([entry] if entry else []) + [f for f in _py_files(root) if f != entry]
    for f in files:
        text = _read(f)
        if (m := _PY_RUN_PORT_RE.search(text)) or (m := _PY_ENV_PORT_RE.search(text)):
            return int(m.group(1))
    return PY_DEFAULT_PORT.get(framework, 8000)


def _py_label(root: Path) -> str | None:
    m = re.search(r"(?ms)^\[project\][^\[]*?^name\s*=\s*['\"]([^'\"]+)['\"]", _read(root / "pyproject.toml"))
    return m.group(1) if m else None


def python_spec(root: Path) -> TargetSpec:
    framework = _py_framework(root) or "fastapi"
    name = PY_FRAMEWORK_NAMES[framework]
    if framework == "django":
        if _django_manage(root) is None:
            raise SandboxError("could not find manage.py for this Django project to start")
        port = _guess_python_port(root, framework)
        return TargetSpec(label=_py_label(root) or root.name, port=port,
                          # (DJANGO_SETTINGS_MODULE=pp_settings is set by the generated Dockerfile, the
                          # only image that has the wrapper; a repo's own Dockerfile keeps its settings)
                          env={"PORT": str(port), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1",
                               "HOME": "/tmp"},
                          notes="The app is a Python Django app.", lang="python")
    if python_entry(root, framework) is None:
        raise _no_python_app(root, framework)
    port = _guess_python_port(root, framework)
    return TargetSpec(label=_py_label(root) or root.name, port=port,
                      env={"PORT": str(port), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", "HOME": "/tmp"},
                      notes=f"The app is a Python {name} app.", lang="python")


def _requires(text: str, name: str) -> bool:
    """True when a requirements file lists `name` as an unconditional requirement. Comments and
    options are ignored, and so is anything behind an environment marker (`; sys_platform ==
    "win32"`): it may not apply in the Linux image, and installing the runner again is harmless."""
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if ";" in line:
            continue
        if re.match(rf"^{re.escape(name)}\s*(\[[^\]]*\])?\s*([=<>!~]|$)", line):
            return True
    return False


def _pyproject_requires(text: str, name: str) -> bool:
    """True when a pyproject.toml names `name` as a dependency string (`"uvicorn[standard]"`)."""
    body = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
    return bool(re.search(rf"['\"]{re.escape(name)}(\s*\[[^\]]*\])?\s*([=<>!~;]|['\"])", body, re.I))


def _django_dockerfile(root: Path) -> str:
    manage = _django_manage(root)
    if manage is None:
        raise SandboxError("could not find manage.py for this Django project to start")
    settings = _django_settings(root, manage)
    if settings is None:
        raise SandboxError("could not find the Django settings module (DJANGO_SETTINGS_MODULE in "
                           "manage.py, or a settings.py inside a package)")
    app_dir = manage.parent  # import base -> WORKDIR
    dep_dir = _manifest_app_dir(root) or app_dir
    rel = app_dir.relative_to(root).as_posix()
    prefix = f"{rel}/" if rel not in ("", ".") else ""
    workdir_rel = rel if prefix else "."

    def in_workdir(path: Path) -> str:
        return posixpath.relpath(path.relative_to(root).as_posix(), workdir_rel)

    port = _guess_python_port(root, "django")
    lines = ["FROM python:3.12-slim",
             "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp DJANGO_SETTINGS_MODULE=pp_settings",
             f"WORKDIR /app{('/' + rel) if prefix else ''}"]
    req = dep_dir / "requirements.txt"
    if req.is_file():
        extra = "" if _requires(_read(req), "django") else " django"
        lines += ["COPY . /app", f"RUN pip install --no-cache-dir -r {in_workdir(req)}{extra}"]
    elif (dep_dir / "pyproject.toml").is_file():
        py = _read(dep_dir / "pyproject.toml")
        extra = "" if _pyproject_requires(py, "django") else " django"
        pkg = "." if dep_dir == app_dir else in_workdir(dep_dir)
        lines += ["COPY . /app", f"RUN pip install --no-cache-dir {pkg}{extra}"]
    else:
        lines += ["RUN pip install --no-cache-dir django", "COPY . /app"]
    # A wrapper settings module: import the project's own settings, then point the database at the
    # container's writable /tmp (the root filesystem is read-only) and accept the sandbox host name.
    wrapper = [
        f"from {settings} import *",
        # a fresh SQLite entry: OPTIONS of the old backend (`sslmode`) would make SQLite fail
        ('DATABASES = {**globals().get("DATABASES", {}), '
         '"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/tmp/db.sqlite3"}}'),
        'ALLOWED_HOSTS = ["*"]',
        "DEBUG = False",
        'SECRET_KEY = globals().get("SECRET_KEY") or "proofpatch-sandbox-only-key"',
    ]
    lines.append("RUN printf '%s\\n' " + " ".join(f"'{w}'" for w in wrapper) + " > pp_settings.py")
    lines.append("USER 65534:65534")
    lines.append("CMD " + json.dumps(
        ["sh", "-c", f"python manage.py migrate --noinput && exec python manage.py runserver 0.0.0.0:{port} --noreload"]))
    return "\n".join(lines) + "\n"


def _python_dockerfile(root: Path, framework: str) -> str:
    if framework == "django":
        return _django_dockerfile(root)
    entry = python_entry(root, framework)
    if entry is None:
        raise _no_python_app(root, framework)
    app_dir = python_app_dir(root)  # import base -> WORKDIR
    dep_dir = _manifest_app_dir(root) or app_dir  # where requirements.txt / pyproject.toml live
    rel = app_dir.relative_to(root).as_posix()
    prefix = f"{rel}/" if rel not in ("", ".") else ""
    workdir_rel = rel if prefix else "."

    def in_workdir(path: Path) -> str:  # a repo path as seen from WORKDIR
        return posixpath.relpath(path.relative_to(root).as_posix(), workdir_rel)

    port = _guess_python_port(root, framework)
    module, var = entry
    lines = ["FROM python:3.12-slim", "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp",
             f"WORKDIR /app{('/' + rel) if prefix else ''}"]
    req = dep_dir / "requirements.txt"
    if req.is_file():
        extra = " uvicorn" if framework == "fastapi" and not _requires(_read(req), "uvicorn") else ""
        # the whole repo first: requirements files often reference others (-r requirements/base.txt, -e .)
        lines += ["COPY . /app", f"RUN pip install --no-cache-dir -r {in_workdir(req)}{extra}"]
    elif (dep_dir / "pyproject.toml").is_file():
        py = _read(dep_dir / "pyproject.toml")
        extra = " uvicorn" if framework == "fastapi" and not _pyproject_requires(py, "uvicorn") else ""
        pkg = "." if dep_dir == app_dir else in_workdir(dep_dir)
        lines += ["COPY . /app", f"RUN pip install --no-cache-dir {pkg}{extra}"]
    else:
        pkgs = "fastapi uvicorn" if framework == "fastapi" else "flask"
        lines += [f"RUN pip install --no-cache-dir {pkgs}", "COPY . /app"]
    lines.append("USER 65534:65534")
    runner = (["python", "-m", "uvicorn", f"{module}:{var}", "--host", "0.0.0.0", "--port", str(port)]
              if framework == "fastapi" else
              ["python", "-m", "flask", "--app", f"{module}:{var}", "run", "--host", "0.0.0.0", "--port", str(port)])
    lines.append("CMD " + json.dumps(runner))
    return "\n".join(lines) + "\n"


# --- PHP (Laravel) apps ----------------------------------------------------------------------
PHP_IMAGE = "php:8.3-cli"
PHP_DEFAULT_PORT = 8000
# a valid 32-byte key for the sandbox only: Laravel encrypts cookies/sessions with it
PHP_SANDBOX_APP_KEY = "base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
PHP_SKIP_DIRS = {"vendor", "node_modules", ".git", "storage", "tests", "test"}


def _php_artisan(root: Path) -> Path | None:
    """The Laravel `artisan` script: the shallowest one outside vendor/."""
    found = []
    for p in root.rglob("artisan"):
        rel = p.relative_to(root)
        if p.is_file() and not any(part in PHP_SKIP_DIRS for part in rel.parts):
            found.append(p)
    return min(found, key=lambda p: (len(p.relative_to(root).parts), p.relative_to(root).as_posix())) if found else None


def _php_workdir(root: Path) -> str:
    """Container path of the Laravel app root (the directory holding artisan)."""
    artisan = _php_artisan(root)
    rel = artisan.parent.relative_to(root).as_posix() if artisan else ""
    return "/app" + (f"/{rel}" if rel not in ("", ".") else "")


def php_spec(root: Path) -> TargetSpec:
    if _php_artisan(root) is None:
        raise SandboxError("could not find Laravel's artisan script in this repo to start")
    port = PHP_DEFAULT_PORT
    if m := re.search(r"^EXPOSE\s+(\d+)", _read(root / "Dockerfile"), re.M):
        port = int(m.group(1))
    workdir = _php_workdir(root)
    # Laravel writes compiled views, cache, sessions and logs under storage/; the app container's
    # root filesystem is read-only, so those directories are tmpfs mounts owned by nobody. Sessions
    # use the file driver there, so a login or CSRF token carries over between proof requests.
    tmpfs = [f"{workdir}/storage/framework/{d}:uid=65534,gid=65534" for d in ("views", "cache", "sessions")]
    tmpfs += [f"{workdir}/storage/logs:uid=65534,gid=65534", f"{workdir}/bootstrap/cache:uid=65534,gid=65534"]
    env = {"APP_ENV": "production", "APP_DEBUG": "false", "APP_KEY": PHP_SANDBOX_APP_KEY,
           "DB_CONNECTION": "sqlite", "DB_DATABASE": "/tmp/database.sqlite", "SESSION_DRIVER": "file",
           "CACHE_STORE": "array", "QUEUE_CONNECTION": "sync", "LOG_CHANNEL": "stderr", "HOME": "/tmp"}
    return TargetSpec(label=_php_label(root) or root.name, port=port, env=env, tmpfs=tmpfs,
                      notes="The app is a PHP Laravel app (routes in routes/api.php are under /api).",
                      lang="php")


def _php_label(root: Path) -> str | None:
    try:
        return json.loads(_read(root / "composer.json")).get("name")
    except json.JSONDecodeError:
        return None


def _php_dockerfile(root: Path) -> str:
    if _php_artisan(root) is None:
        raise SandboxError("could not find Laravel's artisan script in this repo to start")
    rel = posixpath.relpath(_php_workdir(root), "/app")
    prefix = "" if rel in ("", ".") else f"/{rel}"
    port = PHP_DEFAULT_PORT
    app = root / rel if prefix else root  # the directory holding artisan (and its composer.json)
    lines = [f"FROM {PHP_IMAGE}", "COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer",
             "ENV COMPOSER_ALLOW_SUPERUSER=1 HOME=/tmp",
             "RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/*",
             f"WORKDIR /app{prefix}"]
    if (app / "composer.json").is_file():
        manifests = [m for m in ("composer.json", "composer.lock") if (app / m).is_file()]
        lines += [f"COPY {' '.join(f'{rel}/{m}' if prefix else m for m in manifests)} ./",
                  "RUN composer install --no-dev --no-interaction --no-progress --prefer-dist --no-scripts --no-autoloader"]
        # the whole repo at /app, so WORKDIR (/app/<dir with artisan>) is the app itself
        lines += ["COPY . /app", "RUN composer dump-autoload --optimize --no-interaction"]
    else:
        lines += ["COPY . /app"]
    cmd = ["sh", "-c", f"php artisan migrate --force --no-interaction && exec php artisan serve --host=0.0.0.0 --port={port}"]
    lines += ["USER 65534:65534", f"EXPOSE {port}", "CMD " + json.dumps(cmd)]
    return "\n".join(lines) + "\n"


# --- Go apps ---------------------------------------------------------------------------------
def _go_module(root: Path) -> str | None:
    try:
        text = (root / "go.mod").read_text(errors="replace")
    except OSError:
        return None
    m = re.search(r"^\s*module\s+(\S+)", text, re.M)
    return m.group(1) if m else None


def _go_port(root: Path) -> int:
    """The HTTP listener port: explicit listener calls or server address fields first, so an
    unrelated `"localhost:5432"` database address earlier in a file cannot win by position."""
    files = [f for f in sorted(root.rglob("*.go"))[:80]
             if not any(part in {"vendor", "testdata"} for part in f.parts)
             and not f.name.endswith("_test.go")]
    strong = re.compile(
        r'(?:ListenAndServe|ListenAndServeTLS|Run|Listen|ListenAndServeTLS)\s*\(\s*"[^"]*:(\d{4,5})"'
        r'|Addr\s*:\s*"[^"]*:(\d{4,5})"')
    weak = re.compile(r'"localhost:(\d{4,5})"|"(?::|0\.0\.0\.0:)(\d{4,5})"'
                      r'|PORT["\s:=)]+["]?(\d{4,5})')
    texts = []
    for f in files:
        try:
            texts.append(f.read_text(errors="replace"))
        except OSError:
            continue
    for pat in (strong, weak):
        for text in texts:
            m = pat.search(text)
            if m:
                return int(next(g for g in m.groups() if g))
    return 8080


def _go_main_package(root: Path) -> str:
    """The package holding `func main`: `.` at the module root, else the main package directory
    (e.g. `./cmd/server`) so services in the standard cmd/ layout build."""
    candidates: list[Path] = []
    # folders `copy_source` leaves out are never built; skipping them here gives the same answer for
    # a checkout and for its copy
    built = [f for f in sorted(root.rglob("*.go")) if not COPY_SKIP("", f.relative_to(root).parts)]
    for f in built[:400]:
        if any(part in {"vendor", "testdata", "node_modules"} for part in f.parts):
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        if re.search(r"^package\s+main\b", text, re.M) and re.search(r"^func\s+main\s*\(", text, re.M):
            candidates.append(f.parent)
    if not candidates:
        return "."
    if root in candidates:
        return "."
    # prefer cmd/<name>, then the shallowest main package
    candidates.sort(key=lambda d: (0 if "cmd" in d.relative_to(root).parts else 1, len(d.parts), str(d)))
    rel = candidates[0].relative_to(root).as_posix()
    return "." if rel in ("", ".") else f"./{rel}"


def _go_label(root: Path) -> str | None:
    mod = _go_module(root)
    return mod.rstrip("/").split("/")[-1] if mod else None


def go_spec(root: Path) -> TargetSpec:
    if _go_module(root) is None:
        raise SandboxError("could not find go.mod in this repo to build the Go app")
    port = _go_port(root)
    env = {"PORT": str(port), "GIN_MODE": "release", "HOME": "/tmp"}
    return TargetSpec(label=_go_label(root) or root.name, port=port, env=env,
                      notes=("The app is a Go service (net/http, Gin, Echo, Fiber, Chi or gorilla/mux). "
                             "It listens on the PORT environment variable or the port in its main file."),
                      lang="go")


def _go_local_replace_dirs(root: Path) -> list[str]:
    """Relative directories named by local `replace ... => ./x` directives whose go.mod exists in
    the build context: Go reads those manifests while loading the module graph, so the dependency
    stage needs them before `go mod download`."""
    try:
        text = (root / "go.mod").read_text(errors="replace")
    except OSError:
        return []
    out: list[str] = []
    for raw in text.splitlines():
        code = raw.split("//", 1)[0]
        if "=>" not in code:
            continue
        right = code.split("=>", 1)[1].strip().split()
        if not right or not right[0].startswith(("./", "../")):
            continue
        norm = posixpath.normpath(right[0])
        if norm.startswith("..") or norm in ("", "."):
            continue  # outside the build context
        if (root / norm / "go.mod").is_file():
            out.append(norm)
    return sorted(set(out))


def _go_dockerfile(root: Path) -> str:
    if _go_module(root) is None:
        raise SandboxError("could not find go.mod in this repo to build the Go app")
    port = _go_port(root)
    sums = " go.sum" if (root / "go.sum").is_file() else ""
    local = [f"COPY {d}/go.mod {d}/go.mod" for d in _go_local_replace_dirs(root)]
    lines = [f"FROM {GO_IMAGE}",
             "ENV CGO_ENABLED=0 GOTOOLCHAIN=local HOME=/tmp",
             "WORKDIR /app",
             f"COPY go.mod{sums} ./",
             *local,
             "RUN go mod download",
             "COPY . /app",
             f"RUN go build -o /app/server {_go_main_package(root)}",
             "USER 65534:65534",
             f"EXPOSE {port}",
             'CMD ["/app/server"]']
    return "\n".join(lines) + "\n"


# ---------- build network policy (brief §12: network denied by default) ----------
BUILD_NETWORK_ENV = "SANDBOX_BUILD_NETWORK"
DEPS_PLACEHOLDER = "__PROOFPATCH_DEPS_IMAGE__"
# a manifest-only dependency stage may copy only these files, never repository source
MANIFEST_PATTERNS = ("package*.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-workspace.yaml",
                     "requirements*.txt", "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock",
                     "uv.lock", "tsconfig.json", "composer.json", "composer.lock",
                     "go.mod", "go.sum", "go.sum*", "go.work", "go.work.sum")
# files a copied `requirements/` directory may contain for it to count as manifests (not source)
REQUIREMENTS_DIR_FILES = ("*.txt", "*.in")
# anything that lets a RUN line do more than run the install command itself: substitutions,
# variables, redirects, pipes, subshells, backgrounding, globbing
SHELL_META_RE = re.compile(r"[$`<>|(){}&*?\[\]!\\\n]")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_./:@,+=-]*$")
NETWORK_INSTALL_RE = re.compile(
    r"(?i)\b(?:npm\s+(?:ci|install)|yarn(?:\s+install)?|pnpm\s+(?:install|i)|pip3?\s+install|"
    r"apt-get\s+(?:update|install)|apk\s+add|composer\s+(?:install|update|require))\b")
# the one cleanup command the fetch stage accepts (it has a glob, which is otherwise rejected)
APT_CLEANUP = "rm -rf /var/lib/apt/lists/*"


def build_network_policy(remote: bool = False) -> str:
    """Build network policy, evaluated in the worker that drives Docker (not inside the build
    container): `SANDBOX_BUILD_NETWORK` explicitly set to allow/deny always wins. When unset,
    local/worker builds default to 'deny' (only a manifest-only dependency-fetch stage may reach a
    package registry); a throwaway remote Docker host (`remote=True`, REMOTE_SANDBOX) defaults to
    'allow' because it exists solely to build an arbitrary repo's own Dockerfile and is destroyed
    after the run. Set SANDBOX_BUILD_NETWORK=deny on the worker to forbid even those."""
    v = os.environ.get(BUILD_NETWORK_ENV)
    if v is not None and v.strip():
        return "allow" if v.strip().lower() in {"allow", "1", "true", "yes"} else "deny"
    return "allow" if remote else "deny"


def _dockerfile_instructions(text: str) -> list[str]:
    out: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if not buf and (not line.strip() or line.strip().startswith("#")):
            continue
        if line.endswith("\\"):
            buf += line[:-1].rstrip() + " "
            continue
        out.append((buf + line).strip())
        buf = ""
    if buf.strip():
        out.append(buf.strip())
    return out


def _requirements_dir_ok(d: Path) -> bool:
    """A `requirements/` directory counts as manifests only when every file in it is a
    requirements file; a local package there is repository code."""
    if not d.is_dir():
        return False
    files = [f for f in d.rglob("*") if f.is_file()]
    return bool(files) and all(any(fnmatch.fnmatch(f.name, p) for p in REQUIREMENTS_DIR_FILES) for f in files)


def _is_manifest_source(tok: str, root: Path | None = None) -> bool:
    t = tok.strip().strip("'\"")
    if not t or t in {".", "./", "*"}:
        return False
    if t.startswith(("--", "http://", "https://")):
        return False
    base = posixpath.basename(t.rstrip("/"))
    if base == "requirements" or "requirements" in t.split("/")[:-1]:
        # a copied directory: only manifests if its contents are, which needs the build context
        if root is None:
            return False
        target = root / t.lstrip("./").rstrip("/")
        if target.is_file():
            return any(fnmatch.fnmatch(target.name, p) for p in REQUIREMENTS_DIR_FILES)
        return _requirements_dir_ok(target)
    return any(fnmatch.fnmatch(base, pat) for pat in MANIFEST_PATTERNS)


def _validate_install_command(tokens: list[str]) -> tuple[str, list[str]] | None:
    """(manager, hardened tokens) for one supported package-manager install command, else None.
    Grammar: [VAR=value ...] (npm ci|npm install|yarn [install]|pnpm install|pnpm i|pip[3] install|
    apt-get update|apt-get install|apt update|apt install|apk add) [args]. pip may not install local
    paths or editable packages (that would run repository code with network)."""
    while tokens and ENV_ASSIGN_RE.match(tokens[0]):
        tokens = tokens[1:]
    if not tokens:
        return None
    head = tokens[0].lower()
    sub = tokens[1].lower() if len(tokens) > 1 else ""
    args = tokens[2:]
    if head == "npm" and sub in {"ci", "install", "i"}:
        mgr = "npm"
    elif head == "pnpm" and sub in {"install", "i"}:
        mgr = "pnpm"
    elif head == "yarn" and (sub in {"", "install"} or sub.startswith("--")):
        mgr = "yarn"
        if sub.startswith("--"):  # `yarn --frozen-lockfile`
            args = tokens[1:]
            sub = ""
    elif head in {"pip", "pip3"} and sub == "install":
        mgr = "pip"
        expect_file = False
        for a in args:
            if expect_file:
                expect_file = False
                continue
            if a in {"-r", "--requirement", "-c", "--constraint"}:
                expect_file = True
                continue
            if a in {"-e", "--editable"} or a.startswith(("-e", "--editable=")):
                return None
            if a.startswith((".", "/", "~")) or a.startswith("file:"):
                return None  # a local path is repository code
    elif (head in {"apt-get", "apt"} and sub in {"update", "install"}) or (head == "apk" and sub == "add"):
        mgr = "os"
    elif head == "composer" and sub == "install":
        mgr = "composer"
        if "--no-scripts" not in args:  # the root composer.json's scripts are repository code
            args = [*args, "--no-scripts"]
    elif head == "go" and sub == "mod" and len(tokens) > 2 and tokens[2].lower() == "download":
        mgr = "go"
        out = tokens[:3]
        return mgr, out
    else:
        return None
    out = tokens[:2] if sub or mgr != "yarn" else tokens[:1]
    if mgr == "yarn" and not sub:
        out = ["yarn", "install"]
    if mgr == "pip" and "--no-cache-dir" not in args:
        args = ["--no-cache-dir", *args]
    return mgr, [*out, *args]


def _harden_install_run(run_text: str) -> str | None:
    """Allow only package-manager install commands in the network dependency stage (the root
    package's own lifecycle scripts are stripped before it runs; see NODE_STRIP_ROOT_SCRIPTS).
    Returns None when the
    RUN line contains anything else, including shell substitutions, variables, redirects, pipes
    or subshells (`npm install $(node -e ...)` would run code with network)."""
    hardened = _harden_install(run_text)
    return hardened[0] if hardened else None


def _harden_install(run_text: str) -> tuple[str, set[str]] | None:
    """(hardened RUN line, package managers used) or None."""
    body = run_text[3:].strip() if run_text[:3].upper() == "RUN" else run_text
    if body.startswith("--") or body.startswith("["):  # RUN --mount/--secret or exec form
        return None
    parts = re.split(r"\s*(&&|\|\||;)\s*", body)
    out: list[str] = []
    managers: set[str] = set()
    for i, part in enumerate(parts):
        if i % 2 == 1:
            out.append(f" {part} ")
            continue
        p = part.strip()
        if not p:
            return None
        if p == APT_CLEANUP:
            out.append(p)
            continue
        if SHELL_META_RE.search(p):
            return None
        try:
            tokens = shlex.split(p)
        except ValueError:
            return None
        res = _validate_install_command(tokens)
        if res is None:
            return None
        managers.add(res[0])
        out.append(shlex.join(res[1]))
    return "RUN " + "".join(out).strip(), managers


# The network stage must not run repository code. In a manifest-only stage the only repository
# code npm/yarn/pnpm would run is the ROOT package.json's lifecycle scripts, so the harness strips
# them before installing; dependency install scripts (registry code, e.g. native modules fetching
# prebuilt binaries) still run, as they would in any install. The root hooks then run in the
# offline stage, after the real source and package.json are copied.
NODE_KEEP = ".proofpatch-package.json"  # the untouched manifest, restored in the offline stage
NODE_STRIP_ROOT_SCRIPTS = (
    "RUN node -e \"const fs=require('fs');if(fs.existsSync('package.json')){"
    f"fs.copyFileSync('package.json','{NODE_KEEP}');"
    "const p=JSON.parse(fs.readFileSync('package.json','utf8'));delete p.scripts;"
    "fs.writeFileSync('package.json',JSON.stringify(p,null,2))}\"")
# a Dockerfile that never re-copies package.json would otherwise keep the stripped one
NODE_OFFLINE_HOOKS = (f"RUN if [ -f {NODE_KEEP} ]; then mv {NODE_KEEP} package.json; fi "
                      "&& npm run --if-present preinstall && npm run --if-present install "
                      "&& npm run --if-present postinstall && npm run --if-present prepare")


# the one external-image copy the splitter accepts in the network dependency stage
COMPOSER_COPY_FLAG = "--from=composer:2"
COMPOSER_COPY_OPERANDS = ["/usr/bin/composer", "/usr/local/bin/composer"]


def _copy_flags_operands(parts: list[str]) -> tuple[list[str], list[str]]:
    """(leading flags, operands) of a COPY/ADD instruction. Docker reads flags only at the front:
    a `--from=...` token after the first operand is an ordinary source path, not a flag."""
    flags: list[str] = []
    i = 1
    while i < len(parts) and parts[i].startswith("--"):
        flags.append(parts[i])
        i += 1
    return flags, parts[i:]


SYSTEM_DIRS = ("/bin", "/sbin", "/lib", "/lib64", "/etc", "/usr", "/dev", "/proc", "/sys")


def _manifest_copy_ok(ins: str, workdir: str) -> bool:
    """May this COPY run in the network stage? The manifest must keep a manifest's file name and stay
    out of system directories. Otherwise `COPY go.sum ../usr/local/go/bin/go`, or a rename to `go` in
    a directory on PATH, would replace a tool that runs with network next."""
    parts = ins.split()
    flags, operands = _copy_flags_operands(parts)
    if parts[0].upper() != "COPY" or len(operands) < 2:
        return False  # ADD unpacks archives, whatever they are named
    if any(f.startswith("--chmod") for f in flags):
        return False
    dest = operands[-1]
    if re.search(r"""[$"'\\\[\]]""", dest):
        return False  # not a literal path: cannot be checked
    full = posixpath.normpath(posixpath.join(workdir, dest))
    full = "/" + full.lstrip("/") if full.startswith("/") else full
    if full != "/usr/src" and not full.startswith("/usr/src/") \
            and any(full == d or full.startswith(d + "/") for d in SYSTEM_DIRS):
        return False
    if dest.endswith("/") or posixpath.basename(dest) in {".", ".."} or full == posixpath.normpath(workdir):
        return True  # a directory: every file keeps its own name
    name = posixpath.basename(full)
    if name == "requirements" or any(fnmatch.fnmatch(name, pat) for pat in MANIFEST_PATTERNS):
        return True
    # a requirements file copied to the same file name (`requirements/base.txt requirements/base.txt`)
    if len(operands) == 2:
        src = operands[0]
        sbase = posixpath.basename(src.rstrip("/"))
        if sbase == name and ("requirements" in src.split("/")[:-1]
                              or fnmatch.fnmatch(sbase, "requirements*.txt")):
            return True
    return False


def split_dockerfile_for_deps(dockerfile: str, deps_image: str, root: Path | None = None) -> tuple[str, str] | None:
    """Split a single-stage Dockerfile into (manifest-only dependency fetch, offline app build).

    Only Dockerfiles that copy manifests and install dependencies BEFORE any repository source is
    copied can be split; multi-stage Dockerfiles, COPY --from, installs after COPY . and any
    non-install RUN in the network phase return None (they fall back to the build policy).
    `root` (the build context) lets a copied `requirements/` directory be checked file by file.
    The root package's lifecycle hooks are stripped from the network stage and run offline after
    the copy;
    CMD/ENTRYPOINT/EXPOSE declared before the split are kept and ARGs re-declared."""
    instructions = _dockerfile_instructions(dockerfile)
    froms = [i for i, x in enumerate(instructions) if x.upper().startswith("FROM ")]
    if len(froms) != 1 or froms[0] != 0:
        return None
    source_idx = None
    for i, ins in enumerate(instructions):
        parts = ins.split()
        cmd = parts[0].upper()
        if cmd not in {"COPY", "ADD"}:
            continue
        flags, operands = _copy_flags_operands(parts)
        if any(f.startswith("--from") for f in flags):
            # single-stage (checked above): --from names an external image, never the build
            # context. Only a copy we generated ourselves is allowed in the network stage:
            # `COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer`. An arbitrary
            # external image could place an executable over npm/pip and run it with network.
            if flags != [COMPOSER_COPY_FLAG] or operands != COMPOSER_COPY_OPERANDS:
                return None
            # it stays in the prefix and lands in the deps image, which the app stage builds on
            continue
        if len(operands) < 2:
            continue
        sources = operands[:-1]
        if any(not _is_manifest_source(s, root) for s in sources):
            source_idx = i
            break
    if source_idx is None or source_idx == 0:
        return None
    prefix, rest = instructions[:source_idx], instructions[source_idx:]
    deps_lines: list[str] = []
    workdir = "/"
    keep_meta: list[str] = []  # CMD/ENTRYPOINT/EXPOSE before the split: still the image's config
    args_lines: list[str] = []  # ARGs are per-stage: re-declare them for the app stage
    managers: set[str] = set()
    for ins in prefix:
        cmd = ins.split()[0].upper()
        if cmd == "RUN":
            hardened = _harden_install(ins)
            if hardened is None:
                return None
            if hardened[1] & {"npm", "yarn", "pnpm"} and not managers & {"npm", "yarn", "pnpm"}:
                deps_lines.append(NODE_STRIP_ROOT_SCRIPTS)
            managers |= hardened[1]
            deps_lines.append(hardened[0])
        elif cmd == "ARG":
            deps_lines.append(ins)
            args_lines.append(ins)
        elif cmd == "WORKDIR":
            workdir = posixpath.join(workdir, ins.split(None, 1)[1].strip().strip("'\""))
            deps_lines.append(ins)
        elif cmd in {"COPY", "ADD"}:
            flags, operands = _copy_flags_operands(ins.split())
            harness_copy = flags == [COMPOSER_COPY_FLAG] and operands == COMPOSER_COPY_OPERANDS
            if not harness_copy and not _manifest_copy_ok(ins, workdir):
                return None
            deps_lines.append(ins)
        elif cmd in {"FROM", "ENV", "LABEL"}:
            deps_lines.append(ins)
        elif cmd in {"CMD", "ENTRYPOINT", "EXPOSE"}:
            keep_meta.append(ins)
        else:
            return None
    if not managers:
        return None
    for ins in rest:
        parts = ins.split()
        cmd = parts[0].upper()
        if cmd in {"COPY", "ADD"} and any(f.startswith("--from") for f in _copy_flags_operands(parts)[0]):
            return None
        if cmd == "RUN" and NETWORK_INSTALL_RE.search(ins):
            return None
    rest = list(rest)
    if managers & {"npm", "yarn", "pnpm"}:
        # hooks need the copied source and must run as the install user (before any USER switch)
        at = next((i for i, ins in enumerate(rest)
                   if ins.split()[0].upper() not in {"COPY", "ADD", "ENV", "ARG", "WORKDIR", "LABEL"}), len(rest))
        rest.insert(at, NODE_OFFLINE_HOOKS)
    deps_df = "\n".join(deps_lines) + "\n"
    app_df = "\n".join([f"FROM {deps_image}", *args_lines, *keep_meta, *rest]) + "\n"
    return deps_df, app_df


def _django_split_dockerfile(root: Path, deps_image: str) -> tuple[str, str] | None:
    """The generated Django image in two phases: requirements (plus django when missing) fetched
    from manifests only, then the source, the sandbox settings wrapper and the start command in
    the offline stage. pyproject installs need the source and fall back to the build policy."""
    try:
        full = _django_dockerfile(root).splitlines()
    except SandboxError:
        return None
    manage = _django_manage(root)
    app_dir = manage.parent if manage is not None else root
    dep_dir = _manifest_app_dir(root) or app_dir
    req = dep_dir / "requirements.txt"
    env_line = next(l for l in full if l.startswith("ENV "))
    if req.is_file():
        extra = "" if _requires(_read(req), "django") else " django"
        deps = ["FROM python:3.12-slim", env_line, "WORKDIR /deps",
                f"COPY {req.relative_to(root).as_posix()} ./requirements.txt"]
        for extra_req in sorted(dep_dir.glob("requirements*.txt")):
            if extra_req.name != "requirements.txt":
                deps.append(f"COPY {extra_req.relative_to(root).as_posix()} ./{extra_req.name}")
        req_dir = dep_dir / "requirements"
        if req_dir.is_dir():
            if not _requirements_dir_ok(req_dir):
                return None
            deps.append(f"COPY {req_dir.relative_to(root).as_posix()} ./requirements")
        deps.append(f"RUN pip install --no-cache-dir -r requirements.txt{extra}")
    elif (dep_dir / "pyproject.toml").is_file():
        return None
    else:
        deps = ["FROM python:3.12-slim", "RUN pip install --no-cache-dir django"]
    # the offline stage: everything the generated image does except installing packages
    app = [f"FROM {deps_image}"] + [l for l in full[1:] if not l.startswith("RUN pip install")]
    return "\n".join(deps) + "\n", "\n".join(app) + "\n"


def php_split_dockerfile(root: Path, deps_image: str) -> tuple[str, str] | None:
    """The generated Laravel image in two phases: the harness's own image setup and
    `composer install --no-scripts` from composer.json/composer.lock only (no repository code
    runs: Composer scripts are disabled), then the source copy, autoload dump and start command in
    the offline stage."""
    try:
        full = _php_dockerfile(root).splitlines()
    except SandboxError:
        return None
    if "COPY . /app" not in full:
        return None
    cut = full.index("COPY . /app")
    deps, rest = full[:cut], full[cut:]
    if not any(l.startswith("RUN composer install") for l in deps):
        return None
    workdir = next((l for l in reversed(deps) if l.startswith("WORKDIR ")), None)
    env = [l for l in deps if l.startswith("ENV ")]
    app = [f"FROM {deps_image}", *env, *([workdir] if workdir else []), *rest]
    return "\n".join(deps) + "\n", "\n".join(app) + "\n"


def python_split_dockerfile(root: Path, framework: str, deps_image: str) -> tuple[str, str] | None:
    """Two-phase Dockerfile for a generated Python app: requirements/framework packages are fetched
    from manifests only; the application source is copied and run in an offline build. pyproject
    repos need the source to install and fall back to the build policy."""
    if framework == "django":
        return _django_split_dockerfile(root, deps_image)
    entry = python_entry(root, framework)
    if entry is None:
        return None
    app_dir = python_app_dir(root)
    dep_dir = _manifest_app_dir(root) or app_dir
    rel = app_dir.relative_to(root).as_posix()
    prefix = f"{rel}/" if rel not in ("", ".") else ""
    port = _guess_python_port(root, framework)
    module, var = entry
    env_line = "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp"
    runner = (["python", "-m", "uvicorn", f"{module}:{var}", "--host", "0.0.0.0", "--port", str(port)]
              if framework == "fastapi" else
              ["python", "-m", "flask", "--app", f"{module}:{var}", "run", "--host", "0.0.0.0", "--port", str(port)])
    req = dep_dir / "requirements.txt"
    if req.is_file():
        extra = " uvicorn" if framework == "fastapi" and not _requires(_read(req), "uvicorn") else ""
        deps = ["FROM python:3.12-slim", env_line, "WORKDIR /deps"]
        deps.append(f"COPY {req.relative_to(root).as_posix()} ./requirements.txt")
        for extra_req in sorted(dep_dir.glob("requirements*.txt")):
            if extra_req.name != "requirements.txt":
                deps.append(f"COPY {extra_req.relative_to(root).as_posix()} ./{extra_req.name}")
        req_dir = dep_dir / "requirements"
        if req_dir.is_dir():
            if not _requirements_dir_ok(req_dir):
                return None  # a local package, not manifests: cannot isolate it from the network
            src = req_dir.relative_to(root).as_posix()
            deps.append(f"COPY {src} ./requirements")
        deps.append(f"RUN pip install --no-cache-dir -r requirements.txt{extra}")
        app = [f"FROM {deps_image}", env_line, f"WORKDIR /app{('/' + rel) if prefix else ''}",
               "COPY . /app", "USER 65534:65534", "CMD " + json.dumps(runner)]
        return "\n".join(deps) + "\n", "\n".join(app) + "\n"
    if (dep_dir / "pyproject.toml").is_file():
        return None  # pip install . needs the source; cannot isolate it from the network phase
    pkgs = "fastapi uvicorn" if framework == "fastapi" else "flask"
    deps = ["FROM python:3.12-slim", f"RUN pip install --no-cache-dir {pkgs}"]
    app = [f"FROM {deps_image}", env_line, f"WORKDIR /app{('/' + rel) if prefix else ''}",
           "COPY . /app", "USER 65534:65534", "CMD " + json.dumps(runner)]
    return "\n".join(deps) + "\n", "\n".join(app) + "\n"


def detect_spec(root: Path, lang: str = "js") -> TargetSpec:
    """Known benchmark targets get a profile; anything else gets a generic Node profile, or a Python
    or PHP one when the pipeline found only that language's candidates."""
    if lang == "python":
        return python_spec(root)
    if lang == "php":
        return php_spec(root)
    if lang == "go":
        return go_spec(root)
    pkg = _pkg(root)
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    if pkg.get("name") == "owasp-nodejs-goat":
        return TargetSpec(
            label="nodegoat", port=4000, health_path="/login",
            env={"MONGODB_URI": "mongodb://mongo:27017/nodegoat"},
            cmd=["sh", "-c", "node artifacts/db-reset.js && exec node server.js"],
            services=[MONGO],
            notes=("The database is seeded with NodeGoat's own data. Test account: userName=user1, "
                   "password=User1_123 (log in with POST /login as a form, which sets a session cookie "
                   "and redirects to /dashboard). Forms are urlencoded. Cookies carry over between steps."),
        )
    services, env = [], {}
    if "mongodb" in deps or "mongoose" in deps:
        services.append(MONGO)
        env = {k: "mongodb://mongo:27017/app" for k in ("MONGODB_URI", "MONGO_URL", "MONGO_URI", "DATABASE_URL")}
    if "next" in deps:
        port = _guess_port(root)
        return TargetSpec(
            label=pkg.get("name") or root.name, port=port, services=services,
            env={**env, "PORT": str(port), "NODE_ENV": "production", "NEXT_TELEMETRY_DISABLED": "1"},
            tmpfs=["/app/.next/cache:uid=1000,gid=1000"],  # next start writes its image cache here
            notes=("The app is a Next.js app: App Router handlers live in app/**/route.ts, Pages API routes "
                   "in pages/api/**; JSON bodies are read with request.json(), query values with "
                   "request.nextUrl.searchParams."))
    port = _guess_port(root)
    env.setdefault("PORT", str(port))  # apps that read process.env.PORT listen where the probe looks
    if "nuxt" in deps:
        env.setdefault("NITRO_PORT", str(port))
        env.setdefault("NITRO_HOST", "0.0.0.0")
        env.setdefault("HOST", "0.0.0.0")
    if "@sveltejs/kit" in deps:
        env.setdefault("HOST", "0.0.0.0")
    return TargetSpec(label=pkg.get("name") or root.name, port=port, env=env, services=services,
                      health_path="/health" if "'/health'" in _read(root / "server.js") else "/")


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except OSError:
        return ""


def copy_source(root: Path, dest: Path) -> Path:
    """Copy the repo (without node_modules/.git) to where it can be built and later patched."""
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(root, dest, ignore=COPY_SKIP)
    return dest


def _docker(*args: str, timeout: int = 120, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, **env} if env else None)
    if check and r.returncode != 0:
        raise SandboxError(f"docker {' '.join(args[:2])} failed: {(r.stderr or r.stdout).strip()[-400:]}")
    return r


# The probe runs the plan step by step with a cookie jar, never follows redirects (so a login's
# Set-Cookie is kept), and prints one JSON line per step.
PROBE_JS = r"""
const plan = JSON.parse(process.env.PLAN);
const jar = {};
const cookie = () => Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
(async () => {
  for (const s of plan.steps) {
    const headers = {};  // lower-cased so a model's Content-Type can't duplicate ours
    for (const [k, v] of Object.entries(s.headers || {})) headers[k.toLowerCase()] = v;
    let body;
    if (s.body !== undefined && s.body !== null) {
      if (s.form && typeof s.body === 'object') {
        body = new URLSearchParams(s.body).toString();
        headers['content-type'] = 'application/x-www-form-urlencoded';
      } else if (typeof s.body === 'object') {
        body = JSON.stringify(s.body);
        headers['content-type'] = headers['content-type'] || 'application/json';
      } else body = String(s.body);
    }
    if (Object.keys(jar).length) headers.cookie = cookie();
    const out = { method: s.method || 'GET', path: s.path };
    try {
      const r = await fetch(plan.base + s.path, { method: out.method, headers, body, redirect: 'manual',
                                                  signal: AbortSignal.timeout(15000) });
      for (const c of r.headers.getSetCookie()) { const [kv] = c.split(';'); const i = kv.indexOf('=');
        jar[kv.slice(0, i).trim()] = kv.slice(i + 1).trim(); }
      out.status = r.status; out.location = r.headers.get('location');
      out.content_type = r.headers.get('content-type');
      out.body = (await r.text()).slice(0, 1000000);  // full page: markers often sit below a long <head>
    } catch (e) { out.error = String(e && e.message || e); }
    console.log(JSON.stringify(out));
  }
})();
"""


class Sandbox:
    """Context manager: `with Sandbox(src_dir, spec) as sb: sb.fire(plan)`. Always torn down."""

    def __init__(self, src: Path, spec: TargetSpec, tag: str | None = None):
        self.src, self.spec = src, spec
        self.id = tag or uuid.uuid4().hex[:8]
        self.net = f"pp-net-{self.id}"
        self.app = f"pp-app-{self.id}"
        self.image = f"proofpatch/run:{spec.label.lower().replace('/', '-')[:40]}-{self.id}"
        self.containers: list[str] = []
        self.build_log = ""
        self.env = spec.docker_env
        self.build_s: float | None = None   # §14.1: sandbox build and startup timings
        self.up_s: float | None = None
        self.extra_images: list[str] = []   # temporary manifest-only dependency images
        self.build_network_used: str | None = None  # None | dependency_fetch | full_build
        self.build_policy = build_network_policy(remote=bool(spec.docker_env))

    def _d(self, *args: str, **kw) -> subprocess.CompletedProcess:
        return _docker(*args, env=self.env, **kw)

    # lifecycle -------------------------------------------------------------------------------
    def _cleanup_extra_images(self) -> None:
        for img in self.extra_images:
            self._d("rmi", "-f", img, check=False)
        self.extra_images.clear()

    def _finish_build(self, t_build: float, log: str = "") -> None:
        self.build_s = round(time.time() - t_build, 2)
        if log:
            self.build_log = log[-2000:]

    def _copy_hint(self, log: str) -> str:
        if "COPY failed" in log:
            return (". The Dockerfile copies files that are outside the folder being built — a folder "
                    "URL inside a monorepo often needs files from the repository root; try the "
                    "repository root or a standalone app")
        return ""

    def _build_split(self, deps_df: str, app_df: str, t_build: float) -> None:
        """Build the manifest-only dependency image (network allowed for the package registry,
        repository lifecycle scripts disabled), then build the app image with --network none."""
        deps_img = f"{self.image}-deps"
        deps_path = self.src.parent / f"{self.src.name}.deps.Dockerfile"
        app_path = self.src.parent / f"{self.src.name}.offline.Dockerfile"
        deps_path.write_text(deps_df.replace(DEPS_PLACEHOLDER, deps_img))
        app_path.write_text(app_df.replace(DEPS_PLACEHOLDER, deps_img))
        self.extra_images.append(deps_img)
        r1 = self._d("build", "-q", "--network", "default", "-f", str(deps_path), "-t", deps_img, str(self.src),
                     timeout=600, check=False)
        log1 = (r1.stdout + r1.stderr)[-1500:]
        if r1.returncode != 0:
            self._cleanup_extra_images()
            self._finish_build(t_build, log1)
            raise SandboxError(
                "dependency fetch failed (manifest-only build; the app source was not copied into this "
                f"stage): {log1[-400:]}. If the manifest needs local files (for example `-e .`), use a "
                f"prepared target or set {BUILD_NETWORK_ENV}=allow to permit a full network build.")
        self.build_network_used = "dependency_fetch"
        r2 = self._d("build", "-q", "--network", "none", "-f", str(app_path), "-t", self.image, str(self.src),
                     timeout=600, check=False)
        log2 = (r2.stdout + r2.stderr)[-1500:]
        self.build_log = (log1 + "\n" + log2)[-2000:]
        self._cleanup_extra_images()
        self._finish_build(t_build)
        if r2.returncode != 0:
            raise SandboxError(f"image build failed (offline app build){self._copy_hint(log2)}: {log2[-400:]}")

    def build(self) -> None:
        t_build = time.time()
        self.build_network_used = None
        # policy is worker-side: the Docker CLI flag is sent to whichever daemon `self.env` points
        # at (a throwaway remote sandbox defaults to allow; see build_network_policy)
        self.build_policy = build_network_policy(remote=bool(self.env))
        pre = self.spec.prebuilt
        if pre:  # prepared target: no step of the repo's own Dockerfile runs
            df = self.src.parent / f"{self.src.name}.proofpatch.Dockerfile"
            chown = pre.get("chown") or f"{pre['user']}:{pre['user']}"
            # a compiled target (Next.js) rebuilds from the copied source, so a patch takes effect;
            # the command is ours (targets.py), not the repo's, and the build has no network
            compile_ = f"RUN {pre['compile']}\n" if pre.get("compile") else ""
            df.write_text(f"FROM {pre['image']}\nCOPY --chown={chown} . {pre['workdir']}\n"
                          f"USER {pre['user']}\n{compile_}")
            args = ["build", "-q", "--network", "none", "-f", str(df), "-t", self.image, str(self.src)]
            r = self._d(*args, timeout=600, check=False)
            self.build_log = (r.stdout + r.stderr)[-2000:]
            self._finish_build(t_build)
            if r.returncode != 0:
                hint = " (is this target prepared? run scripts/public_prepare.sh)"
                raise SandboxError(f"image build failed{hint}: {self.build_log[-400:]}")
            return
        if OFFLINE_BUILD and not self.env:  # a throwaway remote sandbox may build anything
            raise SandboxError("this worker only builds prepared targets (see scripts/public_prepare.sh)")
        own_path = self.src / "Dockerfile"
        own_dockerfile = own_path.exists()
        if own_dockerfile:
            df_path = own_path
        else:
            # generated Dockerfiles live beside the source, never in it: a patched copy of the
            # source must take the same (generated, splittable) path as the original
            df_path = self.src.parent / f"{self.src.name}.generated.Dockerfile"
            df_path.write_text(default_dockerfile(self.src, self.spec.lang))
        text = df_path.read_text(errors="replace")
        # Fail fast, before docker: a folder URL inside a monorepo often has a Dockerfile that
        # copies files from the repository root (workspace lockfiles, packages/), which cannot
        # exist in a build context made of this folder alone.
        missing = missing_copy_sources(text, self.src)
        if missing:
            raise SandboxError(
                "the Dockerfile copies files that are not in this folder: "
                + ", ".join(missing[:5])
                + ". A folder URL inside a monorepo usually needs files from the repository root; "
                "try the repository root or a standalone app")
        split = None
        if not own_dockerfile and self.spec.lang == "python":
            split = python_split_dockerfile(self.src, _py_framework(self.src) or "fastapi", DEPS_PLACEHOLDER)
        elif not own_dockerfile and self.spec.lang == "php":
            split = php_split_dockerfile(self.src, DEPS_PLACEHOLDER)
        else:
            split = split_dockerfile_for_deps(text, DEPS_PLACEHOLDER, self.src)
        if split is not None:
            try:
                self._build_split(split[0], split[1], t_build)
                return
            except SandboxError:
                if self.build_policy != "allow":
                    raise
                # allow: the split could not build this target (e.g. `-e .` in requirements);
                # fall through to the original Dockerfile with a full network build
                self.build_network_used = None
        # Not splittable: try a fully offline build first. Network is denied by default; an
        # explicit SANDBOX_BUILD_NETWORK=allow opts into a full network build.
        dfile = ["-f", str(df_path)]
        r = self._d("build", "-q", "--network", "none", *dfile, "-t", self.image, str(self.src),
                    timeout=600, check=False)
        log = (r.stdout + r.stderr)[-2000:]
        if r.returncode == 0:
            self.build_log = log
            self._finish_build(t_build)
            return
        if self.build_policy == "allow":
            r2 = self._d("build", "-q", "--network", "default", *dfile, "-t", self.image, str(self.src),
                         timeout=600, check=False)
            self.build_log = (r2.stdout + r2.stderr)[-2000:]
            self._finish_build(t_build)
            if r2.returncode == 0:
                self.build_network_used = "full_build"
                return
            raise SandboxError(f"image build failed{self._copy_hint(self.build_log)}: {self.build_log[-400:]}")
        self.build_log = log
        self._finish_build(t_build)
        raise SandboxError(
            "image build failed under the offline build policy (--network none): "
            + (self._copy_hint(log) + ": " if self._copy_hint(log) else "")
            + f"{log[-400:]}. This Dockerfile could not be split into a manifest-only dependency fetch and "
            "an offline app build (for example a multi-stage Dockerfile or an install after COPY .). "
            f"Use a prepared target or set {BUILD_NETWORK_ENV}=allow to permit a network build.")

    def up(self) -> "Sandbox":
        t_up = time.time()
        self.build()
        self._d("network", "create", "--internal", self.net)
        for svc in self.spec.services:
            name = f"pp-{svc.name}-{self.id}"
            self._d("run", "-d", "--name", name, "--network", self.net, "--network-alias", svc.alias,
                    *svc.args, svc.image, *svc.cmd)
            self.containers.append(name)
            if svc.ready_cmd:
                self._wait(lambda n=name, c=svc.ready_cmd: self._d("exec", n, *c, check=False, timeout=15).returncode == 0,
                           f"{svc.name} did not become ready")
        env = [a for k, v in self.spec.env.items() for a in ("-e", f"{k}={v}")]
        extra_tmpfs = [a for t in self.spec.tmpfs for a in ("--tmpfs", t)]
        self._d("run", "-d", "--name", self.app, "--network", self.net, "--network-alias", "target",
                "--memory", "256m", "--memory-swap", "256m", *HARDEN, "--read-only", "--tmpfs", "/tmp:rw,size=64m",
                *extra_tmpfs, *env, self.image, *self.spec.cmd)
        self.containers.append(self.app)
        self._wait_healthy()
        self.up_s = round(time.time() - t_up, 2)
        return self

    def _wait_healthy(self) -> None:
        health = {"base": self.spec.base_url, "steps": [{"method": "GET", "path": self.spec.health_path}]}
        self._wait(lambda: any("status" in s for s in self._probe(health, timeout=20)),
                   "target did not answer its health check")

    def down(self) -> None:
        for c in reversed(self.containers):
            self._d("rm", "-f", c, check=False)
        self.containers.clear()
        self._d("network", "rm", self.net, check=False)
        self._cleanup_extra_images()
        self._d("rmi", "-f", self.image, check=False)

    def __enter__(self) -> "Sandbox":
        try:
            return self.up()
        except Exception:
            self.down()
            raise

    def __exit__(self, *exc) -> None:
        self.down()

    # use ---------------------------------------------------------------------------------------
    def fresh(self) -> "Sandbox":
        """A new sandbox of the same target, for a baseline check: no state the attack left behind."""
        return Sandbox(self.src, self.spec)

    def fire(self, steps: list[dict]) -> list[dict]:
        return self._probe({"base": self.spec.base_url, "steps": steps})

    def restart(self) -> None:
        self._d("start", self.app)
        self._wait_healthy()

    def logs(self, tail: int = 60) -> str:
        r = self._d("logs", "--tail", str(tail), self.app, check=False)
        return (r.stdout + r.stderr)[-4000:]

    def canary_log(self, tail: int = 200) -> str:
        """Request lines the SSRF canary received (empty when this sandbox has no canary)."""
        name = f"pp-canary-{self.id}"
        if name not in self.containers:
            return ""
        r = self._d("logs", "--tail", str(tail), name, check=False)
        return "\n".join(line for line in (r.stdout + r.stderr).splitlines() if line.startswith("CANARY "))

    def running(self) -> bool:
        r = self._d("inspect", "-f", "{{.State.Running}}", self.app, check=False)
        return r.stdout.strip() == "true"

    # internals ---------------------------------------------------------------------------------
    def _probe(self, plan: dict, timeout: int = PROBE_TIMEOUT_S) -> list[dict]:
        try:
            r = subprocess.run(
                ["docker", "run", "--rm", "--network", self.net, "--memory", "128m", "--memory-swap", "128m",
                 *HARDEN, "--read-only", "--user", "1000:1000", "-e", "PLAN=" + json.dumps(plan),
                 PROBE_IMG, "node", "-e", PROBE_JS],
                capture_output=True, text=True, timeout=timeout, env={**os.environ, **self.env} if self.env else None)
        except subprocess.TimeoutExpired:
            return [{"error": f"probe timed out after {timeout}s"}]
        out = []
        for line in r.stdout.splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        if not out and r.returncode != 0:
            out.append({"error": r.stderr.strip()[-300:]})
        return out

    @staticmethod
    def _wait(ok, msg: str, seconds: int = 60) -> None:
        end = time.time() + seconds
        while time.time() < end:
            if ok():
                return
            time.sleep(1)
        raise SandboxError(msg)
