"""Step 1 (after the code is fetched): identify the stack from its manifests, so a repo proofpatch
cannot map is told so plainly instead of ending in a misleading "nothing to prove".

No model calls: package.json dependencies, Python requirement files, and the manifests of other
ecosystems (go.mod, pom.xml, Gemfile, ...). A folder without a manifest falls back to the imports
in its source files. Each app found (a monorepo has several) gets a support level:
  full: mapped, triaged, proven in the sandbox and fixed (Express, Fastify, Hono, NestJS, Next.js, Remix, SvelteKit, Nuxt, Go, FastAPI, Flask, Django, Laravel)
  map:  mapped and triaged; findings stay "found, not yet proven"
  none: not supported yet
"""
import json
import re
from pathlib import Path

MAX_DEPTH = 3
SKIP = {"node_modules", ".git", "dist", "build", ".venv", "venv", "__pycache__", "site-packages", "vendor",
        "test", "tests", "examples", "docs", "fixtures"}

# package.json dependency -> (framework, support); first match wins, so NestJS beats the Express it uses
JS_FRAMEWORKS = [
    ("@nestjs/core", "NestJS", "full"),
    ("express", "Express", "full"),
    ("fastify", "Fastify", "full"),
    ("koa", "Koa", "none"),
    ("@hapi/hapi", "Hapi", "none"),
    ("hapi", "Hapi", "none"),
    ("@adonisjs/core", "AdonisJS", "none"),
    ("sails", "Sails", "none"),
    ("@loopback/core", "LoopBack", "none"),
    ("next", "Next.js", "full"),
    ("nuxt", "Nuxt", "full"),
    ("@sveltejs/kit", "SvelteKit", "full"),
    ("@remix-run/node", "Remix", "full"),
    ("hono", "Hono", "full"),
]
FRONTEND_DEPS = {"react", "vue", "svelte", "@angular/core", "solid-js", "preact", "vite"}
PY_FRAMEWORKS = [
    ("fastapi", "FastAPI", "full"),
    ("flask", "Flask", "full"),
    ("django", "Django", "full"),
    ("starlette", "Starlette", "none"),
    ("tornado", "Tornado", "none"),
    ("aiohttp", "aiohttp", "none"),
    ("sanic", "Sanic", "none"),
    ("bottle", "Bottle", "none"),
    ("pyramid", "Pyramid", "none"),
]
GO_FRAMEWORKS = [
    ("github.com/gin-gonic/gin", "Gin"),
    ("github.com/labstack/echo", "Echo"),
    ("github.com/gofiber/fiber", "Fiber"),
    ("github.com/go-chi/chi", "Chi"),
    ("github.com/gorilla/mux", "gorilla/mux"),
]
# Supported only since PR Guard began recording the stack an exploit was proven on (Go too).
ADDED_WITH_GO = {"Fastify", "Hono", "Nuxt", "SvelteKit", "Remix", "SvelteKit/Remix"}
OTHER_MANIFESTS = [
    ("go.mod", "Go"),
    ("pom.xml", "Java"),
    ("build.gradle", "Java/Kotlin"),
    ("build.gradle.kts", "Kotlin"),
    ("Gemfile", "Ruby"),
    ("composer.json", "PHP"),
    ("Cargo.toml", "Rust"),
    ("mix.exs", "Elixir"),
]
# no manifest at all: what the source imports. `exts` scopes a hint to that language's files:
# `Route::` in a Python constant must not read as Laravel.
SOURCE_HINTS = [
    (re.compile(r"""@nestjs/(core|common)"""), "NestJS", "TypeScript", "full", (".ts", ".tsx", ".js")),
    (re.compile(r"""require\(['"]express['"]\)|from ['"]express['"]"""), "Express", "JavaScript", "full",
     (".js", ".ts", ".mjs", ".cjs")),
    (re.compile(r"""require\(['"]fastify['"]\)|from ['"]fastify['"]"""), "Fastify", "JavaScript", "full",
     (".js", ".ts", ".mjs", ".cjs")),
    (re.compile(r"""from ['"]hono['"]"""), "Hono", "TypeScript", "full", (".js", ".ts", ".mjs", ".cjs")),
    (re.compile(r"""from ['"]@sveltejs/kit['"]|from ['"]@remix-run/"""), "SvelteKit/Remix", "TypeScript", "full",
     (".js", ".ts", ".mjs", ".cjs")),
    (re.compile(r"""from ['"]nuxt['"]|from ['"]h3['"]|defineEventHandler\s*\(|from ['"]nitropack"""), "Nuxt",
     "TypeScript", "full", (".js", ".ts", ".mjs", ".cjs")),
    (re.compile(r'"github\.com/gin-gonic/gin"'), "Gin", "Go", "full", (".go",)),
    (re.compile(r'"github\.com/labstack/echo'), "Echo", "Go", "full", (".go",)),
    (re.compile(r'"github\.com/gofiber/fiber'), "Fiber", "Go", "full", (".go",)),
    (re.compile(r'"github\.com/go-chi/chi'), "Chi", "Go", "full", (".go",)),
    (re.compile(r'"github\.com/gorilla/mux"'), "gorilla/mux", "Go", "full", (".go",)),
    (re.compile(r'"net/http"|^\s*func\s+\w+\s*\([^)]*http\.ResponseWriter', re.M),
     "net/http", "Go", "full", (".go",)),
    (re.compile(r"^\s*(from fastapi import|import fastapi)", re.MULTILINE), "FastAPI", "Python", "full", (".py",)),
    (re.compile(r"^\s*(from flask import|import flask)", re.MULTILINE), "Flask", "Python", "full", (".py",)),
    (re.compile(r"^\s*(from django|import django)", re.MULTILINE), "Django", "Python", "full", (".py",)),
    (re.compile(r"Illuminate\\|laravel/framework|Route::"), "Laravel", "PHP", "full", (".php",)),
    (re.compile(r"^<\?php", re.MULTILINE), "Other PHP", "PHP", "none", (".php",)),
]
NO_FRAMEWORK = "no server framework found"
SUPPORTED_TEXT = ("proofpatch maps Express, Fastify, Hono, NestJS, Next.js, Remix, SvelteKit, Nuxt, Go (net/http, Gin, "
                  "Echo, Fiber, Chi, gorilla/mux), FastAPI, Flask, Django and Laravel (all proven and fixed in a sandbox)")


def _manifests(root: Path) -> list[Path]:
    out: list[Path] = []

    def walk(d: Path, depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        try:
            entries = sorted(d.iterdir())
        except OSError:
            return
        for p in entries:
            if p.is_dir():
                if p.name not in SKIP and not p.name.startswith("."):
                    walk(p, depth + 1)
            elif p.name in {"package.json", "requirements.txt", "pyproject.toml", "Pipfile", "setup.py"} \
                    or p.name in dict(OTHER_MANIFESTS):
                out.append(p)

    walk(root, 0)
    return out


def _js_app(manifest: Path) -> tuple[str, str, str] | None:
    try:
        pkg = json.loads(manifest.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    language = "TypeScript" if "typescript" in deps or (manifest.parent / "tsconfig.json").exists() else "JavaScript"
    for dep, framework, support in JS_FRAMEWORKS:
        if dep in deps:
            return framework, "TypeScript" if framework == "NestJS" else language, support
    if deps.keys() & FRONTEND_DEPS:
        front = next(d for d in ("react", "vue", "svelte", "@angular/core", "solid-js", "preact", "vite") if d in deps)
        name = {"@angular/core": "Angular", "solid-js": "Solid", "vite": "Vite"}.get(front, front.capitalize())
        return f"{name} (frontend)", language, "none"
    if pkg.get("workspaces") or not deps:
        return None  # a workspace root or an empty manifest: the apps below it decide
    return NO_FRAMEWORK, language, "none"


def _py_app(manifest: Path) -> tuple[str, str, str] | None:
    try:
        text = manifest.read_text(errors="replace").lower()
    except OSError:
        return None
    for dep, framework, support in PY_FRAMEWORKS:
        if re.search(rf"(^|[\s\"'\[,]){re.escape(dep)}([\s=<>~!\[;,\"']|$)", text, re.MULTILINE):
            return framework, "Python", support
    return None


def _go_app(manifest: Path) -> tuple[str, str, str] | None:
    try:
        text = manifest.read_text(errors="replace")
    except OSError:
        return None
    for mod, framework in GO_FRAMEWORKS:
        if re.search(rf"""^\s*(?:require\s+)?['"]?{re.escape(mod)}\b""", text, re.M) or mod in text:
            return framework, "Go", "full"
    if re.search(r"^\s*module\s+\S+", text, re.M):
        return "net/http", "Go", "full"
    return None


def _php_app(manifest: Path) -> tuple[str, str, str] | None:
    try:
        data = json.loads(manifest.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    reqs = {**data.get("require", {}), **data.get("require-dev", {})}
    if "laravel/framework" in reqs or "laravel/laravel" in reqs:
        return "Laravel", "PHP", "full"
    return "PHP", "PHP", "none"


def detect(root: Path, before_go: bool = False) -> dict:
    """The apps under `root`. `before_go` answers as proofpatch did before it supported Go and the
    frameworks added with it, for exploits guarded back then without recording their stack."""
    apps: dict[str, dict] = {}
    for m in _manifests(root):
        rel = m.parent.relative_to(root).as_posix() or "."
        if m.name == "package.json":
            found = _js_app(m)
        elif m.name in {"requirements.txt", "pyproject.toml", "Pipfile", "setup.py"}:
            found = _py_app(m)
        elif m.name == "composer.json":
            found = _php_app(m)
        elif m.name == "go.mod" and not before_go:
            found = _go_app(m)
        else:
            found = ("", dict(OTHER_MANIFESTS)[m.name], "none")
        if not found:
            continue
        framework, language, support = found
        if before_go and framework in ADDED_WITH_GO:
            support = "none"
        current = apps.get(rel)
        if current is None or (current["support"] == "none" and support != "none"):
            apps[rel] = {"path": rel, "language": language, "framework": framework or language,
                         "support": support}
    if not apps:  # no manifest: look at what the source imports
        for pattern, framework, language, support, exts in SOURCE_HINTS:
            if before_go and (language == "Go" or framework in ADDED_WITH_GO):
                continue
            for f in (list(root.rglob("*.py"))[:300] + list(root.rglob("*.[jt]s"))[:300]
                      + list(root.rglob("*.php"))[:300] + list(root.rglob("*.go"))[:300]):
                if f.suffix not in exts or any(part in SKIP for part in f.relative_to(root).parts):
                    continue
                try:
                    if pattern.search(f.read_text(errors="replace")):
                        apps["."] = {"path": ".", "language": language, "framework": framework, "support": support}
                        break
                except OSError:
                    continue
            if apps:
                break
    listed = sorted(apps.values(), key=lambda a: a["path"])
    if any(a["framework"] != NO_FRAMEWORK for a in listed):  # a tooling-only root next to real apps is noise
        listed = [a for a in listed if a["framework"] != NO_FRAMEWORK]
    supported = any(a["support"] != "none" for a in listed)
    if supported:
        message = "Detected " + "; ".join(
            f"{a['framework']} ({a['language']})" + (f" in {a['path']}" if a["path"] != "." else "") + ": "
            + {"full": "fully supported", "map": "mapped and triaged, findings stay \"found, not yet proven\"",
               "none": "not supported yet"}[a["support"]] for a in listed)
    elif listed:
        what = ", ".join(f"{a['framework']} ({a['language']})" if a["framework"] != a["language"] else a["language"]
                         for a in listed)
        message = f"Detected {what}: not supported yet. {SUPPORTED_TEXT}."
    else:
        message = f"No supported language or framework was found: not supported yet. {SUPPORTED_TEXT}."
    return {"apps": listed, "supported": supported, "message": message}
