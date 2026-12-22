"""Step 1: get the code. Local path or GitHub URL -> capped list of JS files."""
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", "dist", "build", "coverage", ".next", ".venv", "venv", "__pycache__",
             "site-packages", "migrations", "tests", "test"}
JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
SCAN_EXTS = JS_EXTS | {".py", ".php", ".go"}  # every mapped language is also the one the patch step edits
MAX_FILE_BYTES = 200_000


@dataclass
class IngestResult:
    root: Path
    files: list[str]  # paths relative to root
    truncated: bool
    commit: str | None = None  # the commit these files are at, when that is certain


def is_url(src: str) -> bool:
    return src.startswith(("http://", "https://", "git@"))


# https://github.com/<owner>/<repo>/tree/<branch>/<folder...>: a folder inside a repo
TREE_URL = re.compile(r"^(https://github\.com/[\w.-]+/[\w.-]+?)(?:\.git)?/tree/([\w.-]+)(?:/(.+?))?/?$")
PASTE_NAME = "pasted.js"


class IngestError(ValueError):
    pass


def split_tree_url(url: str) -> tuple[str, str | None, str]:
    """(clone URL, branch or None, folder inside the repo). Branch names containing '/' are not supported."""
    if m := TREE_URL.match(url):
        return m.group(1) + ".git", m.group(2), m.group(3) or ""
    return url, None, ""


def clone(url: str, dest: Path) -> Path:
    """Shallow clone a public repo (or one folder of it, via a /tree/ URL). Never runs repo code."""
    repo, branch, sub = split_tree_url(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "clone", "--depth", "1", "--single-branch", "--no-tags"]
    cmd += ["--branch", branch] if branch else []
    r = subprocess.run([*cmd, repo, str(dest)], capture_output=True, text=True, timeout=120,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if r.returncode != 0:  # private, missing, or a typo: never prompt for credentials
        raise IngestError(f"could not clone {url} (is it a public repo?): {r.stderr.strip()[-200:]}")
    root = (dest / sub).resolve()
    if not root.is_relative_to(dest.resolve()) or not root.is_dir():
        raise IngestError(f"folder not found in the repo: {sub}")
    return root


def save_paste(code: str, workdir: Path) -> Path:
    """Pasted code becomes a one-file repo. It is mapped and reasoned about, never run."""
    root = workdir / "pasted"
    root.mkdir(parents=True, exist_ok=True)
    (root / PASTE_NAME).write_text(code)
    return root


ENTRY_STEMS = {"main", "server", "app", "index"}  # entry points: main.ts, server.ts, ...


def _file_priority(rel: str) -> int:
    """What to read first when the file cap is hit. Entry points, modules, controllers/routes and
    services/repositories come before the rest: startup files are where setGlobalPrefix and the
    app wiring live, and controllers are where the routes are."""
    name = rel.rsplit("/", 1)[-1].lower()
    stem = name.split(".")[0]
    if stem in ENTRY_STEMS:
        return 0
    if ".module." in name:
        return 1
    if ".controller." in name or "/controllers/" in rel or "/routes/" in rel:
        return 2
    if stem in {"enum", "enums", "constants", "routes"}:  # route-path enums and constants live here
        return 2
    if ".service." in name or ".repository." in name:
        return 3
    if name == "composer.json":
        return 1
    if rel in {"routes/web.php", "routes/api.php"} or "/http/controllers/" in f"/{rel.lower()}":
        return 2  # Laravel routes and controllers
    if rel.lower().startswith("app/http/middleware/") or rel == "bootstrap/app.php":
        return 3
    return 4


def collect_files(root: Path, max_files: int) -> IngestResult:
    candidates: list[tuple[int, str]] = []
    total = 0
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if any(part in SKIP_DIRS for part in rel.split("/")):
            continue
        if not p.is_file() or p.suffix not in SCAN_EXTS or p.stat().st_size > MAX_FILE_BYTES:
            continue
        total += 1
        candidates.append((_file_priority(rel), rel))
    # priority first, path order inside a tier: with a cap, a big repo still gets its startup files
    candidates.sort()
    found = [rel for _, rel in candidates[:max_files]]
    return IngestResult(root=root, files=found, truncated=total > len(found))


def commit_of(root: Path, files: list[str]) -> str | None:
    """The commit `files` are at, or None: not a git checkout, a scanned file git does not track, or
    uncommitted changes. A receipt names this commit, so a guess is worse than nothing."""
    def git(*args: str) -> str | None:
        # the folder may be a stranger's repo: never use a bare repo planted in it or its hooks
        try:
            r = subprocess.run(["git", "-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false",
                                "-C", str(root), *args], capture_output=True, text=True, timeout=30,
                               env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"})
        except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
            return None
        return r.stdout if r.returncode == 0 else None

    head = git("rev-parse", "--verify", "HEAD")
    if not head or not files:
        return None
    tracked = git("ls-files", "-z")
    if tracked is None or not set(files) <= set(tracked.split("\0")):
        return None
    return head.strip() if git("status", "--porcelain", "--untracked-files=no", "--", ".") == "" else None


def ingest(src: str, workdir: Path, max_files: int) -> IngestResult:
    root = clone(src, workdir / "repo") if is_url(src) else Path(src).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"not a directory: {root}")
    out = collect_files(root, max_files)
    out.commit = commit_of(out.root, out.files)
    return out
