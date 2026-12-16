"""Step 1: get the code. Local path or GitHub URL -> capped list of JS files."""
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", "dist", "build", "coverage", ".next"}
JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
MAX_FILE_BYTES = 200_000


@dataclass
class IngestResult:
    root: Path
    files: list[str]  # paths relative to root
    truncated: bool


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


def collect_files(root: Path, max_files: int) -> IngestResult:
    found: list[str] = []
    truncated = False
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if not p.is_file() or p.suffix not in JS_EXTS or p.stat().st_size > MAX_FILE_BYTES:
            continue
        if len(found) >= max_files:
            truncated = True
            break
        found.append(rel.as_posix())
    return IngestResult(root=root, files=found, truncated=truncated)


def ingest(src: str, workdir: Path, max_files: int) -> IngestResult:
    root = clone(src, workdir / "repo") if is_url(src) else Path(src).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"not a directory: {root}")
    return collect_files(root, max_files)
