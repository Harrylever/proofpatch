"""Step 1: get the code. Local path or GitHub URL -> capped list of JS files."""
import subprocess
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", "dist", "build", "coverage", ".next"}
JS_EXTS = {".js", ".mjs", ".cjs"}
MAX_FILE_BYTES = 200_000


@dataclass
class IngestResult:
    root: Path
    files: list[str]  # paths relative to root
    truncated: bool


def is_url(src: str) -> bool:
    return src.startswith(("http://", "https://", "git@"))


def clone(url: str, dest: Path) -> Path:
    """Shallow clone a public repo. Never runs repo code."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "--depth", "1", "--single-branch", "--no-tags", url, str(dest)],
        check=True, capture_output=True, text=True, timeout=120,
    )
    return dest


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
