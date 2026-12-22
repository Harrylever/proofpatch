"""Step 1: get the code. Local path or GitHub URL -> capped list of JS files."""
import os
import re
import shutil
import stat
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
    contents: dict[str, bytes] | None = None  # the bytes read once, also used by the mapper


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


def _git_env(**extra: str) -> dict[str, str]:
    """Environment for Git without inherited GIT_* variables: GIT_DIR, GIT_WORK_TREE,
    GIT_INDEX_FILE and GIT_CONFIG_* must not point these commands at another repository."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(extra)
    return env


def clone(url: str, dest: Path) -> Path:
    """Shallow clone a public repo (or one folder of it, via a /tree/ URL). Never runs repo code."""
    repo, branch, sub = split_tree_url(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "clone", "--depth", "1", "--single-branch", "--no-tags"]
    cmd += ["--branch", branch] if branch else []
    r = subprocess.run([*cmd, repo, str(dest)], capture_output=True, text=True, timeout=120,
                       env=_git_env(GIT_TERMINAL_PROMPT="0"))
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
    # Read once. The commit check and the mapper must use these same bytes: a local folder can be
    # edited by another writer while the scan is running.
    contents = {rel: (root / rel).read_bytes() for rel in found}
    return IngestResult(root=root, files=found, truncated=total > len(found), contents=contents)


def _git(root: Path, *args: str, data: bytes | None = None) -> bytes | None:
    """Run Git against `root` alone. Its checkout is untrusted: no planted bare repo, hooks,
    fsmonitor, replace objects, or inherited repository location/config variables."""
    cmd = ["git", "-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false",
           "-C", str(root), *args]
    try:
        r = subprocess.run(cmd, input=data, check=False, capture_output=True, timeout=30,
                           env=_git_env(GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1",
                                        GIT_TERMINAL_PROMPT="0"))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def _scanned_file(root: Path, rel: str) -> Path | None:
    """The regular file at `rel`, or None if any path component is a symlink or not a regular file."""
    path = Path(rel)
    if path.is_absolute() or ".." in path.parts:
        return None
    cur = root
    for part in path.parts:
        cur = cur / part
        try:
            mode = cur.lstat().st_mode
        except OSError:
            return None
        if stat.S_ISLNK(mode):
            return None
    return cur if stat.S_ISREG(mode) else None


def _head_blobs(root: Path, entries: dict[str, tuple[str, str, str]]) -> dict[str, bytes] | None:
    """Read the blobs named by `entries` (path -> mode, kind, oid) in one `git cat-file --batch`."""
    oids = list(dict.fromkeys(oid for _, _, oid in entries.values()))
    out = _git(root, "cat-file", "--batch", data="".join(f"{oid}\n" for oid in oids).encode())
    if out is None:
        return None
    blobs: dict[str, bytes] = {}
    pos = 0
    for oid in oids:
        nl = out.find(b"\n", pos)
        if nl < 0:
            return None
        header = out[pos:nl].split()
        pos = nl + 1
        if len(header) != 3 or header[0] != oid.encode() or header[1] != b"blob":
            return None
        try:
            size = int(header[2])
        except ValueError:
            return None
        if size < 0 or pos + size + 1 > len(out) or out[pos + size:pos + size + 1] != b"\n":
            return None
        blobs[oid] = out[pos:pos + size]
        pos += size + 1
    return blobs if pos == len(out) else None


def commit_of(root: Path, files: list[str], contents: dict[str, bytes] | None = None) -> str | None:
    """The commit `files` are at, or None when that cannot be established exactly: not a git
    checkout, a scanned file is untracked or a symlink, or its bytes differ from the commit.
    `contents` is the snapshot the mapper will read; if absent, files are read here for callers
    that do not carry a snapshot."""
    if not files:
        return None
    paths: dict[str, Path] = {}
    for rel in files:
        p = _scanned_file(root, rel)
        if p is None:
            return None
        paths[rel] = p
    head_raw = _git(root, "rev-parse", "--verify", "HEAD")
    head = re.fullmatch(rb"([0-9a-f]{40,64})\n?", head_raw or b"")
    if not head:
        return None
    head_oid = head.group(1).decode()
    # paths are relative to root, which may be a subfolder of the repository. Use the resolved
    # commit, not the moving HEAD ref, so the returned ID names the tree actually compared.
    tree = _git(root, "ls-tree", "-r", "-z", head_oid, "--", ".")
    if tree is None:
        return None
    entries: dict[str, tuple[str, str, str]] = {}
    for row in tree.split(b"\0"):
        if not row:
            continue
        meta, tab, path = row.partition(b"\t")
        parts = meta.decode("ascii", "replace").split()
        if not tab or len(parts) != 3:
            return None
        entries[os.fsdecode(path)] = (parts[0], parts[1], parts[2])
    wanted: dict[str, tuple[str, str, str]] = {}
    for rel in paths:
        entry = entries.get(rel)
        if entry is None:
            return None
        mode, kind, oid = entry
        if kind != "blob" or mode not in {"100644", "100755"} or not re.fullmatch(r"[0-9a-f]{40,64}", oid):
            return None  # symlinks (120000), submodules and anything else cannot be checked here
        wanted[rel] = entry
    blobs = _head_blobs(root, wanted)
    if blobs is None:
        return None
    for rel, path in paths.items():
        if contents is not None:
            data = contents.get(rel)
            if data is None:
                return None
        else:
            try:
                data = path.read_bytes()
            except OSError:
                return None
        if data != blobs[wanted[rel][2]]:
            return None
    return head_oid


# The same generated folders copy_source omits, except .git: the snapshot needs it for the commit
# check. The later sandbox copy omits .git as before, so it never reaches the target.
SNAPSHOT_SKIP = shutil.ignore_patterns("node_modules", ".next", "coverage", "dist", "__pycache__",
                                       ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache",
                                       ".tox", "*.pyc")


def _snapshot_local(root: Path, workdir: Path, runs_dir: Path | None = None) -> Path:
    """Copy only the audited local folder, plus the repository's .git when root is a subfolder.
    Detection, mapping, static suites and the sandbox all read this stable tree. Prior run output
    is excluded during self-scans, and dangling links are skipped as collect_files used to do."""
    top = None
    top_raw = _git(root, "rev-parse", "--show-toplevel")
    if top_raw:
        candidate = Path(os.fsdecode(top_raw.rstrip(b"\n"))).resolve()
        if root.is_relative_to(candidate):
            top = candidate
    rel = root.relative_to(top) if top is not None else Path()
    dest_path = workdir / "source"
    if workdir.is_symlink() or dest_path.is_symlink():
        raise IngestError("snapshot destination must not be a symlink")
    dest = dest_path.resolve()
    if root.is_relative_to(dest):
        raise IngestError("local folder is inside the snapshot destination")
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / rel
    try:
        dest_rel = dest.relative_to(root)
    except ValueError:
        dest_rel = None
    run_root = runs_dir.resolve() if runs_dir is not None else None

    def ignore(directory, names):
        skipped = set(SNAPSHOT_SKIP(directory, names))
        current = Path(directory).resolve()
        for name in names:
            candidate = current / name
            try:
                if candidate.is_symlink() and (candidate.is_dir() or not candidate.exists()):
                    # directory links recurse or escape the audited folder; dangling links were
                    # never files collect_files scanned. Valid file links keep their old behavior.
                    skipped.add(name)
            except OSError:
                skipped.add(name)
        if dest_rel is not None and current == root / dest_rel.parent:
            skipped.add(dest_rel.name)  # never copy the current snapshot into itself
        if run_root is not None and run_root != root and current == run_root.parent:
            skipped.add(run_root.name)  # exclude all earlier runs, not just this run's destination
        return skipped

    shutil.copytree(root, target, ignore=ignore, dirs_exist_ok=True)
    if top is not None and root != top:
        metadata = top / ".git"
        if metadata.is_dir():
            shutil.copytree(metadata, dest / ".git", ignore=SNAPSHOT_SKIP, dirs_exist_ok=True)
        elif metadata.is_file():
            shutil.copy2(metadata, dest / ".git")
    return target


def ingest(src: str, workdir: Path, max_files: int, *, runs_dir: Path | None = None) -> IngestResult:
    local = not is_url(src)
    root = Path(src).resolve() if local else clone(src, workdir / "repo")
    if not root.is_dir():
        raise FileNotFoundError(f"not a directory: {root}")
    if local:
        root = _snapshot_local(root, workdir, runs_dir=runs_dir)
    out = collect_files(root, max_files)
    out.commit = commit_of(out.root, out.files, contents=out.contents)
    return out
