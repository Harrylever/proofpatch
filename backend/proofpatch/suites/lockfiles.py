"""Static lockfile parsers (stdlib only): npm, bun, pnpm, pip, uv/poetry, Pipfile, composer, Go modules.

Nothing here runs repo code. Non-registry specs (file:, link:, workspace:, git, npm: aliases)
are skipped and recorded in ``LockParse.skipped_entries``; a parse error becomes
``skipped_reason`` on that file instead of raising.
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", "vendor", ".venv", "dist", "build"}
CONTAINER_DIRS = ("apps", "packages", "services")
LOCKFILE_NAMES = {
    "package-lock.json", "bun.lock", "bun.lockb", "pnpm-lock.yaml", "requirements.txt",
    "uv.lock", "poetry.lock", "Pipfile.lock", "composer.lock", "go.mod", "go.sum",
}
_REQUIREMENTS_NAME = re.compile(r"^requirements[\w.-]*\.txt$")  # requirements*.txt (-prod, -dev, ...)
BUN_LOCKB_REASON = ("binary bun.lockb cannot be read without the bun toolchain; "
                    "commit bun.lock")


@dataclass(frozen=True)
class LockedPackage:
    name: str
    version: str
    ecosystem: str
    direct: bool
    lockfile: str


@dataclass
class LockParse:
    lockfile: str
    packages: list[LockedPackage]
    skipped_reason: str = ""
    skipped_entries: list[str] = field(default_factory=list)


class _Acc:
    """Collects packages for one lockfile, deduped by (name, version)."""

    def __init__(self, lockfile: str, ecosystem: str):
        self.lockfile, self.ecosystem = lockfile, ecosystem
        self.pkgs: dict[tuple[str, str], LockedPackage] = {}
        self.skipped: list[str] = []

    def add(self, name: str, version: str, direct: bool) -> None:
        key = (name, version)
        old = self.pkgs.get(key)
        if old is None:
            self.pkgs[key] = LockedPackage(name, version, self.ecosystem, direct, self.lockfile)
        elif direct and not old.direct:
            self.pkgs[key] = replace(old, direct=True)

    def skip(self, what: str) -> None:
        self.skipped.append(_redact(what))

    def done(self) -> LockParse:
        return LockParse(self.lockfile, list(self.pkgs.values()), "", self.skipped)


# the lookbehind rejects a preceding scheme character, so each start position is a separate run
# (a leading \b let "a-" * N restart the scan at every hyphen and went quadratic)
_SCHEME = re.compile(r"(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://")
_AUTH = re.compile(r"[^/\s?#]*")  # authority up to the first path, query, fragment or space
_STOP = re.compile(r"[/\s]")  # userinfo never extends past the path or the token


def _redact(text: str) -> str:
    """Strip URL credentials (user:pass@) from a diagnostic before it is stored or printed.

    Fail-safe: userinfo runs through the last @ before the path (/) or whitespace. A host-like
    part after an earlier @ is not trusted, because a password may itself hold a raw ?/#, an @
    and a dot, so a credential URL with an @ in its query loses its host and query here rather
    than risk leaking password text. With no @ in the authority, a ?/# before the @ is a
    password delimiter only when a user:password colon precedes it, so host?x=a@b stays a
    credential-free query. Matching is position-based and reads only up to the next / or
    whitespace: no suffix copy, no length cap, no regex backtracking."""
    out: list[str] = []
    pos = 0
    for m in _SCHEME.finditer(text):
        if m.start() < pos:
            continue
        out.append(text[pos:m.end()])
        start = m.end()
        stop_m = _STOP.search(text, start)
        stop = stop_m.start() if stop_m else len(text)
        at = text.rfind("@", start, stop)
        if at == -1:
            pos = start
            continue
        auth_end = _AUTH.match(text, start).end()
        if text.find("@", start, auth_end) == -1 and ":" not in text[start:auth_end]:
            pos = start
            continue
        out.append("***@")
        pos = at + 1
    out.append(text[pos:])
    return "".join(out)


def _registry_version(v: object) -> bool:
    return isinstance(v, str) and bool(re.match(r"\d", v))


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ---------------------------------------------------------------- npm
def _parse_package_lock(text: str, acc: _Acc) -> None:
    data = json.loads(text)
    packages = data.get("packages")
    if isinstance(packages, dict):
        root = packages.get("") or {}
        direct = set()
        for k in ("dependencies", "devDependencies", "optionalDependencies"):
            direct |= set((root.get(k) or {}).keys())
        for key, ent in packages.items():
            if key == "" or not isinstance(ent, dict):
                continue
            if "node_modules/" not in key:
                acc.skip(f"{key}: workspace path")
                continue
            name = key.rsplit("node_modules/", 1)[1]
            real = ent.get("name") if isinstance(ent.get("name"), str) else name
            version, resolved = ent.get("version"), str(ent.get("resolved") or "")
            if ent.get("link") or not version:
                acc.skip(f"{key}: no registry version")
            elif resolved.startswith(("file:", "git+", "link:")) or not _registry_version(version):
                acc.skip(f"{key}: non-registry ({resolved or version})")
            else:
                top = key == f"node_modules/{name}"
                acc.add(real, version, top and name in direct)
        return

    def walk(deps: dict, top: bool) -> None:
        for name, ent in deps.items():
            if not isinstance(ent, dict):
                continue
            version, resolved = ent.get("version"), str(ent.get("resolved") or "")
            if not _registry_version(version) or resolved.startswith(("file:", "git+", "link:")):
                acc.skip(f"{name}: non-registry ({resolved or version})")
            else:
                acc.add(name, version, top)
            if isinstance(ent.get("dependencies"), dict):
                walk(ent["dependencies"], False)

    walk(data.get("dependencies") or {}, True)


# ---------------------------------------------------------------- bun
def _strip_jsonc(text: str) -> str:
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == "/" and text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                i += 1
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _parse_bun_lock(text: str, acc: _Acc) -> None:
    data = json.loads(_strip_jsonc(text))
    root = (data.get("workspaces") or {}).get("") or {}
    direct: set[str] = set()
    for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        direct |= set((root.get(k) or {}).keys())
    for key, val in (data.get("packages") or {}).items():
        spec = val[0] if isinstance(val, list) and val and isinstance(val[0], str) else None
        if not spec or spec.rfind("@") <= 0:
            acc.skip(f"{key}: unreadable entry")
            continue
        name, _, version = spec.rpartition("@")
        if "@npm:" in spec or not _registry_version(version):
            acc.skip(f"{key}: non-registry ({spec})")
            continue
        acc.add(name, version, name in direct and key == name)


# ---------------------------------------------------------------- pnpm
_PNPM_KEY = re.compile(r"^/?(@[^/@]+/[^/@]+|[^/@]+)@(.+)$")
_PNPM_KEY_V5 = re.compile(r"^/(@[^/]+/[^/]+|[^/]+)/(\d[^/_]*)(?:_.*)?$")


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def _parse_pnpm_lock(text: str, acc: _Acc) -> None:
    section, importer, sub, cur = "", "", "", ""
    direct: set[tuple[str, str]] = set()
    pkg_keys: list[str] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if indent == 0:
            section, importer, sub, cur = line.rstrip(":").split(":")[0], "", "", ""
            continue
        if section == "importers":
            if indent == 2:
                importer, sub = _unquote(line.rstrip(":")), ""
            elif importer == "." and indent == 4:
                sub = line.rstrip(":")
            elif importer == "." and indent == 6 and sub.endswith("ependencies"):
                name, _, inline = line.partition(":")
                cur = _unquote(name)
                if inline.strip():
                    direct.add((cur, _pnpm_ver(inline)))
            elif importer == "." and indent == 8 and line.startswith("version:") and cur:
                direct.add((cur, _pnpm_ver(line.split(":", 1)[1])))
        elif section in ("dependencies", "devDependencies", "optionalDependencies"):
            if indent == 2 and ":" in line:
                name, _, v = line.partition(":")
                direct.add((_unquote(name), _pnpm_ver(v)))
        elif section == "packages" and indent == 2 and line.endswith(":"):
            pkg_keys.append(_unquote(line[:-1]))
    for key in pkg_keys:
        base = key.split("(", 1)[0]
        m = _PNPM_KEY.match(base) or _PNPM_KEY_V5.match(base)
        if not m or not _registry_version(m.group(2)):
            acc.skip(f"{key}: non-registry or unrecognised key")
            continue
        name, version = m.group(1), m.group(2)
        acc.add(name, version, (name, version) in direct)


def _pnpm_ver(v: str) -> str:
    return _unquote(v).split("(", 1)[0].strip()


# ---------------------------------------------------------------- python
_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\]\s*)?==\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)")


def _parse_requirements(text: str, acc: _Acc) -> None:
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or len(line) > 1000 or line.startswith(("#", "-")):
            continue
        m = _REQ.match(line)
        if not m:
            continue
        if "*" in line.split("==", 1)[1].split(";")[0]:
            acc.skip(f"{line}: wildcard pin")
            continue
        acc.add(_pep503(m.group(1)), m.group(2), True)


def _parse_toml_lock(text: str, acc: _Acc, direct: bool) -> None:
    for ent in tomllib.loads(text).get("package", []):
        name, version = ent.get("name"), ent.get("version")
        source = ent.get("source")
        if isinstance(source, dict):
            stype = source.get("type")
            if isinstance(stype, str):
                # Poetry's typed sources: legacy/pypi are package indexes (incl. mirrors); the rest are not
                if stype.lower() not in {"legacy", "pypi"}:
                    acc.skip(f"{name}: non-registry source")
                    continue
            elif set(source) & {"virtual", "editable", "path", "directory", "git", "url"}:
                acc.skip(f"{name}: non-registry source")
                continue
        elif isinstance(source, str) and not source.startswith("registry"):
            acc.skip(f"{name}: non-registry source")
            continue
        if name and _registry_version(version):
            acc.add(_pep503(name), version, direct)


def _parse_pipfile_lock(text: str, acc: _Acc) -> None:
    data = json.loads(text)
    for group in ("default", "develop"):
        for name, ent in (data.get(group) or {}).items():
            v = ent.get("version", "") if isinstance(ent, dict) else ""
            if isinstance(v, str) and v.startswith("==") and _registry_version(v[2:]):
                acc.add(_pep503(name), v[2:], True)
            else:
                acc.skip(f"{name}: no pinned registry version")


# ---------------------------------------------------------------- composer
def _parse_composer_lock(text: str, acc: _Acc) -> None:
    data = json.loads(text)
    for group in ("packages", "packages-dev"):
        for ent in data.get(group) or []:
            name, version = ent.get("name"), str(ent.get("version") or "")
            version = version[1:] if version[:1] in ("v", "V") else version
            if name and _registry_version(version):
                acc.add(name, version, False)
            else:
                acc.skip(f"{name}: no release version ({version or 'none'})")


# ---------------------------------------------------------------- Go modules
def _go_version(v: str) -> str:
    v = v.strip()
    return v if re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?", v) else ""


def _parse_go_mod(text: str, acc: _Acc) -> None:
    """`require` lines (single or in a block, `// indirect` marks a transitive dependency), with
    `replace` directives applied first: a versioned replacement is recorded under its replacement
    module and version, a local-directory replacement is skipped as a non-registry dependency."""
    requires: list[tuple[str, str, bool]] = []
    # (module, required version or None for module-wide) -> (replacement module or None, version)
    replaces: dict[tuple[str, str | None], tuple[str | None, str | None]] = {}
    section = ""
    for raw in text.splitlines():
        code = raw.split("//", 1)[0].strip()
        indirect = "// indirect" in raw
        if not code:
            continue
        head = code.split()[0]
        if code.endswith("(") and head in {"require", "replace", "exclude", "retract"}:
            section = head
            continue
        if code == ")":
            section = ""
            continue
        if section == "require" or head == "require":
            parts = code.split()[1:] if head == "require" else code.split()
            if len(parts) >= 2 and (v := _go_version(parts[1])):
                requires.append((parts[0], v, not indirect))
        elif section == "replace" or head == "replace":
            line = code[len("replace"):].strip() if head == "replace" else code
            if "=>" not in line:
                continue
            left, right = line.split("=>", 1)
            lparts = left.split()
            old = lparts[0]
            old_ver = lparts[1] if len(lparts) > 1 and _go_version(lparts[1]) else None
            rparts = right.split()
            if not rparts:
                continue
            if rparts[0].startswith((".", "/")):
                replaces[(old, old_ver)] = (None, None)  # local directory, not a registry module
            elif len(rparts) >= 2 and (v := _go_version(rparts[1])):
                replaces[(old, old_ver)] = (rparts[0], v)
    for mod, ver, direct in requires:
        # a version-specific replace applies only to that required version; a module-wide one to all
        new, rver = replaces.get((mod, ver), replaces.get((mod, None), (None, None)))
        if (mod, ver) in replaces or (mod, None) in replaces:
            if new is None:
                acc.skip(f"{mod}@{ver}: replaced by a local directory (not a registry module)")
                continue
            acc.add(new, rver, direct)
        else:
            acc.add(mod, ver, direct)


def _go_replace_map(text: str) -> dict[str, tuple[set[str], bool, set[str]]]:
    """module -> (replaced versions, module-wide flag, versions of the same module that replace it)."""
    out: dict[str, tuple[set[str], bool, set[str]]] = {}
    section = ""
    for raw in text.splitlines():
        code = raw.split("//", 1)[0].strip()
        if not code:
            continue
        head = code.split()[0]
        if code.endswith("(") and head in {"require", "replace", "exclude", "retract"}:
            section = head
            continue
        if code == ")":
            section = ""
            continue
        if section != "replace" and head != "replace":
            continue
        line = code[len("replace"):].strip() if head == "replace" else code
        if "=>" not in line:
            continue
        left, right = line.split("=>", 1)
        lparts, rparts = left.split(), right.split()
        if not lparts or not rparts:
            continue
        mod = lparts[0]
        old_ver = lparts[1] if len(lparts) > 1 and _go_version(lparts[1]) else None
        new_ver = rparts[1] if len(rparts) >= 2 and _go_version(rparts[1]) else None
        versions, all_, keep = out.get(mod, (set(), False, set()))
        if old_ver is None:
            all_ = True
        else:
            versions = versions | {old_ver}
        if new_ver and rparts[0] == mod:  # a fork's version says nothing about this module's
            keep = keep | {new_ver}
        out[mod] = (versions, all_, keep)
    return out


def _parse_go_sum(text: str, acc: _Acc, replaces: dict | None = None) -> None:
    replaces = replaces or {}
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 2:
            continue
        mod, ver = parts[0], parts[1].removesuffix("/go.mod")
        if mod in replaces:
            versions, all_, keep = replaces[mod]
            if (all_ or ver in versions) and ver not in keep:
                continue  # superseded by a go.mod replace directive
        if (v := _go_version(ver)):
            acc.add(mod, v, False)


# ---------------------------------------------------------------- public API
def _kind(path: Path) -> str | None:
    n = path.name
    if n in LOCKFILE_NAMES:
        return n
    if n.endswith(".txt") and (path.parent.name == "requirements" or _REQUIREMENTS_NAME.match(n)):
        return "requirements.txt"
    return None


def parse_lockfile(path: Path, root: Path) -> LockParse | None:
    kind = _kind(path)
    if kind is None:
        return None
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.name
    if kind == "bun.lockb":
        return LockParse(rel, [], BUN_LOCKB_REASON)
    eco = "PyPI" if kind in ("requirements.txt", "uv.lock", "poetry.lock", "Pipfile.lock") \
        else "Packagist" if kind == "composer.lock" \
        else "Go" if kind in ("go.mod", "go.sum") else "npm"
    acc = _Acc(rel, eco)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        if kind == "package-lock.json":
            _parse_package_lock(text, acc)
        elif kind == "bun.lock":
            _parse_bun_lock(text, acc)
        elif kind == "pnpm-lock.yaml":
            _parse_pnpm_lock(text, acc)
        elif kind == "requirements.txt":
            _parse_requirements(text, acc)
        elif kind in ("uv.lock", "poetry.lock"):
            _parse_toml_lock(text, acc, direct=kind == "uv.lock")
        elif kind == "Pipfile.lock":
            _parse_pipfile_lock(text, acc)
        elif kind == "go.mod":
            _parse_go_mod(text, acc)
        elif kind == "go.sum":
            mod_path = path.parent / "go.mod"
            replaces = _go_replace_map(mod_path.read_text(errors="replace")) \
                if mod_path.is_file() else {}
            _parse_go_sum(text, acc, replaces)
        else:
            _parse_composer_lock(text, acc)
    except Exception as exc:  # noqa: BLE001 - a bad lockfile must never abort the scan
        # redact before truncating: a cut could drop the closing @ and leave the credential unmatched
        reason = _redact(f"could not parse {kind}: {type(exc).__name__}: {exc}")
        return LockParse(rel, [], reason[:300])
    return acc.done()


def _candidates(d: Path) -> list[Path]:
    out = [d / n for n in sorted(LOCKFILE_NAMES) if (d / n).is_file()]
    out += sorted(p for p in d.glob("requirements*.txt")
                  if p.name != "requirements.txt" and _REQUIREMENTS_NAME.match(p.name) and p.is_file())
    req = d / "requirements"
    if req.is_dir():
        out += sorted(p for p in req.glob("*.txt") if p.is_file())
    return out


def _subdirs(d: Path) -> list[Path]:
    try:
        return sorted(p for p in d.iterdir()
                      if p.is_dir() and not p.is_symlink() and p.name not in SKIP_DIRS)
    except OSError:
        return []


def find_lockfiles(root: Path) -> list[Path]:
    dirs = [root]
    for sub in _subdirs(root):
        dirs.append(sub)
        if sub.name in CONTAINER_DIRS:
            dirs.extend(_subdirs(sub))
    found: list[Path] = []
    for d in dirs:
        found.extend(_candidates(d))
    return found


def resolve_packages(root: Path, max_packages: int = 5000) -> tuple[list[LockedPackage], list[LockParse]]:
    packages: dict[tuple[str, str, str], LockedPackage] = {}
    parses: list[LockParse] = []
    capped = False
    for path in find_lockfiles(root):
        parsed = parse_lockfile(path, root)
        if parsed is None:
            continue
        parses.append(parsed)
        for pkg in parsed.packages:
            key = (pkg.ecosystem, pkg.name, pkg.version)
            old = packages.get(key)
            if old is not None:
                if pkg.direct and not old.direct:
                    packages[key] = replace(old, direct=True)
            elif len(packages) >= max_packages:
                capped = True
            else:
                packages[key] = pkg
    if capped:
        parses.append(LockParse(lockfile="", packages=[],
                                skipped_reason=f"package cap {max_packages} reached"))
    return list(packages.values()), parses
