"""Turn a proven, fixed run into a pull request on the repository it scanned.

The pure helpers in this module deliberately refuse ambiguous input: a patch that no longer applies,
a path outside the repository, or a non-source change must never become a best-effort PR.
"""
import posixpath
import re

from .ingest import split_tree_url
from .patch import NOT_EDITABLE, SOURCE_EXTS

SOURCE_URL = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+?)/?$", re.I)
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class PullRequestError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _path(value: str, prefix: str = "", allow_empty: bool = False) -> str:
    raw = value.strip()
    if raw.startswith(("a/", "b/")):
        raw = raw[2:]
    if not raw or raw == ".":
        if allow_empty:
            return ""
        raise PullRequestError(400, "patch has an empty file path")
    if raw.startswith("/") or "\\" in raw or "\x00" in raw or any(p in ("", ".", "..") for p in raw.split("/")):
        raise PullRequestError(400, "patch path is not repository-relative")
    if prefix:
        raw = posixpath.join(prefix, raw)
    if raw.startswith("/") or any(p in ("", ".", "..") for p in raw.split("/")):
        raise PullRequestError(400, "patch path escapes the repository")
    return raw


def parse_source(source: str) -> tuple[str, str | None, str]:
    """Return (owner/repo, branch from a /tree/ URL, app folder), or reject the source."""
    clone, branch, folder = split_tree_url(source.strip())
    clone = clone.rstrip("/")
    if clone.endswith(".git"):
        clone = clone[:-4]
    match = SOURCE_URL.fullmatch(clone)
    if not match:
        raise PullRequestError(400, "only the run's public GitHub source can receive a pull request")
    return f"{match.group(1)}/{match.group(2)}".lower(), branch, _path(folder, allow_empty=True)


def _hunk_parts(lines: list[str], start: int, end: int) -> tuple[list[str], list[str], int]:
    old, new = [], []
    i = start
    while i < end and not lines[i].startswith(("@@ ", "--- ", "diff --git ")):
        line = lines[i]
        if line.startswith("\\ No newline at end of file"):
            i += 1
            continue
        if not line or line[0] not in " +-":
            raise PullRequestError(400, "patch contains an unsupported line")
        text = line[1:]
        if line[0] in " -":
            old.append(text)
        if line[0] in " +":
            new.append(text)
        i += 1
    return old, new, i


def apply_diff(diff: str, files: dict[str, str], prefix: str = "") -> dict[str, str]:
    """Apply a unified diff to in-memory repository files. Only changed paths are returned.

    Every hunk matches its declared old-file position exactly. There is no fuzzy matching: the
    repository changed since the proof if context differs, so opening a different patch is refused.
    """
    if not diff.strip():
        raise PullRequestError(400, "the run has no patch to publish")
    if not isinstance(prefix, str) or (prefix and _path(prefix) != prefix.strip("/")):
        raise PullRequestError(400, "source folder is not repository-relative")
    prefix = prefix.strip("/")
    lines = diff.splitlines()
    changed: dict[str, str] = {}
    i = 0
    saw_file = False
    while i < len(lines):
        line = lines[i]
        if line.startswith(("GIT binary patch", "Binary files ", "deleted file mode", "new file mode",
                            "old mode ", "new mode ", "similarity index ", "rename from ", "rename to ")):
            raise PullRequestError(400, "only ordinary source-file edits can be published")
        if not line.startswith("--- "):
            if line.strip() and not line.startswith("diff --git "):
                raise PullRequestError(400, "patch contains unsupported metadata")
            i += 1
            continue
        saw_file = True
        if i + 1 >= len(lines) or not lines[i + 1].startswith("+++ "):
            raise PullRequestError(400, "patch is missing its new-file header")
        old_name, new_name = line[4:], lines[i + 1][4:]
        if old_name == "/dev/null" or new_name == "/dev/null":
            raise PullRequestError(400, "creating or deleting files is not supported")
        old_path, new_path = _path(old_name), _path(new_name)
        if old_path != new_path:
            raise PullRequestError(400, "renames are not supported")
        path = _path(old_path, prefix)
        if posixpath.splitext(path)[1] not in SOURCE_EXTS or posixpath.basename(path) in NOT_EDITABLE:
            raise PullRequestError(400, f"patch may change source files only: {path}")
        if path not in files:
            raise PullRequestError(409, f"the base repository no longer contains {path}")
        original = files[path]
        original_lines = original.splitlines()
        output = list(original_lines)
        offset = 0
        last_old_end = 0
        i += 2
        hunks = 0
        while i < len(lines) and not lines[i].startswith(("--- ", "diff --git ")):
            if lines[i].startswith(("GIT binary patch", "Binary files ", "deleted file mode", "new file mode",
                                    "old mode ", "new mode ", "similarity index ", "rename from ", "rename to ")):
                raise PullRequestError(400, "only ordinary source-file edits can be published")
            match = HUNK.match(lines[i])
            if not match:
                raise PullRequestError(400, "patch has an invalid hunk header")
            old_start = int(match.group(1))
            old_count = int(match.group(2) or "1")
            new_count = int(match.group(4) or "1")
            if old_start < 1:
                raise PullRequestError(400, "creating files is not supported")
            old, new, i = _hunk_parts(lines, i + 1, len(lines))
            if len(old) != old_count or len(new) != new_count:
                raise PullRequestError(400, "patch hunk lengths do not match its header")
            if old_start - 1 < last_old_end:
                raise PullRequestError(400, "patch hunks overlap or are out of order")
            start = old_start - 1
            if original_lines[start:start + len(old)] != old:
                raise PullRequestError(409, f"{path} changed since this run; the patch was not opened")
            output[start + offset:start + offset + len(old)] = new
            offset += len(new) - len(old)
            last_old_end = start + len(old)
            hunks += 1
        if not hunks:
            raise PullRequestError(400, "patch contains no edits")
        updated = "\n".join(output) + ("\n" if original.endswith("\n") else "")
        if updated == original:
            raise PullRequestError(400, "patch does not change the file")
        changed[path] = updated
    if not saw_file or not changed:
        raise PullRequestError(400, "the run has no source edits to publish")
    return changed


def _finding(result: dict) -> dict:
    exploit = result.get("exploit") or {}
    proven = exploit.get("proven") or {}
    finding_id = proven.get("finding_id")
    return next((f for f in result.get("findings") or [] if (f.get("path") or {}).get("id") == finding_id), {})


def pull_request_title(result: dict) -> str:
    finding = _finding(result)
    path = finding.get("path") or {}
    title = f"fix(security): {finding.get('vuln_type') or 'proven flaw'} on {path.get('method', '')} {path.get('route', '')}".strip()
    return title if len(title) <= 72 else title[:71].rstrip() + "…"


def pull_request_body(result: dict, run_id: str, site_url: str = "") -> str:
    """Review evidence, without copying exploit payloads or markers into a public PR."""
    finding = _finding(result)
    path = finding.get("path") or {}
    patch = (result.get("exploit") or {}).get("patch") or {}
    route = f"{path.get('method', '')} {path.get('route', '')}".strip()
    files = patch.get("files") or []
    outcome = patch.get("outcome") or ("fixed" if patch.get("fixed") else "not fixed")
    lines = ["## Summary", "", f"- Fix **{finding.get('vuln_type') or 'the proven flaw'}** on `{route}`.",
             "- Proof: confirmed by a **marker** in the isolated sandbox.",
             f"- Patch verification: `{outcome}`.", "", "### Changed files", ""]
    lines += [f"- `{name}`" for name in files]
    if site_url:
        lines += ["", f"[View the proof run]({site_url.rstrip('/')}/?run={run_id})"]
    lines += ["", "---", "Opened by proofpatch from a proven and re-fired patch. Review before merging."]
    return "\n".join(lines)
