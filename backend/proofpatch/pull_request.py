"""Turn a proven, fixed run into a pull request on the repository it scanned.

The pure helpers in this module deliberately refuse ambiguous input: a patch that no longer applies,
a path outside the repository, or a non-source change must never become a best-effort PR.
"""
import posixpath
import re

from .clerk_auth import AuthError, ClerkAuth
from .github_app import GitHubApp, GitHubError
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


RUN_ID = re.compile(r"^[0-9]{8}-[0-9]{6}(?:-[0-9a-f]{4})?$")
WRITERS = {"write", "maintain", "admin"}


class PullRequestService:
    """Authorize a Clerk user, then publish the run's patch through the repository's App install."""

    def __init__(self, app: GitHubApp, store, auth: ClerkAuth, site_url: str = ""):
        self.app, self.store, self.auth, self.site_url = app, store, auth, site_url

    @staticmethod
    def _result(pr: dict, branch: str, base: str) -> dict:
        return {"url": pr["html_url"], "number": pr["number"], "branch": branch, "base": base}

    @staticmethod
    def _github_error(error: GitHubError) -> PullRequestError:
        if error.status in (401, 403):
            return PullRequestError(403, "GitHub refused the App; check repository access and contents: write permission")
        if error.status in (404, 409, 422):
            return PullRequestError(409, "the base branch or patch could not be used; refresh the run and try again")
        return PullRequestError(502, "GitHub could not open the pull request right now")

    def open(self, run_id: str, result: dict, session_token: str, title: str | None = None,
             base: str | None = None) -> dict:
        if not RUN_ID.fullmatch(run_id):
            raise PullRequestError(400, "invalid run id")
        try:
            user_id = self.auth.verify_session(session_token)
        except AuthError as exc:
            raise PullRequestError(401, "sign in again to open a pull request") from exc
        login = self.auth.github_login(user_id)
        if not login:
            raise PullRequestError(400, "connect a GitHub account to your Clerk account first")
        repo, source_branch, folder = parse_source(str(result.get("source") or ""))
        exploit = result.get("exploit") or {}
        proven = exploit.get("proven") or {}
        patch = exploit.get("patch") or {}
        if proven.get("proof") != "marker" or patch.get("fixed") is not True or not str(patch.get("diff") or "").strip():
            raise PullRequestError(400, "only a marker-proven run with a fixed patch can open a pull request")
        pr_title = title.strip() if title is not None else pull_request_title(result)
        if not (1 <= len(pr_title) <= 72):
            raise PullRequestError(400, "pull request title must be between 1 and 72 characters")
        installation = self.store.repo(repo)
        if not installation:
            raise PullRequestError(404, f"install the proofpatch-guard App on {repo} first: {self.app.install_url}")
        installation_id = installation["installation_id"]
        branch = f"proofpatch/{run_id}"
        try:
            permission = self.app.collaborator_permission(installation_id, repo, login)
            if permission not in WRITERS:
                raise PullRequestError(403, f"GitHub account {login} does not have write access to {repo}")
            metadata = self.app.repository(installation_id, repo)
            base = (base or source_branch or metadata.get("default_branch") or "").strip()
            if not base or base.startswith(("-", "/", ".")) or base.endswith(("/", ".")) \
                    or any(x in base for x in ("..", "@{", "//")) or re.search(r"[\s~^:?*\\\[\]\x00-\x1f]", base):
                raise PullRequestError(400, "base branch is not a valid Git branch name")
            existing = self.app.find_open_pr(installation_id, repo, branch, base)
            if existing:
                return self._result(existing, branch, base)
            ref = self.app.git_ref(installation_id, repo, f"heads/{base}")
            base_sha = ref["object"]["sha"]
            base_commit = self.app.git_commit(installation_id, repo, base_sha)
            base_tree = base_commit["tree"]["sha"]
            tree = self.app.git_tree(installation_id, repo, base_tree)
            entries = {entry.get("path"): entry for entry in tree.get("tree") or [] if isinstance(entry, dict)}
            files: dict[str, str] = {}
            for rel in patch.get("files") or []:
                path = _path(str(rel), folder)
                entry = entries.get(path)
                if not entry:
                    raise PullRequestError(409, f"the base repository no longer contains {path}")
                if entry.get("type") != "blob" or entry.get("mode") != "100644":
                    raise PullRequestError(400, f"only ordinary source files can be patched: {path}")
                try:
                    files[path] = self.app.git_blob(installation_id, repo, entry["sha"]).decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise PullRequestError(400, f"non-UTF-8 files cannot be patched: {path}") from exc
            if not files:
                raise PullRequestError(400, "the run has no changed source files")
            changed = apply_diff(patch["diff"], files, folder)
            tree_entries = [{"path": path, "mode": "100644", "type": "blob",
                             "sha": self.app.create_blob(installation_id, repo, content.encode("utf-8"))}
                            for path, content in changed.items()]
            new_tree = self.app.create_tree(installation_id, repo, base_tree, tree_entries)
            new_commit = self.app.create_commit(installation_id, repo, pr_title, new_tree, base_sha)
            try:
                self.app.create_ref(installation_id, repo, f"refs/heads/{branch}", new_commit)
            except GitHubError as error:
                if error.status not in (409, 422):
                    raise
                existing = self.app.find_open_pr(installation_id, repo, branch, base)
                if existing:
                    return self._result(existing, branch, base)
                raise PullRequestError(409, f"branch {branch} already exists without an open pull request") from error
            try:
                pr = self.app.create_pr(installation_id, repo, branch, base, pr_title,
                                        pull_request_body(result, run_id, self.site_url))
            except GitHubError as error:
                if error.status == 422 and (existing := self.app.find_open_pr(installation_id, repo, branch, base)):
                    return self._result(existing, branch, base)
                raise
            return self._result(pr, branch, base)
        except PullRequestError:
            raise
        except GitHubError as error:
            raise self._github_error(error) from error
