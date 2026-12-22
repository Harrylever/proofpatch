"""The proofpatch-guard GitHub App: webhook signature checks and the few API calls PR Guard makes.

One small client, so tests swap in an httpx.MockTransport and nothing else changes.
"""
import hashlib
import hmac
import os
import time
from urllib.parse import quote

import httpx
import jwt

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
CHECK_NAME = "proofpatch / re-fire"
USER_AGENT = "proofpatch-guard"


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    """GitHub's X-Hub-Signature-256: "sha256=<hex HMAC of the raw body>". Constant-time compare."""
    if not secret or not header or not header.startswith("sha256="):
        return False
    want = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(header[len("sha256="):], want)


class GitHubError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class GitHubApp:
    def __init__(self, app_id: str | int, private_key: str, slug: str = "proofpatch-guard",
                 api: str = API, transport: httpx.BaseTransport | None = None):
        self.app_id = str(app_id)
        self.private_key = private_key
        self.slug = slug
        self.api = api.rstrip("/")
        self._tokens: dict[int, tuple[str, float]] = {}
        self._http = httpx.Client(timeout=30, transport=transport,
                                  headers={"Accept": "application/vnd.github+json",
                                           "X-GitHub-Api-Version": "2022-11-28", "User-Agent": USER_AGENT})

    @property
    def install_url(self) -> str:
        return f"https://github.com/apps/{self.slug}/installations/new"

    def app_jwt(self, now: float | None = None) -> str:
        now = time.time() if now is None else now
        return jwt.encode({"iat": int(now) - 60, "exp": int(now) + 540, "iss": self.app_id},
                          self.private_key, algorithm="RS256")

    def _call(self, method: str, path: str, token: str, **kw) -> httpx.Response:
        try:
            r = self._http.request(method, self.api + path, headers={"Authorization": f"Bearer {token}"}, **kw)
        except httpx.RequestError as e:  # timeouts and connection errors are GitHubError too
            raise GitHubError(f"{method} {path} failed: {type(e).__name__}: {e}") from e
        if r.status_code >= 400:
            raise GitHubError(f"{method} {path} → {r.status_code}: {r.text[:200]}", status=r.status_code)
        return r

    def installation_token(self, installation_id: int, now: float | None = None) -> str:
        now = time.time() if now is None else now
        tok = self._tokens.get(installation_id)
        if tok and tok[1] > now + 60:
            return tok[0]
        r = self._call("POST", f"/app/installations/{installation_id}/access_tokens", self.app_jwt(now))
        data = r.json()
        self._tokens[installation_id] = (data["token"], now + 3300)  # tokens live an hour
        return data["token"]

    def merge_base(self, installation_id: int, repo: str, base_sha: str, head_sha: str,
                   head_repo: str = "", head_ref: str = "") -> str:
        """SHA of the commit base and head share (their merge base), from the compare API. A fork's
        head is addressed as `owner:<head sha>` on the base repository: the recorded commit, never a
        branch name that can move."""
        if not head_repo or head_repo.lower() == repo.lower():
            head = head_sha
        else:  # the recorded fork commit, not the branch tip (which can move while the check runs)
            head = f"{head_repo.split('/')[0]}:{head_sha}"
        r = self._call("GET", f"/repos/{repo}/compare/{base_sha}...{head}", self.installation_token(installation_id))
        sha = (r.json().get("merge_base_commit") or {}).get("sha")
        if not sha:
            raise GitHubError(f"no merge base for {base_sha} and {head}")
        return sha

    def download_tarball(self, installation_id: int, repo: str, ref: str) -> bytes:
        """The repository at a commit SHA (or ref) as a .tar.gz. PR Guard always passes the recorded
        commit SHAs, never `refs/pull/N/head`: a newer push can move that ref while a check runs."""
        try:
            r = self._http.get(f"{self.api}/repos/{repo}/tarball/{ref}", follow_redirects=True,
                               headers={"Authorization": f"Bearer {self.installation_token(installation_id)}",
                                        "User-Agent": USER_AGENT})
        except httpx.RequestError as e:
            raise GitHubError(f"tarball {repo}@{ref} failed: {type(e).__name__}: {e}") from e
        if r.status_code >= 400:
            raise GitHubError(f"tarball {repo}@{ref} → {r.status_code}")
        return r.content

    def create_check(self, installation_id: int, repo: str, head_sha: str, title: str, summary: str,
                     status: str = "in_progress", conclusion: str | None = None,
                     details_url: str | None = None, external_id: str | None = None) -> dict:
        body: dict = {"name": CHECK_NAME, "head_sha": head_sha, "status": status, "output": {"title": title, "summary": summary}}
        if conclusion:
            body["conclusion"] = conclusion
        if details_url:
            body["details_url"] = details_url
        if external_id:
            body["external_id"] = external_id
        return self._call("POST", f"/repos/{repo}/check-runs", self.installation_token(installation_id), json=body).json()

    def update_check(self, installation_id: int, repo: str, check_run_id: int, title: str, summary: str,
                     status: str = "completed", conclusion: str | None = None,
                     details_url: str | None = None) -> dict:
        body: dict = {"status": status, "output": {"title": title, "summary": summary}}
        if conclusion:
            body["conclusion"] = conclusion
        if details_url:
            body["details_url"] = details_url
        return self._call("PATCH", f"/repos/{repo}/check-runs/{check_run_id}",
                          self.installation_token(installation_id), json=body).json()

    def create_comment(self, installation_id: int, repo: str, issue_number: int, body: str) -> dict:
        return self._call("POST", f"/repos/{repo}/issues/{issue_number}/comments",
                          self.installation_token(installation_id), json={"body": body}).json()

    def update_comment(self, installation_id: int, repo: str, comment_id: int, body: str) -> dict:
        return self._call("PATCH", f"/repos/{repo}/issues/comments/{comment_id}",
                          self.installation_token(installation_id), json={"body": body}).json()

    # Pull requests from proven runs (P2). All writes are new Git objects or a new ref, never a force-push.
    def repository(self, installation_id: int, repo: str) -> dict:
        return self._call("GET", f"/repos/{repo}", self.installation_token(installation_id)).json()

    def collaborator_permission(self, installation_id: int, repo: str, username: str) -> str:
        r = self._call("GET", f"/repos/{repo}/collaborators/{quote(username, safe='')}/permission",
                       self.installation_token(installation_id))
        return str(r.json().get("permission") or "")

    def git_ref(self, installation_id: int, repo: str, ref: str) -> dict:
        return self._call("GET", f"/repos/{repo}/git/ref/{quote(ref, safe='/')}",
                          self.installation_token(installation_id)).json()

    def git_commit(self, installation_id: int, repo: str, sha: str) -> dict:
        return self._call("GET", f"/repos/{repo}/git/commits/{quote(sha, safe='')}",
                          self.installation_token(installation_id)).json()

    def git_tree(self, installation_id: int, repo: str, sha: str) -> dict:
        return self._call("GET", f"/repos/{repo}/git/trees/{quote(sha, safe='')}",
                          self.installation_token(installation_id), params={"recursive": "1"}).json()

    def git_blob(self, installation_id: int, repo: str, sha: str) -> bytes:
        import base64
        data = self._call("GET", f"/repos/{repo}/git/blobs/{quote(sha, safe='')}",
                          self.installation_token(installation_id)).json()
        if data.get("encoding") != "base64":
            raise GitHubError("GitHub returned a non-base64 blob")
        try:
            return base64.b64decode(data["content"], validate=True)
        except (KeyError, ValueError) as exc:
            raise GitHubError("GitHub returned an invalid blob") from exc

    def create_blob(self, installation_id: int, repo: str, content: bytes) -> str:
        import base64
        data = self._call("POST", f"/repos/{repo}/git/blobs", self.installation_token(installation_id),
                          json={"content": base64.b64encode(content).decode(), "encoding": "base64"}).json()
        return data["sha"]

    def create_tree(self, installation_id: int, repo: str, base_tree: str, entries: list[dict]) -> str:
        return self._call("POST", f"/repos/{repo}/git/trees", self.installation_token(installation_id),
                          json={"base_tree": base_tree, "tree": entries}).json()["sha"]

    def create_commit(self, installation_id: int, repo: str, message: str, tree: str, parent: str) -> str:
        return self._call("POST", f"/repos/{repo}/git/commits", self.installation_token(installation_id),
                          json={"message": message, "tree": tree, "parents": [parent]}).json()["sha"]

    def create_ref(self, installation_id: int, repo: str, ref: str, sha: str) -> None:
        self._call("POST", f"/repos/{repo}/git/refs", self.installation_token(installation_id),
                   json={"ref": ref, "sha": sha})

    def find_open_pr(self, installation_id: int, repo: str, branch: str, base: str) -> dict | None:
        owner = repo.split("/")[0]
        pulls = self._call("GET", f"/repos/{repo}/pulls", self.installation_token(installation_id),
                           params={"state": "open", "head": f"{owner}:{branch}", "base": base}).json()
        return pulls[0] if isinstance(pulls, list) and pulls else None

    def create_pr(self, installation_id: int, repo: str, branch: str, base: str, title: str, body: str) -> dict:
        return self._call("POST", f"/repos/{repo}/pulls", self.installation_token(installation_id),
                          json={"title": title, "head": branch, "base": base, "body": body}).json()


def from_env() -> GitHubApp | None:
    """The configured App, or None when GUARD is off or anything it needs is missing."""
    if os.environ.get("GUARD") != "1":
        return None
    app_id = os.environ.get("GITHUB_APP_ID", "").strip()
    key = os.environ.get("GITHUB_APP_PRIVATE_KEY", "").strip()
    if not key and (path := os.environ.get("GITHUB_APP_PRIVATE_KEY_PATH", "").strip()):
        try:
            key = open(path).read()
        except OSError:
            return None
    if not (app_id and key and os.environ.get("GITHUB_WEBHOOK_SECRET") and os.environ.get("DATABASE_URL")):
        return None
    return GitHubApp(app_id, key, os.environ.get("GITHUB_APP_SLUG", "proofpatch-guard"))
