"""PR Guard (G2): re-fire every exploit proven on a repo against each pull request.

Verdicts fail only on regressions: an exploit that works on the PR's base branch AND on its head
came back (failure); one that works on the base only is fixed by this PR (success); one that works
on both is still open on the base (neutral, not this PR's fault); one that works on neither is
still failing (success). A side whose build or probe did not complete is inconclusive (neutral).

The lane runs one check at a time on its own thread, apart from the visitor run slot: all building
and running happens on throwaway Railway sandboxes (remote.RemoteDocker), never on the worker.
"""
import io
import re
import os
import posixpath
import shutil
import subprocess
import tarfile
import threading
import time
from datetime import timedelta
from pathlib import Path

from . import db
from .github_app import CHECK_NAME, GitHubApp, GitHubError
from .refire import refire

# verdicts
CAME_BACK = "came_back"
FIXED = "fixed"
STILL_OPEN = "still_open"
STILL_BLOCKED = "still_blocked"
INCONCLUSIVE = "inconclusive"

VERDICT_TEXT = {
    CAME_BACK: "came back",
    FIXED: "fixed by this PR",
    STILL_OPEN: "still open on the base branch",
    STILL_BLOCKED: "still failing",
    INCONCLUSIVE: "could not be checked",
}

GUARD_CHECKS_PER_HOUR = int(os.environ.get("GUARD_CHECKS_PER_HOUR", "6"))
GUARD_CHECKS_PER_DAY = int(os.environ.get("GUARD_CHECKS_PER_DAY", "40"))
SITE_URL = os.environ.get("SITE_URL", "").rstrip("/")


# ---------------------------------------------------------------------------------------------
# verdicts (pure)

def side_state(result: dict | None) -> str:
    """'works', 'blocked' or 'inconclusive' from one side's refire() result. A side is blocked only
    when the main payload and every replayed variant completed without a hit; a variant probe
    that did not finish leaves the side inconclusive, never blocked."""
    if not result:
        return "inconclusive"
    variants = result.get("variants") or []
    if result.get("works") is True or any(v.get("found") for v in variants):
        return "works"
    if result.get("works") is False and all(v.get("conclusive", True) for v in variants):
        return "blocked"
    return "inconclusive"


def verdict(base: dict | None, head: dict | None) -> str:
    b, h = side_state(base), side_state(head)
    if "inconclusive" in (b, h):
        return INCONCLUSIVE
    if b == "blocked" and h == "works":
        return CAME_BACK
    if b == "works" and h == "blocked":
        return FIXED
    if b == "works" and h == "works":
        return STILL_OPEN
    return STILL_BLOCKED


def conclusion(verdicts: list[str]) -> str:
    """The check's conclusion: the worst verdict."""
    if any(v == CAME_BACK for v in verdicts):
        return "failure"
    if not verdicts or any(v in (INCONCLUSIVE, STILL_OPEN) for v in verdicts):
        return "neutral"
    return "success"


def _plural(n: int, one: str, many: str | None = None) -> str:
    return one if n == 1 else (many or one + "s")


def title_for(conclusion_: str, verdicts: list[str]) -> str:
    total = len(verdicts)
    back = verdicts.count(CAME_BACK)
    fixed = verdicts.count(FIXED)
    open_ = verdicts.count(STILL_OPEN)
    unknown = verdicts.count(INCONCLUSIVE)
    if conclusion_ == "failure":
        return f"{back} of {total} guarded {_plural(total, 'exploit')} came back"
    if conclusion_ == "neutral":
        if unknown and not open_:
            return "Re-fire could not finish"
        if unknown:
            return f"{open_} still open on the base branch, {unknown} could not be checked"
        return f"{open_} guarded {_plural(open_, 'exploit')} still open on the base branch"
    if fixed:
        return f"{fixed} {_plural(fixed, 'exploit')} fixed by this PR"
    return f"All {total} guarded {_plural(total, 'exploit')} still failing"


def _side_line(r: dict | None) -> str:
    """The one-line evidence for a side, e.g. '← HTTP 401' or '← HTTP 200 · marker in body'."""
    if not r:
        return "not checked"
    responses = r.get("responses") or []
    status = next((x.get("status") for x in reversed(responses) if isinstance(x.get("status"), int)), None)
    if r.get("works") is None and status is None:
        return "no answer (inconclusive)"
    if r.get("works") is True or any(v.get("found") for v in r.get("variants") or []):
        return f"← HTTP {status} · marker in body"
    if r.get("works") is False:
        return f"← HTTP {status}" if status is not None else "blocked"
    return f"← HTTP {status} · inconclusive" if status is not None else "no answer (inconclusive)"


def summary_markdown(results: list[dict], base_ref: str, head_ref: str, site_url: str = "") -> str:
    """The check's summary: one row per exploit with its verdict and both sides' answers. The head
    side is the merge of the PR into its base, not the head tree alone."""
    merged = f"{head_ref or 'this branch'} merged into {base_ref or 'the base'}"
    lines = ["| Exploit | Verdict | " + (base_ref or "base") + " | " + merged + " |",
             "|---|---|---|---|"]
    for r in results:
        route = f"`{r.get('method', '')} {r.get('route', '')}`".strip("` ")
        lines.append(f"| {r.get('vuln_type') or 'Exploit'} on {route} | {VERDICT_TEXT.get(r['verdict'], r['verdict'])} "
                     f"| {_side_line(r.get('base'))} | {_side_line(r.get('head'))} |")
    out = "\n".join(lines)
    if site_url:
        out += f"\n\n[Run proofpatch on this repo]({site_url})"
    return out


def comment_markdown(results: list[dict], base_ref: str, head_ref: str, run_id: str, site_url: str = "") -> str:
    """The PR comment posted when a guarded exploit comes back."""
    back = [r for r in results if r["verdict"] == CAME_BACK]
    total = len(results)
    head = f"### proofpatch: {len(back)} of {total} guarded {_plural(total, 'exploit')} came back on this branch\n\n"
    rows = ["| Exploit | " + (base_ref or "base") + " | `" + (head_ref or "this branch") + "` |", "|---|---|---|"]
    for r in back:
        route = f"`{r.get('method', '')} {r.get('route', '')}`".strip("` ")
        rows.append(f"| {r.get('vuln_type') or 'Exploit'} on {route} | {_side_line(r.get('base'))} | {_side_line(r.get('head'))} |")
    body = head + "\n".join(rows) + "\n\n"
    run = f"`{run_id}`"
    if site_url and run_id:
        run = f"[`{run_id}`]({site_url})"
    body += (f"The exploit proven in run {run} works again against this branch. "
             "Fix it, or push a fix and the check will run again.\n")
    return body


# ---------------------------------------------------------------------------------------------
# the sandbox side (real re-fire; tests replace this)

def merge_trees(merge_base_root: Path, base_root: Path, head_root: Path, dest: Path) -> Path | None:
    """The tree a merge of head into base would produce, from the three extracted trees (their
    common ancestor and both sides), or None when the merge conflicts. `git merge-tree
    --write-tree` does a real three-way merge in a throwaway object store: no working checkout,
    no network, no repo code run."""
    repo = dest / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_AUTHOR_NAME": "proofpatch", "GIT_AUTHOR_EMAIL": "guard@proofpatch.invalid",
           "GIT_COMMITTER_NAME": "proofpatch", "GIT_COMMITTER_EMAIL": "guard@proofpatch.invalid",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}

    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True)

    def commit_tree(src: Path, parent: str | None, msg: str) -> str:
        git("rm", "-rq", "--cached", "--ignore-unmatch", ".")
        for p in repo.iterdir():
            if p.name != ".git":
                shutil.rmtree(p) if p.is_dir() else p.unlink()
        shutil.copytree(src, repo, dirs_exist_ok=True)
        git("add", "-A", "-f")  # force: files that match .gitignore were still tracked in the commit
        tree = git("write-tree").stdout.strip()
        args = ["commit-tree", tree, "-m", msg] + (["-p", parent] if parent else [])
        return git(*args).stdout.strip()

    if git("init", "-q").returncode != 0:
        raise RuntimeError("git init failed")
    ancestor = commit_tree(merge_base_root, None, "merge base")
    base = commit_tree(base_root, ancestor, "base")
    head = commit_tree(head_root, ancestor, "head")
    merged = git("merge-tree", "--write-tree", base, head)
    if merged.returncode != 0:
        return None  # conflict (or a git too old for merge-tree --write-tree)
    tree = merged.stdout.splitlines()[0].strip()
    archive = subprocess.run(["git", "archive", "--format=tar", tree], cwd=repo, env=env, capture_output=True)
    if archive.returncode != 0:
        return None
    out = dest / "merged"
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tf:
        for m in tf.getmembers():
            parts = Path(m.name).parts
            if m.issym() or m.islnk() or ".." in parts or m.name.startswith("/"):
                continue
            target = out.joinpath(*parts)
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                with tf.extractfile(m) as src, open(target, "wb") as f:
                    shutil.copyfileobj(src, f)
    return out


def extract_tarball(data: bytes, dest: Path) -> Path:
    """Extract a GitHub tarball into `dest` (its one top-level folder, GitHub's `repo-sha/`, is
    stripped) and return `dest`, the repository root. Works for a repo with no folders, one folder
    or many: the root is always the same place."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for m in tf.getmembers():
            parts = Path(m.name).parts
            if len(parts) < 2 or m.issym() or m.islnk() or ".." in parts:
                continue  # skip the top folder itself, links and anything escaping the tree
            target = dest.joinpath(*parts[1:])
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                with tf.extractfile(m) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
    return dest


def _lang_of(stack: dict) -> str:
    apps = stack.get("apps") or []
    lang = (apps[0].get("language") if apps else "") or ""
    return {"Python": "python", "PHP": "php", "Go": "go"}.get(lang, "js")


ROOT_MANIFEST = {"js": ("package.json",), "go": ("go.mod",), "php": ("composer.json",),
                 "python": ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py")}


def _replay_lang(app_root: Path, stack: dict, enrolled: str) -> str | None:
    """The stack to replay an exploit on: the one it was proven on, or None when the app folder no
    longer holds it (another service answering there proves nothing about this exploit). Exploits
    guarded before the stack was recorded are detected; those predate Go, so Node wins a tie."""
    if not enrolled:
        lang = _lang_of(stack)
        return "js" if lang == "go" and (app_root / "package.json").is_file() else lang
    if any((app_root / name).is_file() for name in ROOT_MANIFEST.get(enrolled, ())):
        return enrolled
    langs = {_lang_of({"apps": [a]}) for a in stack.get("apps") or []}
    return enrolled if enrolled in langs or not langs else None


GO_BUILD = re.compile(r"\bgo\s+(?:build|run|install)\b([^&|;\n]*)")


def _go_entry(app_root: Path) -> tuple[str, ...]:
    """The Go packages the sandbox builds here: those the repo's own Dockerfile names in its go
    build/run/install commands, else the main package our generated Dockerfile picks."""
    from .sandbox import _go_main_package

    own = app_root / "Dockerfile"
    if not own.is_file():
        return (posixpath.normpath(_go_main_package(app_root)),)
    text = "\n".join(line for line in own.read_text(errors="replace").splitlines()
                     if not line.lstrip().startswith("#"))
    out: list[str] = []
    text = re.sub(r"\\[ \t]*\n", " ", text)  # line continuations
    for args in GO_BUILD.findall(re.sub(r'"\s*,\s*"', " ", text)):  # and RUN ["go", "build", ...]
        words = [w.strip("\"'[],") for w in args.split()]
        # a package is a path (`.`, `./cmd/web`, `main.go`, `example.com/x/cmd/web`); `-o` takes one too;
        # `pkg@version` is a tool being installed
        out += [posixpath.normpath(w) for prev, w in zip(["", *words], words)
                if prev not in {"-o", "--o"} and not w.startswith("-") and not set("=@") & set(w)
                and (w.startswith(".") or "/" in w or w.endswith(".go"))]
    return tuple(out)


def _go_entry_moved(e: dict, base_root: Path, merged_root: Path) -> bool:
    """True when a PR changes which Go main package is built for this exploit's app folder."""
    folder = db.normalize_app_folder(e.get("app_folder") or "")
    if (e.get("plan") or {}).get("lang") != "go" or folder is None:
        return False
    before, after = base_root / folder, merged_root / folder
    return before.is_dir() and after.is_dir() and _go_entry(before) != _go_entry(after)


class SandboxRunner:
    """Builds a repo at one commit in a throwaway Railway sandbox and fires the guarded exploits."""

    def __init__(self, app: GitHubApp, runs_dir: Path, emit=lambda *a, **k: None):
        self.app, self.runs_dir, self.emit = app, Path(runs_dir), emit

    def run(self, check: dict, exploits: list[dict], base_sha: str, cached: dict[int, dict],
            need_head: bool = True, cancel: threading.Event | None = None) -> tuple[dict[int, dict], dict[int, dict]]:
        """Returns (base_results, head_results) keyed by exploit id. The "head" side is the tree a
        merge of the PR head into its base would produce (never the head tree alone: a branch that
        predates a fix already on the base must not read as bringing the exploit back). Base results
        already in `cached` are reused; the base side is only built when something is missing. A
        merge conflict makes every exploit inconclusive and nothing is built. `cancel` is set when
        the check timed out: the runner stops at the next side or exploit and cleans up."""
        from . import remote

        work = self.runs_dir / "guard" / f"{check['id']}"
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        base_out = dict(cached)
        head_out: dict[int, dict] = {}
        repo, install = check["repo"], check["installation_id"]
        base_missing = [e for e in exploits if e["id"] not in base_out]
        ledger = remote.Ledger(self.runs_dir / "remote_sandboxes.json")
        try:
            if need_head:
                # both trees by their recorded commit SHAs (never refs/pull/N/head: a newer push can
                # move it while this check runs) plus their merge base, then a local three-way merge
                base_root = self._tree(repo, install, base_sha, work / "base")
                head_root = self._tree(repo, install, check["head_sha"], work / "head")
                ancestor_sha = self.app.merge_base(install, repo, base_sha, check["head_sha"],
                                                   check.get("head_repo") or "", check.get("head_ref") or "")
                ancestor_root = self._tree(repo, install, ancestor_sha, work / "ancestor")
                merged_root = merge_trees(ancestor_root, base_root, head_root, work / "merge")
                if merged_root is None:  # merge conflict: inconclusive for every exploit, nothing built
                    return base_out, {e["id"]: {"works": None,
                                                "error": "merge conflict between the base branch and this PR"}
                                      for e in exploits}
            else:
                base_root = self._tree(repo, install, base_sha, work / "base")
            head_exploits = exploits
            if need_head:
                moved = [e for e in exploits if _go_entry_moved(e, base_root, merged_root)]
                for e in moved:
                    head_out[e["id"]] = {"works": None, "error": "this PR changes which Go main package is built"}
                head_exploits = [e for e in exploits if e not in moved]
            with remote.RemoteDocker(ledger, self.emit) as docker_env:
                if base_missing and not (cancel and cancel.is_set()):
                    self._fire_side(base_root, base_missing, docker_env, base_out, work / "base", cancel)
                if head_exploits and need_head and not (cancel and cancel.is_set()):
                    self._fire_side(merged_root, head_exploits, docker_env, head_out, work / "merge", cancel)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return base_out, head_out

    def _tree(self, repo: str, install: int, sha: str, dest: Path) -> Path:
        """The repository root at `sha`; the build copy goes beside it (dest/src), not inside it."""
        data = self.app.download_tarball(install, repo, sha)
        return extract_tarball(data, dest / "tree")

    def _fire_side(self, root: Path, exploits: list[dict], docker_env: dict, out: dict, work: Path,
                   cancel: threading.Event | None = None) -> None:
        from . import detect, sandbox as sbx

        # every guarded exploit of one repo normally shares one app folder and stack; group by them
        # (the folder is a normalized repository-relative path, resolved against THIS side's own tree)
        groups: dict[tuple[str, str], list[dict]] = {}
        for e in exploits:
            folder = db.normalize_app_folder(e.get("app_folder") or "")
            if folder is None:  # cannot happen for stored rows (normalized on write); fail closed
                out[e["id"]] = {"works": None, "error": "app folder escapes the repository"}
                continue
            groups.setdefault((folder, (e.get("plan") or {}).get("lang") or ""), []).append(e)
        for (folder, enrolled), items in groups.items():
            if cancel and cancel.is_set():
                return
            app_root = (root / folder).resolve()
            if not app_root.is_relative_to(root.resolve()) or not app_root.is_dir():
                for e in items:
                    out[e["id"]] = {"works": None, "error": f"app folder {folder!r} not found at this commit"}
                continue
            try:
                lang = _replay_lang(app_root, detect.detect(app_root), enrolled)
                if lang is None:
                    raise sbx.SandboxError(f"the {enrolled} app this exploit was proven on is not in this folder")
                spec = sbx.detect_spec(app_root, lang=lang)
                spec.docker_env = docker_env
                if any((e.get("sink_kind") == "ssrf") for e in items):
                    spec.services = [*spec.services, sbx.CANARY]
                src = sbx.copy_source(app_root, work / "src")
                with sbx.Sandbox(src, spec) as sb:
                    for e in items:
                        if cancel and cancel.is_set():
                            break
                        try:
                            out[e["id"]] = refire(sb, e["plan"], e.get("sink_kind", ""), e.get("variants") or [])
                        except Exception as ex:  # one exploit's probe failure does not lose the rest
                            out[e["id"]] = {"works": None, "error": f"{type(ex).__name__}: {ex}"}
            except Exception as ex:  # profile, build or startup failure: only this folder is inconclusive
                why = f"{type(ex).__name__}: {ex}"
                for e in items:
                    out.setdefault(e["id"], {"works": None, "error": why})


# ---------------------------------------------------------------------------------------------
# the lane

class Guard:
    def __init__(self, store: db.Store, app: GitHubApp, runner, *, site_url: str = SITE_URL,
                 timeout_s: int | None = None, emit=lambda *a, **k: None):
        self.store, self.app, self.runner = store, app, runner
        self.site_url = site_url
        self.timeout_s = timeout_s if timeout_s is not None else int(os.environ.get("RUN_TIMEOUT_S", "1200"))
        self.emit = emit
        self.paused = lambda: False  # set by the worker to True while draining for a deploy
        self.current: int | None = None  # check id running now, for /health guard_busy
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._runner_thread: threading.Thread | None = None  # kept while an abandoned run winds down
        self._cancel: threading.Event | None = None

    # lifecycle -------------------------------------------------------------------------------
    def start(self) -> None:
        """Finish checks a previous process left behind, then start the lane thread."""
        for row in self.store.interrupted():
            try:
                self._finish_neutral(row, "The worker restarted while this check was running. Press Re-run to check again.")
            except Exception as e:  # noqa: BLE001 — the lane still starts
                self.emit("guard", check=row["id"], error=f"recovery failed: {type(e).__name__}: {e}")
        self._publish_pending()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="guard-lane")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def wake(self) -> None:
        self._wake.set()

    def busy(self) -> bool:
        """True while a check is running or an abandoned runner is still winding down."""
        return self.current is not None or bool(self._runner_thread and self._runner_thread.is_alive())

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(timeout=15)
            self._wake.clear()
            while not self._stop.is_set():
                try:
                    self._publish_pending()
                    if self.paused() or (self._runner_thread and self._runner_thread.is_alive()):
                        break  # draining, or the previous timed-out run still owns the lane
                    row = self.store.next_queued()
                    if not row:
                        break
                    claimed = self.store.claim(row["id"])
                    if not claimed:
                        continue
                    try:
                        self.run_check(claimed)
                    except Exception as e:  # never leave a check in progress
                        self.emit("guard", check=claimed["id"], error=f"{type(e).__name__}: {e}")
                        self._finish_neutral(claimed, f"The check could not finish: {type(e).__name__}: {e}")
                except Exception as e:  # noqa: BLE001 — a database blip must not end the only lane thread
                    self.emit("guard", error=f"lane error: {type(e).__name__}: {e}")
                    self._stop.wait(2)  # back off, then try the queue again

    # one check -------------------------------------------------------------------------------
    def run_check(self, check: dict) -> dict:
        self.current = check["id"]
        try:
            return self._run_check(check)
        finally:
            self.current = None

    def _run_check(self, check: dict) -> dict:
        repo_row = self.store.repo(check["repo"])
        if not repo_row:
            return self._finish(check, "neutral", "No guarded exploits yet",
                                "The App is no longer installed on this repository.")
        install = repo_row["installation_id"]
        check = dict(check, installation_id=install)
        exploits = self.store.guarded(check["repo"])
        if not exploits:
            return self._finish(check, "neutral", "No guarded exploits yet",
                                "Run proofpatch on this repository first; every exploit it proves is guarded automatically.")
        cached: dict[int, dict] = {}
        for e in exploits:
            r = self.store.base_result(check["repo"], check["base_sha"], e["id"], e.get("generation", ""))
            if r is not None:
                cached[e["id"]] = r
        box: dict = {}
        cancel = threading.Event()
        self._cancel = cancel

        def work():
            try:
                box["base"], box["head"] = self.runner.run(check, exploits, check["base_sha"], cached, cancel=cancel)
            except Exception as e:  # noqa: BLE001 — reported as a neutral check, never a pass
                box["error"] = f"{type(e).__name__}: {e}"

        t = threading.Thread(target=work, daemon=True, name=f"guard-{check['id']}")
        t.start()
        self._runner_thread = t
        t.join(self.timeout_s)
        if t.is_alive():
            cancel.set()  # the runner stops at its next step and cleans up; the lane waits for it
            return self._finish(check, "neutral", "Re-fire timed out",
                                f"Re-firing did not finish within {self.timeout_s} s. Press Re-run to try again.")
        self._runner_thread = None
        if "error" in box:
            return self._finish(check, "neutral", "Re-fire could not run", box["error"], error=box["error"])
        base_out, head_out = box.get("base", {}), box.get("head", {})
        results = []
        for e in exploits:
            b, h = base_out.get(e["id"]), head_out.get(e["id"])
            if e["id"] not in cached and b is not None and side_state(b) != "inconclusive":
                self.store.save_base_result(check["repo"], check["base_sha"], e["id"], e.get("generation", ""), b)
            results.append({"exploit_id": e["id"], "finding_id": e["finding_id"], "route": e["route"],
                            "method": e["method"], "vuln_type": e["vuln_type"], "source_run_id": e["source_run_id"],
                            "verdict": verdict(b, h), "base": _brief(b), "head": _brief(h)})
        verdicts = [r["verdict"] for r in results]
        concl = conclusion(verdicts)
        title = title_for(concl, verdicts)
        summary = summary_markdown(results, check.get("base_ref") or "", check.get("head_ref") or "", self.site_url)
        self._finish(check, concl, title, summary, results=results)
        try:  # the check is already saved and published: a comment failure must not change its conclusion
            self._comment(check, results, concl)
        except Exception as e:  # noqa: BLE001
            self.emit("guard", check=check["id"], error=f"comment failed: {type(e).__name__}: {e}")
        return {"conclusion": concl, "title": title, "results": results}

    def _finish(self, check: dict, concl: str, title: str, summary: str, results: list | None = None,
                error: str | None = None) -> dict:
        row = self.store.finish(check["id"], concl, title, summary, results=results, error=error)
        if row is None:  # already completed (e.g. a late error after the real result): leave it alone
            return check
        if check.get("check_run_id"):
            self._publish(row, check["installation_id"])
            self._supersede(check, concl, title, summary)
        return row

    def _supersede(self, check: dict, concl: str, title: str, summary: str) -> None:
        """A check for the same head commit on a newer base supersedes the older check run on that
        head: refresh it to this conclusion so a stale neutral from before the base fix no longer
        stands (e.g. a PR re-checked after the base branch was fixed)."""
        if not check.get("installation_id"):
            return
        for old in self.store.other_checks_for_head(check["repo"], check["head_sha"], check["id"],
                                                    check["pr_number"], check.get("base_ref") or ""):
            refreshed_title = f"Refreshed: {title}"
            refreshed_summary = (summary + f"\n\nRefreshed after the base branch moved to "
                                 f"`{check.get('base_sha', '')[:7]}`.")
            # persist the refreshed verdict first, so a pending publication retry sends it too
            row = self.store.supersede_check(old["id"], old["check_run_id"], concl, refreshed_title, refreshed_summary)
            if row is None:  # a rerequest replaced that attempt meanwhile: leave the new one alone
                continue
            self._publish(row, check["installation_id"])

    def _publish(self, row: dict, installation_id: int | None) -> bool:
        """Send a finished check's saved conclusion to GitHub. On failure the check stays marked
        unpublished and is retried by `_publish_pending`; the verdict itself never changes."""
        if not installation_id or not row.get("check_run_id"):
            return False
        try:
            self.app.update_check(installation_id, row["repo"], row["check_run_id"], row.get("title") or "",
                                  row.get("summary") or "", status="completed",
                                  conclusion=row.get("conclusion") or "neutral")
        except GitHubError as e:
            self.emit("guard", check=row["id"], error=f"check update failed (will retry): {e}")
            return False
        # acknowledge only the attempt that was sent (its check run and verdict)
        self.store.mark_published(row["id"], row.get("check_run_id"), row.get("conclusion"))
        return True

    def _publish_pending(self) -> None:
        for row in self.store.pending_publication():
            repo_row = self.store.repo(row["repo"])
            self._publish(row, repo_row["installation_id"] if repo_row else None)

    def _finish_neutral(self, row: dict, reason: str) -> None:
        repo_row = self.store.repo(row["repo"])
        check = dict(row, installation_id=repo_row["installation_id"] if repo_row else None)
        if not check.get("check_run_id") or not check.get("installation_id"):
            self.store.finish(row["id"], "neutral", "Re-fire did not finish", reason)
            return
        self._finish(check, "neutral", "Re-fire did not finish", reason)

    def _comment(self, check: dict, results: list[dict], concl: str) -> None:
        """Post on failure; update that comment when the failure clears conclusively, or say the
        latest check could not tell. Silent on a quiet green PR."""
        comment_id = check.get("comment_id") or self.store.latest_comment(check["repo"], check["pr_number"])
        if concl == "failure":
            body = comment_markdown(results, check.get("base_ref") or "", check.get("head_ref") or "",
                                    results[0].get("source_run_id", "") if results else "", self.site_url)
            if comment_id:
                self.app.update_comment(check["installation_id"], check["repo"], comment_id, body)
            else:
                c = self.app.create_comment(check["installation_id"], check["repo"], check["pr_number"], body)
                self.store.set_comment(check["id"], c["id"])
                check["comment_id"] = c["id"]
        elif comment_id:
            if concl == "neutral" and any(r["verdict"] == INCONCLUSIVE for r in results):
                msg = ("**proofpatch / re-fire**: the latest check could not determine whether this branch "
                       "still brings back a guarded exploit (see the check for the reason).")
            else:
                msg = "**proofpatch / re-fire**: this branch no longer brings back a guarded exploit."
            self.app.update_comment(check["installation_id"], check["repo"], comment_id, msg)


def _brief(r: dict | None) -> dict | None:
    """What is kept of one side's result in the check record (no response bodies)."""
    if not r:
        return None
    return {"works": r.get("works"), "responses": r.get("responses") or [],
            "variants": [{k: v.get(k) for k in ("name", "found", "conclusive", "blocked")}
                         for v in r.get("variants") or []],
            "error": r.get("error")}


# ---------------------------------------------------------------------------------------------
# webhooks

def _pr_context(payload: dict) -> dict | None:
    pr = payload.get("pull_request") or {}
    repo = (payload.get("repository") or {}).get("full_name")
    inst = (payload.get("installation") or {}).get("id")
    head, base = pr.get("head") or {}, pr.get("base") or {}
    if not (repo and inst and head.get("sha") and base.get("sha")):
        return None
    return {"repo": repo.lower(), "installation_id": inst, "pr_number": pr.get("number"),
            "head_sha": head["sha"], "base_sha": base["sha"],
            "head_ref": head.get("ref") or "", "base_ref": base.get("ref") or "",
            "head_repo": (head.get("repo") or {}).get("full_name") or ""}


def handle_event(event: str, payload: dict, store: db.Store, guard: Guard, app: GitHubApp) -> dict:
    """Apply one verified webhook delivery. Returns a short record of what was done."""
    action = payload.get("action", "")
    if event == "installation":
        inst = payload["installation"]
        if action == "created":
            store.ensure_installation(inst["id"], inst.get("account", {}).get("login", ""),
                                      inst.get("account", {}).get("type", ""))
            store.add_repos(inst["id"], [r["full_name"] for r in payload.get("repositories") or []])
            return {"event": event, "action": action, "repos": len(payload.get("repositories") or [])}
        if action == "deleted":
            store.remove_installation(inst["id"])
            return {"event": event, "action": action}
        return {"event": event, "action": action, "ignored": True}
    if event == "installation_repositories":
        inst = payload["installation"]["id"]
        store.add_repos(inst, [r["full_name"] for r in payload.get("repositories_added") or []])
        store.remove_repos([r["full_name"] for r in payload.get("repositories_removed") or []])
        return {"event": event, "action": action}
    if event == "pull_request":
        if action not in ("opened", "synchronize", "reopened", "closed"):
            return {"event": event, "action": action, "ignored": True}
        ctx = _pr_context(payload)
        if not ctx:
            return {"event": event, "action": action, "ignored": True}
        if not store.repo(ctx["repo"]):
            return {"event": event, "action": action, "ignored": "not installed"}
        if action == "closed":
            # the PR is gone: drop its queued checks and close their GitHub check runs
            store.close_pr(ctx["repo"], ctx["pr_number"])
            dropped = store.cancel_queued(ctx["repo"], ctx["pr_number"], None)
            for old in dropped:
                if old.get("check_run_id"):
                    try:
                        app.update_check(ctx["installation_id"], ctx["repo"], old["check_run_id"], "Pull request closed",
                                         "The pull request was closed; this check will not run.",
                                         status="completed", conclusion="neutral")
                    except GitHubError:
                        pass
            return {"event": event, "action": action, "cancelled": len(dropped)}
        store.upsert_pr(ctx["repo"], ctx["pr_number"], ctx["head_sha"], ctx["head_ref"], ctx["base_ref"],
                        is_open=True, head_repo=ctx["head_repo"])
        # reopening a PR reclaims the check that closing it cancelled; duplicate deliveries of an
        # active preparation or execution are left alone by enqueue_check
        return _queue_check(ctx, store, guard, app, requeue=(action == "reopened"))
    if event == "push":
        return _on_push(payload, store, guard, app)
    if event == "check_run":
        run = payload.get("check_run") or {}
        if action != "rerequested" or run.get("name") != CHECK_NAME:
            return {"event": event, "action": action, "ignored": True}
        if str((run.get("app") or {}).get("id", "")) != str(app.app_id):
            return {"event": event, "action": action, "ignored": "not our check"}
        repo = (payload.get("repository") or {}).get("full_name", "").lower()
        inst = (payload.get("installation") or {}).get("id")
        prs = run.get("pull_requests") or []
        if not (repo and inst and prs):
            return {"event": event, "action": action, "ignored": "no pull request on the check"}
        pr = prs[0]
        head = run.get("head_sha") or pr.get("head", {}).get("sha")
        base = pr.get("base", {}).get("sha")
        if not (head and base):
            return {"event": event, "action": action, "ignored": True}
        known = store.pr(repo, pr.get("number")) if pr.get("number") is not None else None
        ctx = {"repo": repo, "installation_id": inst, "pr_number": pr.get("number"), "head_sha": head,
               "base_sha": base, "head_ref": pr.get("head", {}).get("ref", ""), "base_ref": pr.get("base", {}).get("ref", ""),
               "head_repo": (known or {}).get("head_repo") or ""}
        return _queue_check(ctx, store, guard, app, requeue=True)
    return {"event": event, "action": action, "ignored": True}


def _on_push(payload: dict, store: db.Store, guard: Guard, app: GitHubApp) -> dict:
    """A push to a base branch: re-check the open PRs that target it at the new base commit."""
    ref = payload.get("ref") or ""
    after = payload.get("after") or ""
    repo = (payload.get("repository") or {}).get("full_name", "").lower()
    inst = (payload.get("installation") or {}).get("id")
    if payload.get("deleted") or not ref.startswith("refs/heads/") or not after or set(after) == {"0"}:
        return {"event": "push", "ignored": "not a branch update"}
    if not (repo and inst) or not store.repo(repo):
        return {"event": "push", "ignored": "not installed"}
    branch = ref[len("refs/heads/"):]
    prs = store.open_prs_for_base(repo, branch)
    out = []
    for pr in prs:
        ctx = {"repo": repo, "installation_id": inst, "pr_number": pr["number"], "head_sha": pr["head_sha"],
               "base_sha": after, "head_ref": pr.get("head_ref") or "", "base_ref": branch,
               "head_repo": pr.get("head_repo") or ""}
        out.append(_queue_check(ctx, store, guard, app, requeue=False))
    return {"event": "push", "branch": branch, "base_sha": after, "prs": len(prs),
            "queued": sum(1 for r in out if r.get("queued"))}


def _queue_check(ctx: dict, store: db.Store, guard: Guard, app: GitHubApp, requeue: bool) -> dict:
    repo, install = ctx["repo"], ctx["installation_id"]
    # a newer push supersedes queued checks for older heads on the same PR
    for old in store.cancel_queued(repo, ctx["pr_number"], ctx["head_sha"]):
        if old.get("check_run_id"):
            try:
                app.update_check(install, repo, old["check_run_id"], "Superseded",
                                 "A newer push to this pull request replaced this check.",
                                 status="completed", conclusion="neutral")
            except GitHubError:
                pass
    # The row is created in `preparing`, which the lane never claims: it becomes `queued` only
    # after its GitHub check id is saved, so a claimed row always knows which check to complete.
    row, fresh = store.enqueue_check(repo, ctx["pr_number"], ctx["head_sha"], ctx["base_sha"],
                                     ctx["base_ref"], ctx["head_ref"], requeue=requeue,
                                     head_repo=ctx.get("head_repo") or "")
    if not fresh:
        return {"event": "check", "queued": False, "reason": f"already {row['status']}", "check_id": row["id"]}

    def refuse(reason: str, title: str, body: str) -> dict:
        store.finish(row["id"], "neutral", title, body)
        check = app.create_check(install, repo, ctx["head_sha"], title, body, status="completed", conclusion="neutral")
        store.set_check_run(row["id"], check["id"])
        store.mark_published(row["id"], check["id"], "neutral")  # it was created completed
        return {"event": "check", "queued": False, "reason": reason, "check_id": row["id"]}

    exploits = store.guarded(repo)
    if not exploits:
        return refuse("no guarded exploits", "No guarded exploits yet",
                      "Run proofpatch on this repository first; every exploit it proves is guarded automatically.")
    if guard.paused():
        return refuse("draining", "Worker updating",
                      "The worker is updating; press Re-run on this check in a minute.")
    # one transaction: check both caps and reserve this execution, so concurrent webhooks
    # cannot both take the last slot
    why = store.reserve_execution(repo, install, GUARD_CHECKS_PER_HOUR, GUARD_CHECKS_PER_DAY)
    if why:
        return refuse("limit", "PR Guard limit reached", why)
    try:
        check = app.create_check(install, repo, ctx["head_sha"], f"Re-firing {len(exploits)} guarded "
                                 f"{_plural(len(exploits), 'exploit')}", "The check finishes when every exploit has "
                                 "been fired at the base branch and at this branch.", status="in_progress")
        store.set_check_run(row["id"], check["id"])
        if not store.mark_queued(row["id"]):
            return {"event": "check", "queued": False, "reason": "already being prepared", "check_id": row["id"]}
    except Exception as e:  # noqa: BLE001 — release the preparation so a Re-run can pick it up
        store.finish(row["id"], "neutral", "PR Guard could not start the check",
                     f"GitHub did not accept the check ({type(e).__name__}). Press Re-run to try again.")
        return {"event": "check", "queued": False, "reason": "github error", "check_id": row["id"]}
    guard.wake()
    return {"event": "check", "queued": True, "check_id": row["id"], "check_run_id": check["id"]}


# ---------------------------------------------------------------------------------------------
# auto-guard: a proven exploit on a repo with the App installed is guarded as the run finishes

GITHUB_SOURCE = re.compile(r"^https?://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/tree/[\w.-]+(?:/(.*))?)?/?$", re.I)


def repo_of(source: str | None) -> str | None:
    m = GITHUB_SOURCE.match(source or "")
    return f"{m.group(1)}/{m.group(2)}".lower() if m else None


def app_folder_of(source: str | None) -> str | None:
    """The run's app folder, normalized as a repository-relative path ("" for the root); None when
    the path would escape the repository root (rejected, never guarded)."""
    m = GITHUB_SOURCE.match(source or "")
    return db.normalize_app_folder((m.group(3) or "") if m else "")


def exploit_from_result(result: dict) -> dict | None:
    """The guarded-exploit fields for a finished run, or None when there is nothing to guard:
    only a marker proof can be re-fired; a judged proof has no marker."""
    ex = result.get("exploit") or {}
    proven = ex.get("proven")
    if not proven or proven.get("proof") != "marker" or not (proven.get("plan") or {}).get("steps"):
        return None
    fid = proven["finding_id"]
    finding = next((f for f in result.get("findings") or [] if (f.get("path") or {}).get("id") == fid), None)
    path = (finding or {}).get("path") or {}
    sink_kind = (path.get("sink") or {}).get("kind") or ""
    # `lang`: the stack it was proven on, so a check never replays it against another service
    plan = {"steps": proven["plan"]["steps"], "marker": proven["plan"]["marker"], "lang": path.get("lang") or "js"}
    variants: list[dict] = []
    patch = ex.get("patch") or {}
    if patch and not patch.get("skipped"):
        from .verification import payload_variants
        hit_steps = next((a["marker_found_in_steps"] for a in reversed(proven.get("attempts") or [])
                          if a.get("marker_found_in_steps")), None)
        # only the variants that reproduced on the original app (stored by the patch step);
        # a record without that list guards the main payload only
        supported = set(patch.get("payload_variants_supported") or [])
        variants = [{"name": v["name"], "steps": v["steps"], "marker": v["marker"]}
                    for v in payload_variants(plan, sink_kind, hit_steps) if v["name"] in supported]
    return {"finding_id": fid, "route": path.get("route") or proven.get("route") or "/",
            "method": (path.get("method") or proven.get("method") or "GET").upper(),
            "vuln_type": finding.get("vuln_type") if finding else proven.get("vuln_type", ""),
            "sink_kind": sink_kind, "plan": plan, "variants": variants}


def auto_guard(result: dict, run_id: str, store: db.Store) -> bool:
    """Guard the run's proven exploit when the App is installed on its repo. Returns True if guarded."""
    repo = repo_of(result.get("source"))
    if not repo or not store.repo(repo):
        return False
    folder = app_folder_of(result.get("source"))
    if folder is None:  # a folder URL that escapes the repo root is never guarded
        return False
    e = exploit_from_result(result)
    if not e:
        return False
    store.guard_exploit(repo, folder, run_id, e["finding_id"], e["route"], e["method"],
                        e["vuln_type"], e["sink_kind"], e["plan"], e["variants"])
    return True
