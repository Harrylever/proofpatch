"""FastAPI worker: starts runs and streams their progress to the page over server-sent events.

  POST /runs                 {"source": url-or-path} or {"code": "..."}; optional "mode": full|reason
  GET  /runs/{id}/events     SSE: step, model, attempt, done, error (replays from the start, or from
                             Last-Event-ID on reconnect; works for finished runs too, for the gallery)
  GET  /runs/{id}            result.json plus report.md
  GET  /runs                 featured demo runs (gallery/), then local runs newest first; public: featured only
  GET  /runs/{id}/receipt    the signed receipt bundle (zip) for a proven run
  GET  /receipts/key         the public key receipts are signed with (PEM)
  GET  /health               whether Docker (the sandbox) is available, and public mode

One run at a time. Local mode (default) binds 127.0.0.1 and may use the sandbox. PUBLIC_MODE=1 is for
the try-it link: public GitHub URLs or pasted code only, and per-visitor hourly limits. The
prepared targets in targets.py run in this worker's sandbox (built with no network). With
REMOTE_SANDBOX=1, any other public repo is proven on a throwaway Railway sandbox (remote.py) that is
destroyed when the run ends; without it, other repos are reasoning only. Pasted code is never run.
Run with: uv run uvicorn proofpatch.server:app --port 8000
"""
import asyncio
import json
import math
import os
import re
import secrets
import subprocess
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, model_validator
from sse_starlette.sse import EventSourceResponse

from . import clerk_auth, db, github_app, guard as guard_mod, pipeline, pull_request as pull_request_mod, receipt, remote, suites, targets
from .config import Settings
from .dataflow import SCHEMA_VERSION
from .ir import migrate_result
from .report import agent_prompt, build_facts

PUBLIC = os.environ.get("PUBLIC_MODE", "") == "1"
ORIGINS = [o.strip() for o in os.environ.get("FRONTEND_ORIGIN", "http://localhost:3000").split(",") if o.strip()]
RUNS_PER_HOUR = int(os.environ.get("RUNS_PER_HOUR", "5"))
FULL_RUNS_PER_HOUR = int(os.environ.get("FULL_RUNS_PER_HOUR", "2"))     # public: per visitor
FULL_RUNS_PER_DAY = int(os.environ.get("FULL_RUNS_PER_DAY", "30"))      # public: all visitors, caps spend
RUN_TIMEOUT_S = int(os.environ.get("RUN_TIMEOUT_S", "1200"))            # whole run, 0 = no limit


def _draining() -> str | None:
    """Why new runs are refused, or None. A deploy (scripts/worker_update.sh) writes DRAIN_FILE
    (default /root/.draining) before it touches the checkout and rebuilds images: the worker keeps
    answering, and a run already in progress is left alone, but no new run starts against a
    checkout that is changing under it."""
    try:
        return Path(os.environ.get("DRAIN_FILE", "/root/.draining")).read_text().strip() or "updating"
    except OSError:
        return None
MAX_PASTE_BYTES = int(os.environ.get("MAX_PASTE_BYTES", "100000"))
GITHUB_URL = re.compile(r"^https://github\.com/[\w.-]+/[\w.-]+?(\.git)?(/tree/[\w.-]+(/[\w./-]*)?)?/?$", re.I)
# Knowing a run's id is what lets someone read it, so the worker's ids are not guessable. CLI runs and
# runs saved before that have a short suffix or none.
RUN_ID = re.compile(r"^[0-9]{8}-[0-9]{6}(-(?:[0-9a-f]{4}|[0-9a-f]{32}))?$")
TERMINAL = {"done", "error"}


class RunRequest(BaseModel):
    source: str | None = None
    code: str | None = None
    mode: Literal["full", "reason"] = "full"

    @model_validator(mode="after")
    def one_input(self) -> "RunRequest":
        if self.source is not None and not self.source.strip():
            self.source = None
        if (self.source is None) == (self.code is None):
            raise ValueError("send exactly one of source or code")
        if self.code is not None:
            if not self.code.strip():
                raise ValueError("code is empty")
            if len(self.code.encode()) > MAX_PASTE_BYTES:
                raise ValueError(f"pasted code is over {MAX_PASTE_BYTES} bytes")
            self.mode = "reason"  # a snippet is not a runnable app
        return self


class PullRequestInput(BaseModel):
    title: str | None = None
    base: str | None = None


class RunTimeout(RuntimeError):
    pass


class Run:
    """Events for one run, kept in memory while it streams and appended to events.jsonl."""

    def __init__(self, run_id: str, run_dir: Path):
        self.id, self.dir = run_id, run_dir
        self.events: list[dict] = []
        self.lock = threading.Lock()
        self.done = False

    def emit(self, event: str, **data) -> None:
        with self.lock:
            e = {"id": len(self.events), "event": event, "t": round(time.time(), 3), "data": data}
            self.events.append(e)
            with (self.dir / "events.jsonl").open("a") as f:
                f.write(json.dumps(e, default=str) + "\n")
            if event in TERMINAL:
                self.done = True


class State:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.runs: dict[str, Run] = {}
        self.active: str | None = None
        self.lock = threading.Lock()
        self.hits: dict[str, deque] = defaultdict(deque)
        self.full_hits: dict[str, deque] = defaultdict(deque)
        self.full_day: deque = deque()

    @staticmethod
    def _take(q: deque, limit: int, window: int) -> bool:
        now = time.time()
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True

    def rate_ok(self, client: str) -> bool:
        return self._take(self.hits[client], RUNS_PER_HOUR, 3600)

    def full_ok(self, client: str) -> str | None:
        """None if a sandbox run is allowed, otherwise why not."""
        if not self._take(self.full_hits[client], FULL_RUNS_PER_HOUR, 3600):
            return f"limit is {FULL_RUNS_PER_HOUR} sandbox runs an hour per visitor"
        if not self._take(self.full_day, FULL_RUNS_PER_DAY, 86400):
            self.full_hits[client].pop()
            return "today's sandbox runs are used up"
        return None


def docker_ok() -> bool:
    try:
        return subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                              timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def saved_agent_prompt(result: dict) -> str | None:
    """The fix prompt for a run saved before prompts were stored; None if its record is incomplete."""
    try:
        return agent_prompt(build_facts(result))
    except (KeyError, TypeError, ValueError):
        return None


def model_spend(run_dir: Path) -> dict | None:
    """Model calls and summed Nexus cost (US$) for a saved run, from its routing.jsonl.
    None when the run has no routing log or it cannot be read: spend is optional telemetry and
    must never hide a run from the gallery. A call without a usable usage.cost counts as a call
    with no cost."""
    log = run_dir / "routing.jsonl"
    try:
        text = log.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        return None
    calls, cost = 0, 0.0
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        calls += 1
        usage = row.get("usage")
        c = usage.get("cost") if isinstance(usage, dict) else None
        if isinstance(c, (int, float)) and not isinstance(c, bool) and math.isfinite(c):
            cost += c
    return {"calls": calls, "cost_usd": round(cost, 6)}


def summarize(result: dict) -> dict:
    """One line per run for the gallery and the done event (old saved runs are migrated on read)."""
    if result.get("schema_version") != SCHEMA_VERSION or "ir" not in result:
        result = migrate_result(result)
    ex = result.get("exploit") or {}
    pr, pt = ex.get("proven"), ex.get("patch") or {}
    chain = ex.get("chain") or {}
    if chain.get("confirmed") and not pr:
        pt = chain.get("patch") or {}  # the chain's fix is the run's fix outcome
    proven_card = None
    if pr:
        f = next((f for f in result["findings"] if f["path"]["id"] == pr["finding_id"]), None)
        proven_card = f and pipeline.finding_card(f)
    rp = result.get("report") or {}
    sf = result.get("suite_findings") or []
    by_family: dict[str, int] = {}
    for f in sf:
        by_family[f["family"]] = by_family.get(f["family"], 0) + 1
    return {"source": result["source"], "commit": result.get("commit"), "mode": result.get("mode", "full"), "files": result["files"],
            "findings": len(result["findings"]), "leads": sum(f["exploitable"] for f in result["findings"]),
            "proven": proven_card, "proof": pr and pr["proof"], "fixed": bool(pt.get("fixed")),
            "outcome": pt.get("outcome"), "root_cause_verified": bool(pt.get("root_cause_verified")),
            "verification": result.get("verification"),
            "summary": (rp.get("prose") or {}).get("summary"), "error": ex.get("error"),
            "benchmark": (result.get("benchmark") or {}).get("summary"),
            "unsupported": result.get("unsupported"), "stack": result.get("stack"),
            "suite_findings": {"total": len(sf), "by_family": by_family},
            "suite_findings_cards": [suites.card(f) for f in sf],
            "chain": ({"title": chain.get("title"), "proven": bool(chain.get("confirmed")),
                       "fixed": bool((chain.get("patch") or {}).get("fixed")),
                       "outcome": (chain.get("patch") or {}).get("outcome")}
                      if chain else None)}


def _guard_from_env(runs_dir: Path):
    """(store, Guard, GitHubApp) when GUARD=1 and every setting is present, else None.
    A database that cannot be reached leaves PR Guard off; it must never stop the worker."""
    app_ = github_app.from_env()
    if app_ is None:
        return None
    try:
        store = db.Store()
        store.migrate()
        g = guard_mod.Guard(store, app_, guard_mod.SandboxRunner(app_, runs_dir))
        g.paused = lambda: _draining() is not None  # no new guard checks while draining for a deploy
        g.start()
        return store, g, app_
    except Exception as e:  # noqa: BLE001
        print(f"PR Guard is off: {type(e).__name__}: {e}")
        return None


def _receipt_key():
    """The receipt signing key, or None. A bad key turns receipts off; it must never stop the worker."""
    try:
        return receipt.signing_key()
    except Exception as e:  # noqa: BLE001 — the message must not quote the key file
        print(f"Proof receipts are off: could not load the signing key ({type(e).__name__})")
        return None


def create_app(settings: Settings | None = None, audit=pipeline.audit, sandbox_available=docker_ok,
               public: bool = PUBLIC, remote_sandbox: bool | None = None, guard_setup=_guard_from_env,
               pull_request_service=None) -> FastAPI:
    st = State(settings or Settings.load())
    st.guard = guard_setup(st.settings.runs_dir) if guard_setup else None
    st.pull_requests = pull_request_service
    if st.pull_requests is None and st.guard and (auth := clerk_auth.from_env(ORIGINS)):
        st.pull_requests = pull_request_mod.PullRequestService(
            st.guard[2], st.guard[0], auth, os.environ.get("SITE_URL", ORIGINS[0] if ORIGINS else ""))
    receipt_key = _receipt_key()
    # Public worker + REMOTE_SANDBOX=1: any public repo is proven on a throwaway Railway sandbox
    remote_on = public and (remote.enabled() if remote_sandbox is None else remote_sandbox)
    if remote_on and remote_sandbox is None:  # destroy sandboxes a previous worker process left behind
        threading.Thread(target=remote.sweep, args=(remote.Ledger(st.settings.runs_dir / "remote_sandboxes.json"),),
                         daemon=True).start()
    app = FastAPI(title="proofpatch worker")
    app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_methods=["GET", "POST"],
                       allow_headers=["Content-Type", "Last-Event-ID", "Authorization"])

    def run_dir(run_id: str) -> Path:
        if not RUN_ID.match(run_id):
            raise HTTPException(404, "no such run")
        g = st.settings.gallery_dir
        if g and (g / run_id).is_dir():
            return g / run_id
        return st.settings.runs_dir / run_id

    def saved_runs(folder: Path | None, featured: bool) -> list[dict]:
        out = []
        if not folder or not folder.is_dir():
            return out
        for d in sorted(folder.glob("*-*"), reverse=True):
            if RUN_ID.match(d.name) and (d / "result.json").exists():
                try:
                    out.append({"run_id": d.name, "featured": featured, "replayable": (d / "events.jsonl").exists(),
                                **summarize(json.loads((d / "result.json").read_text()))})
                except (json.JSONDecodeError, KeyError):
                    continue
        return out

    def work(run: Run, req: RunRequest, src: str | None, extra: dict) -> None:
        deadline = time.time() + RUN_TIMEOUT_S if RUN_TIMEOUT_S else None

        def emit(event: str, **data) -> None:  # every step, model call and attempt passes here
            run.emit(event, **data)
            if deadline and time.time() > deadline:
                raise RunTimeout(f"the run passed its {RUN_TIMEOUT_S} s limit and was stopped")

        try:
            result = audit(src, st.settings, code=req.code, mode=req.mode, exploit=True, patch=True,
                           run_dir=run.dir, emit=emit, **extra)
            guarded = False
            if st.guard:
                try:  # a repo with the App installed: the proven exploit is guarded for PR checks
                    guarded = guard_mod.auto_guard(result, run.id, st.guard[0])
                except Exception as e:  # noqa: BLE001 — guarding is extra; the run itself already succeeded
                    print(f"auto-guard failed for run {run.id}: {type(e).__name__}: {e}")
            run.emit("done", run_id=run.id, guarded=guarded, **summarize(result))
        except Exception as e:  # reported to the page; the run folder keeps whatever was written
            run.emit("error", run_id=run.id, message=f"{type(e).__name__}: {str(e)[:300]}")
        finally:
            with st.lock:
                st.active = None

    def prepared() -> list[targets.AllowedTarget]:
        return [t for t in targets.ALLOWED if targets.ready(t)]

    def busy_label() -> str | None:
        """The active run's id; on the public worker only that there is one, since the id opens the run."""
        return ("run" if public else st.active) if st.active else None

    @app.get("/health")
    def health() -> dict:
        """`sandbox`: full runs are possible. Public: `full_sources` run on this worker; with
        `remote_sandbox`, any other public repo runs on a throwaway sandbox; without it, the rest reason only."""
        box = sandbox_available()
        full = [{"label": t.label, "url": t.urls[0]} for t in prepared()] if public and box else None
        return {"ok": True, "public": public, "sandbox": (box and (not public or bool(full))) or remote_on,
                "full_sources": full, "remote_sandbox": remote_on, "busy": busy_label(), "draining": _draining(),
                "receipts": receipt_key is not None,
                "guard": bool(st.guard), "guard_busy": bool(st.guard and st.guard[1].busy()),
                "pull_requests": bool(st.pull_requests),
                "limits": {"runs_per_hour": RUNS_PER_HOUR, "full_runs_per_hour": FULL_RUNS_PER_HOUR,
                           "full_runs_per_day": FULL_RUNS_PER_DAY,
                           "guard_checks_per_hour": guard_mod.GUARD_CHECKS_PER_HOUR,
                           "guard_checks_per_day": guard_mod.GUARD_CHECKS_PER_DAY}}

    @app.post("/runs", status_code=202)
    def start(req: RunRequest, request: Request) -> dict:
        if _draining() is not None:
            raise HTTPException(503, "the worker is updating; try again in a minute")
        if req.source is not None:
            src = req.source.strip()
            if src.startswith(("http://", "https://", "git@")):
                if not GITHUB_URL.match(src):
                    raise HTTPException(400, "only public https://github.com/<owner>/<repo> URLs are supported")
            elif public:
                raise HTTPException(400, "paste a public GitHub URL")
            elif not Path(src).expanduser().is_dir():
                raise HTTPException(400, f"not a folder on this machine: {src}")
            req.source = src
        src, extra = req.source, {}
        if public:
            # A prepared target runs here, from its pinned copy. Any other repo runs on a throwaway
            # sandbox if those are on, and is reasoned about only if not. Pasted code is never run.
            target = targets.match(req.source) if req.source else None
            local_ok = bool(target and targets.ready(target) and sandbox_available())
            if req.mode == "full" and not (local_ok or (remote_on and req.source)):
                req.mode = "reason"
            client = request.client.host if request.client else "unknown"
            if not st.rate_ok(client):
                raise HTTPException(429, f"limit is {RUNS_PER_HOUR} runs an hour; try again later")
            if req.mode == "full":
                why = st.full_ok(client)
                if why:
                    raise HTTPException(429, f"{why}; try again later, or run it in reasoning mode")
                if local_ok:
                    src, extra = str(target.path), {"label": target.urls[0], "prebuilt": target.prebuilt()}
                else:
                    extra = {"remote": True}
        elif req.mode == "full" and not sandbox_available():
            raise HTTPException(503, "Docker is not running, so the sandbox is unavailable; use mode reason")
        with st.lock:
            if st.active:
                raise HTTPException(409, {"message": "a run is already in progress"}
                                    | ({} if public else {"run_id": st.active}))
            run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(16)
            d = st.settings.runs_dir / run_id
            d.mkdir(parents=True)
            run = Run(run_id, d)
            st.runs[run_id], st.active = run, run_id
        run.emit("run", run_id=run_id, source=req.source or "pasted code", mode=req.mode)
        threading.Thread(target=work, args=(run, req, src, extra), daemon=True, name=f"run-{run_id}").start()
        return {"run_id": run_id, "mode": req.mode, "events": f"/runs/{run_id}/events"}

    @app.get("/runs/{run_id}/events")
    async def events(run_id: str, request: Request) -> EventSourceResponse:
        d = run_dir(run_id)
        run = st.runs.get(run_id)
        if run is None and not (d / "events.jsonl").exists():
            raise HTTPException(404, "no such run")
        try:
            start_at = int(request.headers.get("last-event-id", "-1")) + 1
        except ValueError:
            start_at = 0

        def saved() -> list[dict]:  # finished runs from an earlier worker process
            evs = [json.loads(line) for line in (d / "events.jsonl").read_text().splitlines() if line.strip()]
            # runs saved before fix prompts existed: build one from result.json for the report step
            for e in evs:
                if (e.get("event") == "step" and e["data"].get("step") == "report" and e["data"].get("status") == "done"
                        and "agent_prompt" not in e["data"] and (d / "result.json").exists()):
                    try:
                        e["data"]["agent_prompt"] = saved_agent_prompt(json.loads((d / "result.json").read_text()))
                    except (OSError, ValueError):
                        pass
            return evs

        async def stream():
            i = start_at
            while True:
                evs = run.events if run else saved()
                while i < len(evs):
                    e = evs[i]
                    # `now` lets the page read `t` whatever its own clock says
                    data = e["data"] | {"t": e["t"], "now": time.time()}
                    yield {"id": str(e["id"]), "event": e["event"], "data": json.dumps(data, default=str)}
                    i += 1
                if run is None or (run.done and i >= len(run.events)):
                    return
                if await request.is_disconnected():
                    return
                await asyncio.sleep(0.2)

        return EventSourceResponse(stream(), ping=15)

    @app.get("/runs/{run_id}")
    def get_run(run_id: str) -> dict:
        d = run_dir(run_id)
        if not (d / "result.json").exists():
            if run_id in st.runs or (d / "events.jsonl").exists():
                raise HTTPException(425, "run has not finished")
            raise HTTPException(404, "no such run")
        result = json.loads((d / "result.json").read_text())
        if result.get("schema_version") != SCHEMA_VERSION or "ir" not in result:
            result = migrate_result(result)  # additive migration on read; the saved file is untouched
        report = (d / "report.md").read_text() if (d / "report.md").exists() else None
        result.pop("run_dir", None)  # paths on the worker's machine
        if isinstance(result.get("report"), dict):
            result["report"].pop("path", None)
            if "agent_prompt" not in result["report"]:  # runs saved before fix prompts existed
                result["report"]["agent_prompt"] = saved_agent_prompt(result)
        return {"run_id": run_id, "summary": summarize(result), "result": result, "report_markdown": report}

    @app.post("/runs/{run_id}/pull-request", status_code=201)
    def open_pull_request(run_id: str, req: PullRequestInput, request: Request) -> dict:
        """Open the run's verified patch as a PR through the GitHub App. The service enforces identity,
        repository permission, installation and run eligibility; this route only validates HTTP input."""
        if st.pull_requests is None:
            raise HTTPException(503, "opening pull requests is not configured on this worker")
        authorization = request.headers.get("authorization", "")
        if not authorization.startswith("Bearer ") or not authorization[7:].strip():
            raise HTTPException(401, "sign in to open a pull request")
        if req.title is not None and not (1 <= len(req.title.strip()) <= 72):
            raise HTTPException(400, "pull request title must be between 1 and 72 characters")
        d = run_dir(run_id)
        try:
            result = json.loads((d / "result.json").read_text())
        except (OSError, json.JSONDecodeError):
            raise HTTPException(404, "no such finished run") from None
        if result.get("schema_version") != SCHEMA_VERSION or "ir" not in result:
            result = migrate_result(result)
        result.pop("run_dir", None)
        if isinstance(result.get("report"), dict):
            result["report"].pop("path", None)
        try:
            return st.pull_requests.open(run_id, result, authorization[7:].strip(), title=req.title, base=req.base)
        except pull_request_mod.PullRequestError as error:
            raise HTTPException(error.status, str(error)) from None
        except Exception:  # noqa: BLE001 — never expose upstream response bodies or credentials
            raise HTTPException(502, "GitHub could not open the pull request right now") from None

    @app.get("/runs/{run_id}/receipt")
    def get_receipt(run_id: str) -> Response:
        d = run_dir(run_id)
        if not (d / "result.json").exists():
            raise HTTPException(404, "no such finished run")
        if receipt_key is None:
            raise HTTPException(503, "this worker has no receipt signing key")
        try:
            bundle = receipt.build(run_id, d, receipt_key)
        except receipt.ReceiptError as e:
            raise HTTPException(409, str(e)) from e
        return Response(bundle, media_type="application/zip", headers={
            "Content-Disposition": f'attachment; filename="proofpatch-receipt-{run_id}.zip"'})

    @app.get("/receipts/key")
    def receipts_key() -> Response:
        if receipt_key is None:
            raise HTTPException(503, "this worker has no receipt signing key")
        return Response(receipt.public_pem(receipt_key), media_type="application/x-pem-file")

    @app.post("/github/webhook")
    async def github_webhook(request: Request) -> dict:
        """GitHub App webhooks (pull_request, check_run, installation*). The signature is checked
        against the raw body before anything is parsed. The answer is quick: the check itself runs
        later on the guard lane."""
        from starlette.concurrency import run_in_threadpool
        if not st.guard:
            raise HTTPException(503, "PR Guard is not configured on this worker")
        body = await request.body()
        secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "")
        if not github_app.verify_signature(secret, body, request.headers.get("x-hub-signature-256")):
            raise HTTPException(401, "bad webhook signature")
        try:
            payload = json.loads(body or b"{}")
        except ValueError:
            raise HTTPException(400, "body is not JSON") from None
        store, g, app_ = st.guard
        event = request.headers.get("x-github-event", "")
        return await run_in_threadpool(guard_mod.handle_event, event, payload, store, g, app_)

    @app.get("/guard/status")
    def guard_status(repo: str = "") -> dict:
        """What the run page shows on its Guard card: is the App installed on this repo, and how
        many exploits are guarded. Works without a database (configured: false)."""
        slug = os.environ.get("GITHUB_APP_SLUG", "proofpatch-guard")
        out = {"configured": bool(st.guard), "repo": repo, "installed": False, "guarded": 0,
               "install_url": f"https://github.com/apps/{slug}/installations/new"}
        if st.guard and repo:
            store = st.guard[0]
            out["installed"] = bool(store.repo(repo))
            out["guarded"] = len(store.guarded(repo)) if out["installed"] else 0
        return out

    @app.get("/runs")
    def list_runs(limit: int = 50) -> list[dict]:
        """Featured demo runs first. The public worker lists only those, so visitors never see each other's runs."""
        featured = saved_runs(st.settings.gallery_dir, True)
        ids = {r["run_id"] for r in featured}
        local = [] if public else [r for r in saved_runs(st.settings.runs_dir, False) if r["run_id"] not in ids]
        page = (featured + local)[:limit]
        # spend is read from each run's routing log only for the runs actually returned
        for r in page:
            r["spend"] = model_spend(run_dir(r["run_id"]))
        return page

    return app


app = create_app()
