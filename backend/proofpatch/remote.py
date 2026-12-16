"""A throwaway Railway sandbox per run, used as the Docker host for that run's sandbox stage.

The public worker can prove any public repo this way: the repo's own build steps (npm install,
its Dockerfile) and the running app live on a fresh VM that is destroyed when the run ends, never
on the worker. The worker drives that VM's Docker over Railway's private network:

  1. `railway sandbox create --private-network` (an idle timeout is the backstop if we crash),
  2. copy dockbridge.py in and start it on the VM's private address with a per-run token,
  3. point the Docker CLI at it: DOCKER_HOST, plus a DOCKER_CONFIG that sends the token header,
  4. `railway sandbox destroy` on exit, whatever happened. A ledger file records live sandboxes so a
     restarted worker can destroy any it left behind (sweep()).

Needs the `railway` CLI on the worker, authenticated (RAILWAY_TOKEN or RAILWAY_API_TOKEN), the worker
itself on the project's private network, and REMOTE_SANDBOX_PROJECT / REMOTE_SANDBOX_ENVIRONMENT.
"""
import base64
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

from .sandbox import PROBE_IMG

PORT = 2375
IDLE_TIMEOUT_MIN = int(os.environ.get("REMOTE_SANDBOX_IDLE_MINUTES", "30"))
BRIDGE = Path(__file__).with_name("dockbridge.py")


class RemoteError(RuntimeError):
    pass


def enabled() -> bool:
    return os.environ.get("REMOTE_SANDBOX") == "1"


def _ids() -> tuple[str, str]:
    p, e = os.environ.get("REMOTE_SANDBOX_PROJECT", ""), os.environ.get("REMOTE_SANDBOX_ENVIRONMENT", "")
    if not (p and e):
        raise RemoteError("REMOTE_SANDBOX_PROJECT and REMOTE_SANDBOX_ENVIRONMENT must be set")
    return p, e


def _railway(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    """`railway sandbox <subcommand> --project .. --environment .. <rest>`. The flags go before any
    `--` separator: everything after `--` is the command to run inside the sandbox."""
    p, e = _ids()
    return subprocess.run(["railway", "sandbox", args[0], "--project", p, "--environment", e, *args[1:]],
                          capture_output=True, text=True, timeout=timeout)


def _exec(sid: str, cmd: str, timeout: int = 120) -> str:
    r = _railway("exec", "--id", sid, "--timeout", str(timeout), "--", cmd, timeout=timeout + 30)
    if r.returncode != 0:
        raise RemoteError(f"command in sandbox failed ({r.returncode}): {_clean(r.stderr or r.stdout)[-300:]}")
    return r.stdout


def _clean(s: str) -> str:
    return "\n".join(line for line in s.splitlines() if "experimental" not in line)


class Ledger:
    """Sandboxes this worker created and has not destroyed yet."""

    def __init__(self, path: Path):
        self.path = path

    def _read(self) -> list[str]:
        try:
            return json.loads(self.path.read_text())
        except (OSError, json.JSONDecodeError):
            return []

    def add(self, sid: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(sorted(set(self._read()) | {sid})))

    def remove(self, sid: str) -> None:
        self.path.write_text(json.dumps([x for x in self._read() if x != sid]))

    def all(self) -> list[str]:
        return self._read()


def destroy(sid: str, ledger: Ledger | None = None) -> bool:
    for _ in range(3):
        try:
            r = _railway("destroy", sid, timeout=90)
        except subprocess.TimeoutExpired:
            continue
        if r.returncode == 0 or "not found" in (r.stderr + r.stdout).lower():
            if ledger:
                ledger.remove(sid)
            return True
        time.sleep(3)
    return False


def sweep(ledger: Ledger) -> list[str]:
    """Destroy sandboxes a previous worker process left behind."""
    return [sid for sid in ledger.all() if destroy(sid, ledger)]


class RemoteDocker:
    """`with RemoteDocker(ledger, emit) as env:` gives the environment for Docker CLI calls."""

    def __init__(self, ledger: Ledger, emit=lambda *a, **k: None):
        self.ledger, self.emit = ledger, emit
        self.sid: str | None = None
        self.cfg = None

    def __enter__(self) -> dict:
        try:
            return self._up()
        except BaseException:
            self.__exit__()
            raise

    def _up(self) -> dict:
        t0 = time.time()
        r = _railway("create", "--private-network", "--idle-timeout-minutes", str(IDLE_TIMEOUT_MIN), "--json",
                     timeout=300)
        if r.returncode != 0:
            raise RemoteError(f"could not create a sandbox: {_clean(r.stderr or r.stdout)[-300:]}")
        m = re.search(r'"id"\s*:\s*"([0-9a-f-]{36})"', r.stdout)
        if not m:
            raise RemoteError(f"could not read the new sandbox's id: {r.stdout[-200:]}")
        self.sid = m.group(1)
        self.ledger.add(self.sid)
        # Docker up, then the private address the worker can reach it on
        # Docker up, the probe image pulled (so the first probe doesn't time out downloading it), then
        # the private address the worker can reach it on
        out = _exec(self.sid, "for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 1; done; "
                              f"docker pull -q {PROBE_IMG} >/dev/null 2>&1; "
                              "ip -o -6 addr show dev eth0 scope global | awk '{print $4}' | cut -d/ -f1 | head -1",
                    timeout=240)
        ip = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if not re.fullmatch(r"[0-9a-f:]+", ip):
            raise RemoteError(f"sandbox has no private address: {out[-200:]}")
        token = secrets.token_hex(24)
        code = base64.b64encode(BRIDGE.read_bytes()).decode()
        _exec(self.sid, f"echo {code} | base64 -d > /root/dockbridge.py && "
                        f"(setsid nohup python3 /root/dockbridge.py {ip} {PORT} {token} >/root/bridge.log 2>&1 &)",
              timeout=60)
        self.cfg = tempfile.TemporaryDirectory(prefix="pp-docker-")
        Path(self.cfg.name, "config.json").write_text(json.dumps({"HttpHeaders": {"X-PP-Token": token}}))
        env = {"DOCKER_HOST": f"tcp://[{ip}]:{PORT}", "DOCKER_CONFIG": self.cfg.name,
               "DOCKER_BUILDKIT": "0"}  # BuildKit's client doesn't send the token header; the classic builder does
        for _ in range(30):
            if subprocess.run(["docker", "version"], capture_output=True, env={**os.environ, **env},
                              timeout=20).returncode == 0:
                break
            time.sleep(1)
        else:
            raise RemoteError("could not reach the sandbox's Docker over the private network")
        self.emit("remote", status="ready", sandbox=self.sid[:8], seconds=round(time.time() - t0, 1))
        return env

    def __exit__(self, *exc) -> None:
        if self.cfg is not None:
            self.cfg.cleanup()
            self.cfg = None
        if self.sid:
            ok = destroy(self.sid, self.ledger)
            self.emit("remote", status="destroyed" if ok else "destroy_failed", sandbox=self.sid[:8])
            self.sid = None
