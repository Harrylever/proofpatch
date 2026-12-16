"""Throwaway Railway sandboxes per run (remote.py) and the token-guarded Docker bridge
(dockbridge.py). No Railway calls and no Docker: the CLI is faked, the bridge talks to a fake socket."""
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from proofpatch import remote

BRIDGE = Path(remote.__file__).with_name("dockbridge.py")


class FakeRailway:
    """Stands in for `subprocess.run`: answers the railway CLI, and says yes to `docker version`."""

    def __init__(self, fail_on: str | None = None):
        self.calls: list[tuple] = []
        self.fail_on = fail_on

    def run(self, argv, **kw):
        if argv[0] != "railway":
            return subprocess.CompletedProcess(argv, 0, "", "")
        assert argv[:2] == ["railway", "sandbox"]
        args = argv[2:]
        self.calls.append(tuple(args))
        ok = lambda out="": subprocess.CompletedProcess(argv, 0, out, "")
        if args[0] == "create":
            return ok('{"id": "11111111-2222-3333-4444-555555555555", "status": "CREATING"}')
        if args[0] == "exec":
            cmd = args[-1]
            if self.fail_on and self.fail_on in cmd:
                return subprocess.CompletedProcess(argv, 1, "", "boom")
            return ok("fd12:ac5e:9eb6:1::5\n" if "ip -o -6" in cmd else "")
        if args[0] == "destroy":
            return ok()
        raise AssertionError(args)


@pytest.fixture
def fake(monkeypatch, tmp_path):
    f = FakeRailway()
    monkeypatch.setenv("REMOTE_SANDBOX_PROJECT", "p")
    monkeypatch.setenv("REMOTE_SANDBOX_ENVIRONMENT", "e")
    monkeypatch.setattr(remote.subprocess, "run", f.run)
    return f


def test_remote_docker_creates_connects_and_always_destroys(fake, tmp_path):
    ledger = remote.Ledger(tmp_path / "ledger.json")
    events = []
    with remote.RemoteDocker(ledger, lambda *a, **k: events.append(k)) as env:
        assert env["DOCKER_HOST"] == "tcp://[fd12:ac5e:9eb6:1::5]:2375"
        assert env["DOCKER_BUILDKIT"] == "0"
        cfg = Path(env["DOCKER_CONFIG"], "config.json").read_text()
        assert '"X-PP-Token"' in cfg
        token = cfg.split('"X-PP-Token": "')[1].split('"')[0]
        assert any(token in c[-1] for c in fake.calls if c[0] == "exec")  # bridge started with it
        assert ledger.all() == ["11111111-2222-3333-4444-555555555555"]  # recorded while it runs
    for c in fake.calls:  # flags come before "--": nothing after it may be a railway flag
        if "--" in c:
            assert c.index("--project") < c.index("--") and c.index("--environment") < c.index("--")
    create = next(c for c in fake.calls if c[0] == "create")
    assert "--private-network" in create and "--idle-timeout-minutes" in create
    assert any(c[0] == "destroy" and "11111111-2222-3333-4444-555555555555" in c for c in fake.calls)
    assert ledger.all() == [] and not Path(env["DOCKER_CONFIG"]).exists()
    assert [e["status"] for e in events] == ["ready", "destroyed"]


def test_sandbox_is_destroyed_when_setup_or_the_run_fails(fake, tmp_path):
    ledger = remote.Ledger(tmp_path / "ledger.json")
    fake.fail_on = "dockbridge"
    with pytest.raises(remote.RemoteError):
        with remote.RemoteDocker(ledger):
            pass
    assert fake.calls[-1][0] == "destroy" and ledger.all() == []
    fake.fail_on, fake.calls = None, []
    with pytest.raises(RuntimeError, match="run failed"):
        with remote.RemoteDocker(ledger):
            raise RuntimeError("run failed")
    assert fake.calls[-1][0] == "destroy" and ledger.all() == []


def test_sweep_destroys_what_a_crashed_worker_left(fake, tmp_path):
    ledger = remote.Ledger(tmp_path / "ledger.json")
    ledger.add("aaaaaaaa-0000-0000-0000-000000000000")
    assert remote.sweep(ledger) == ["aaaaaaaa-0000-0000-0000-000000000000"]
    assert ledger.all() == []


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def bridge():
    """The real bridge, in front of a fake Docker socket that answers only after the client
    stops sending (like `docker run` output arriving after stdin closes)."""
    d = tempfile.mkdtemp(prefix="ppb", dir="/tmp")  # short path: unix sockets have a length limit
    sock_path = f"{d}/d.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(sock_path)
    srv.listen(8)

    def fake_docker():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:  # closed at teardown
                return
            got = b""
            while chunk := c.recv(4096):
                got += chunk
            c.sendall(b"echo:" + got.split(b"\r\n\r\n", 1)[1])
            c.close()
    threading.Thread(target=fake_docker, daemon=True).start()
    port = _free_port()
    proc = subprocess.Popen([sys.executable, str(BRIDGE), "127.0.0.1", str(port), "s3cret", sock_path])
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    yield port
    proc.kill()
    srv.close()


def _talk(port: int, headers: str, body: bytes = b"hi") -> bytes:
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    c.sendall(f"POST /x HTTP/1.1\r\nHost: d\r\n{headers}\r\n".encode() + body)
    c.shutdown(socket.SHUT_WR)  # done sending; the reply must still come back
    out = b""
    while chunk := c.recv(4096):
        out += chunk
    c.close()
    return out


def test_bridge_refuses_connections_without_the_token(bridge):
    assert _talk(bridge, "").startswith(b"HTTP/1.1 403")
    assert _talk(bridge, "X-PP-Token: wrong\r\n").startswith(b"HTTP/1.1 403")
    assert _talk(bridge, "X-PP-Token: s3cretEXTRA\r\n").startswith(b"HTTP/1.1 403")  # exact match only


def test_bridge_passes_token_requests_and_keeps_the_reply_after_half_close(bridge):
    assert _talk(bridge, "X-PP-Token: s3cret\r\n", b"payload") == b"echo:payload"
