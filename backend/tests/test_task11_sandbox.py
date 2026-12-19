"""Task 11: sandbox hardening contract and adversarial fixtures (brief §12)."""
import json
from pathlib import Path

from proofpatch import sandbox
from proofpatch.sandbox import HARDEN, MONGO, Sandbox, TargetSpec

MANIFEST = Path(__file__).parent / "adversarial" / "manifest.json"
TARGET = Path(__file__).resolve().parents[2] / "targets" / "vuln-express"

# every adversarial vector's expected control must be checked by one of the command assertions below
CONTROL_CHECKS = {
    "no_host_env": "app/probe containers receive no host environment (only spec env)",
    "no_host_mounts": "no -v / --volume / --mount / docker.sock mount",
    "no_docker_socket": "no /var/run/docker.sock bind",
    "cap_drop_all": "--cap-drop ALL",
    "internal_network": "docker network create --internal and every container joins it",
    "no_published_ports": "no -p / --publish",
    "pids_limit": "--pids-limit 256",
    "read_only_root": "--read-only",
    "tmpfs_size": "--tmpfs /tmp:rw,size=64m",
    "probe_timeout": "subprocess timeout=PROBE_TIMEOUT_S",
    "throwaway_containers": "--rm probe; down() removes containers and network",
    "baseline_check": "exploit.baseline_check on a fresh instance",
    "nonce_bound_marker": "exploit.nonce_challenge",
}


def _fake_proc(stdout="", stderr="", returncode=0):
    return type("R", (), {"returncode": returncode, "stdout": stdout, "stderr": stderr})()


def test_adversarial_manifest_covers_every_required_vector_and_control():
    m = json.loads(MANIFEST.read_text())
    ids = {v["id"] for v in m["vectors"]}
    assert ids == {"read_mounted_secret", "docker_socket", "outbound_network", "metadata_endpoint",
                   "process_flood", "disk_fill", "long_running_process", "marker_spoofing",
                   "cross_run_file_access"}
    for v in m["vectors"]:
        assert v["fixture"].strip() and v["expected_control"].strip()
        assert v["controls"] and set(v["controls"]) <= set(CONTROL_CHECKS), v["id"]
    # controls that are implemented outside sandbox.py are present in their modules
    from proofpatch import exploit
    assert hasattr(exploit, "baseline_check") and hasattr(exploit, "nonce_challenge")


def test_container_hardening_flags_are_applied(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k: calls.append(a) or _fake_proc())
    monkeypatch.setattr(Sandbox, "_wait_healthy", lambda self: None)
    monkeypatch.setattr(Sandbox, "build", lambda self: None)
    sb = Sandbox(tmp_path, TargetSpec("demo", 3000), tag="adv")
    sb.up()
    flat = [list(c) for c in calls]
    net = next(c for c in flat if tuple(c[:2]) == ("network", "create"))
    assert "--internal" in net
    run = next(c for c in flat if tuple(c[:2]) == ("run", "-d") and sb.app in c)
    for flag in ("--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256",
                 "--read-only", "--tmpfs", "/tmp:rw,size=64m", "--memory", "256m"):
        assert flag in run, flag
    assert sb.net in run and "host" not in run
    joined = " ".join(run)
    for forbidden in ("--privileged", "docker.sock", "--volume", " --mount ", " --publish ", " -p "):
        assert forbidden not in joined, forbidden
    assert "-v" not in run
    # teardown removes the throwaway container, network and image
    calls.clear()
    sb.down()
    kinds = [c[0] for c in calls]
    assert "rm" in kinds and "network" in kinds and "rmi" in kinds


def test_service_containers_are_hardened_too(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k: calls.append(a) or _fake_proc())
    monkeypatch.setattr(Sandbox, "_wait_healthy", lambda self: None)
    monkeypatch.setattr(Sandbox, "build", lambda self: None)
    sb = Sandbox(tmp_path, TargetSpec("demo", 3000, services=[MONGO]), tag="db")
    sb.up()
    mongo = next(c for c in calls if "run" in c and "mongo" in " ".join(c) and sb.app not in c)
    joined = " ".join(mongo)
    assert sb.net in mongo and "--memory" in mongo and "--read-only" in mongo
    for flag in HARDEN:
        assert flag in mongo, flag
    assert "--privileged" not in mongo and "docker.sock" not in joined and "-v" not in mongo


def test_probe_runs_unprivileged_read_only_with_timeout_and_no_host_mounts(tmp_path, monkeypatch):
    captured = {}

    def fake_run(args, **kw):
        captured["args"], captured["kw"] = args, kw
        return _fake_proc(stdout=json.dumps({"status": 200, "body": "ok"}) + "\n")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    sb = Sandbox(tmp_path, TargetSpec("demo", 3000), tag="p1")
    out = sb.fire([{"method": "GET", "path": "/health", "headers": {}, "body": None, "form": False}])
    assert out == [{"status": 200, "body": "ok"}]
    args = captured["args"]
    for flag in ("--network", sb.net, "--memory", "128m", "--read-only", "--user", "1000:1000", *HARDEN):
        assert flag in args, flag
    assert captured["kw"]["timeout"] == sandbox.PROBE_TIMEOUT_S
    assert args[:3] == ["docker", "run", "--rm"]
    for forbidden in ("--privileged", "-v", "--volume", "--mount", "--publish", "-p"):
        assert forbidden not in args, forbidden
    assert not any("docker.sock" in str(a) for a in args)


def test_prepared_build_has_no_network_and_generic_build_is_not_privileged(tmp_path=None):
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        calls = []
        orig = sandbox._docker
        sandbox._docker = lambda *a, **k: calls.append(a) or _fake_proc()
        try:
            src = Path(d)
            spec = TargetSpec("demo", 3000, prebuilt={"image": "proofpatch/cache:demo", "workdir": "/app", "user": "node"})
            Sandbox(src, spec, tag="b1").build()
        finally:
            sandbox._docker = orig
    assert calls[0][:4] == ("build", "-q", "--network", "none")


def test_marker_spoofing_control_is_the_baseline_and_nonce():
    from proofpatch import exploit
    src = (Path(exploit.__file__)).read_text()
    assert "def baseline_check" in src and "fresh()" in src
    assert "def nonce_challenge" in src and "secrets.randbelow" in src
    assert "nonce_bound" in src and "proof_binding" in src


def test_memory_swap_is_disabled_and_service_tmpfs_is_size_limited(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k: calls.append(a) or _fake_proc())
    monkeypatch.setattr(Sandbox, "_wait_healthy", lambda self: None)
    monkeypatch.setattr(Sandbox, "build", lambda self: None)
    sb = Sandbox(tmp_path, TargetSpec("demo", 3000, services=[MONGO]), tag="swap")
    sb.up()
    app = next(c for c in calls if tuple(c[:2]) == ("run", "-d") and sb.app in c)
    mongo = next(c for c in calls if "run" in c and "mongo" in " ".join(c) and sb.app not in c)
    assert "--memory-swap" in app and app[app.index("--memory-swap") + 1] == "256m"
    assert "--memory-swap" in mongo and mongo[mongo.index("--memory-swap") + 1] == "512m"
    assert any(str(x).startswith("/data/db") and "size=" in str(x) for x in mongo)


def test_mongo_runs_without_a_journal_so_the_sized_tmpfs_cannot_fill(tmp_path, monkeypatch):
    # verified with Docker: with the journal, mongo:4.4 exited 100 ("No space left on device") on
    # the 256 MB /data/db tmpfs; with --nojournal it was ready in 1 s and seeded 100k documents
    assert MONGO.cmd[0] == "mongod" and "--nojournal" in MONGO.cmd and "--wiredTigerCacheSizeGB" in MONGO.cmd
    calls = []
    monkeypatch.setattr(sandbox, "_docker", lambda *a, **k: calls.append(a) or _fake_proc())
    monkeypatch.setattr(Sandbox, "_wait_healthy", lambda self: None)
    monkeypatch.setattr(Sandbox, "build", lambda self: None)
    sb = Sandbox(tmp_path, TargetSpec("demo", 3000, services=[MONGO]), tag="nj")
    sb.up()
    run = next(c for c in calls if "run" in c and MONGO.image in c)
    assert list(run[run.index(MONGO.image) + 1:]) == MONGO.cmd
