"""The worker's PR Guard endpoints: /github/webhook (signature first) and /guard/status."""
import hashlib
import hmac
import json

from fastapi.testclient import TestClient

from proofpatch.config import Settings
from proofpatch.server import create_app
from test_guard import FakeApp, FakeRunner, MemoryStore, seed


def sign(secret, body):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def client(tmp_path, guard, monkeypatch, secret="whsec"):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", secret)
    s = Settings("k", "https://x.test/v1", "auto", 200, tmp_path / "runs")
    s.runs_dir.mkdir(exist_ok=True)
    return TestClient(create_app(s, sandbox_available=lambda: False, public=False, remote_sandbox=False,
                                 guard_setup=lambda runs_dir: guard))


def pr_payload(action="opened", head="aaa111"):
    return {"action": action, "installation": {"id": 7}, "repository": {"full_name": "acme/demo"},
            "pull_request": {"number": 12, "head": {"sha": head, "ref": "feat/x"},
                             "base": {"sha": "bbb222", "ref": "main"}}}


def test_webhook_is_503_when_guard_is_not_configured(tmp_path, monkeypatch):
    c = client(tmp_path, None, monkeypatch)
    assert c.post("/github/webhook", content=b"{}").status_code == 503


def test_webhook_rejects_a_bad_signature_before_parsing(tmp_path, monkeypatch):
    store, app, g = seed_guard()
    c = client(tmp_path, (store, g, app), monkeypatch)
    body = json.dumps(pr_payload()).encode()
    assert c.post("/github/webhook", content=body, headers={"x-github-event": "pull_request",
                                                             "x-hub-signature-256": sign("wrong", body)}).status_code == 401
    assert c.post("/github/webhook", content=body, headers={"x-github-event": "pull_request"}).status_code == 401
    assert not store.checks and not app.checks  # nothing was parsed or queued


def test_webhook_with_a_good_signature_queues_the_check(tmp_path, monkeypatch):
    store, app, g = seed_guard()
    c = client(tmp_path, (store, g, app), monkeypatch)
    body = json.dumps(pr_payload()).encode()
    r = c.post("/github/webhook", content=body, headers={"x-github-event": "pull_request",
                                                          "x-hub-signature-256": sign("whsec", body)})
    assert r.status_code == 200 and r.json()["queued"] is True
    assert app.checks[0]["status"] == "in_progress" and len(store.checks) == 1


def seed_guard():
    store = MemoryStore()
    seed(store)
    app = FakeApp()
    g = __import__("proofpatch.guard", fromlist=["Guard"]).Guard(store, app, FakeRunner())
    return store, app, g


def test_guard_status_reports_install_and_count(tmp_path, monkeypatch):
    store, app, g = seed_guard()
    c = client(tmp_path, (store, g, app), monkeypatch)
    out = c.get("/guard/status", params={"repo": "acme/demo"}).json()
    assert out["configured"] and out["installed"] and out["guarded"] == 1
    assert out["install_url"].startswith("https://github.com/apps/")
    other = c.get("/guard/status", params={"repo": "acme/other"}).json()
    assert other["installed"] is False and other["guarded"] == 0


def test_guard_status_without_a_database_is_not_configured(tmp_path, monkeypatch):
    c = client(tmp_path, None, monkeypatch)
    out = c.get("/guard/status", params={"repo": "acme/demo"}).json()
    assert out["configured"] is False and out["installed"] is False and out["install_url"]
