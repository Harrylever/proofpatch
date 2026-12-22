"""The GitHub App client: webhook signatures, the App JWT, installation tokens and API calls."""
import base64
import hashlib
import hmac
import json

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from proofpatch.github_app import CHECK_NAME, GitHubApp, GitHubError, verify_signature


@pytest.fixture(scope="module")
def key():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()


def sign(secret, body):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_signature_accepts_the_right_secret_and_rejects_the_rest():
    body = b'{"zen":"Keep it logically awesome."}'
    assert verify_signature("s3cret", body, sign("s3cret", body))
    assert not verify_signature("s3cret", body, sign("other", body))
    assert not verify_signature("s3cret", body + b" ", sign("s3cret", body))  # body changed after signing
    assert not verify_signature("s3cret", body, None)
    assert not verify_signature("s3cret", body, "sha1=abc")
    assert not verify_signature("", body, sign("", body))  # no configured secret never verifies


def test_app_jwt_is_signed_by_the_private_key_with_short_life(key):
    app = GitHubApp(6327833, key)
    tok = app.app_jwt(now=1_700_000_000)
    claims = jwt.decode(tok, options={"verify_signature": False})
    assert claims["iss"] == "6327833"
    assert claims["iat"] <= 1_700_000_000 and claims["exp"] <= 1_700_000_600
    pub = serialization.load_pem_private_key(key.encode(), password=None).public_key()
    assert jwt.decode(tok, pub, algorithms=["RS256"], options={"verify_exp": False})["iss"] == "6327833"


def test_installation_token_is_fetched_once_and_reused(key):
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        assert req.headers["authorization"].startswith("Bearer ")
        return httpx.Response(201, json={"token": "ghs_abc", "expires_at": "2099-01-01T00:00:00Z"})

    app = GitHubApp(6327833, key, transport=httpx.MockTransport(handler))
    assert app.installation_token(42) == "ghs_abc"
    assert app.installation_token(42) == "ghs_abc"
    assert len(calls) == 1 and calls[0].url.path == "/app/installations/42/access_tokens"


def test_create_check_sends_the_check_name_and_output(key):
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["method"], seen["path"], seen["body"] = req.method, req.url.path, json.loads(req.content)
        return httpx.Response(201, json={"id": 99})

    app = GitHubApp(6327833, key, transport=httpx.MockTransport(handler))
    app._tokens[7] = ("tok", 9e12)  # noqa: SLF001
    out = app.create_check(7, "acme/demo", "abc123", "Re-firing 1 guarded exploit", "…")
    assert out["id"] == 99
    assert seen["method"] == "POST" and seen["path"] == "/repos/acme/demo/check-runs"
    assert seen["body"]["name"] == CHECK_NAME and seen["body"]["status"] == "in_progress"
    assert seen["body"]["head_sha"] == "abc123"


def test_api_errors_raise_github_error(key):
    app = GitHubApp(6327833, key, transport=httpx.MockTransport(lambda r: httpx.Response(403, text="nope")))
    app._tokens[7] = ("tok", 9e12)  # noqa: SLF001
    with pytest.raises(GitHubError):
        app.create_comment(7, "acme/demo", 1, "hi")


def test_merge_base_for_a_fork_uses_the_recorded_commit_not_the_branch(key):
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["path"] = req.url.path
        return httpx.Response(200, json={"merge_base_commit": {"sha": "mb123"}})

    app = GitHubApp(6327833, key, transport=httpx.MockTransport(handler))
    app._tokens[7] = ("tok", 9e12)  # noqa: SLF001
    sha = app.merge_base(7, "acme/demo", "base111", "head222", head_repo="someone/demo", head_ref="feat/x")
    assert sha == "mb123"
    assert seen["path"] == "/repos/acme/demo/compare/base111...someone:head222"


def test_github_git_data_methods_create_a_commit_and_pr(key):
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, body))
        if req.method == "GET" and req.url.path.endswith("/git/blobs/oldblob"):
            return httpx.Response(200, json={"encoding": "base64", "content": base64.encodebytes(b"old\n").decode()})
        created = {
            ("POST", "/repos/acme/demo/git/blobs"): {"sha": "newblob"},
            ("POST", "/repos/acme/demo/git/trees"): {"sha": "newtree"},
            ("POST", "/repos/acme/demo/git/commits"): {"sha": "newcommit"},
            ("POST", "/repos/acme/demo/git/refs"): {"ref": "refs/heads/proofpatch/run1"},
            ("POST", "/repos/acme/demo/pulls"): {"number": 12, "html_url": "https://github.com/acme/demo/pull/12"},
        }
        if (req.method, req.url.path) in created:
            return httpx.Response(201, json=created[(req.method, req.url.path)])
        return httpx.Response(200, json=[])

    app = GitHubApp(6327833, key, transport=httpx.MockTransport(handler))
    app._tokens[7] = ("tok", 9e12)  # noqa: SLF001
    assert app.git_blob(7, "acme/demo", "oldblob") == b"old\n"
    assert app.create_blob(7, "acme/demo", b"new\n") == "newblob"
    entries = [{"path": "server.js", "mode": "100644", "type": "blob", "sha": "newblob"}]
    assert app.create_tree(7, "acme/demo", "basetree", entries) == "newtree"
    assert app.create_commit(7, "acme/demo", "fix it", "newtree", "basecommit") == "newcommit"
    app.create_ref(7, "acme/demo", "refs/heads/proofpatch/run1", "newcommit")
    assert app.create_pr(7, "acme/demo", "proofpatch/run1", "main", "title", "body")["number"] == 12
    assert calls[2][2] == {"base_tree": "basetree", "tree": entries}
    assert calls[3][2] == {"message": "fix it", "tree": "newtree", "parents": ["basecommit"]}
    assert calls[4][2] == {"ref": "refs/heads/proofpatch/run1", "sha": "newcommit"}
    assert calls[5][2]["head"] == "proofpatch/run1" and calls[5][2]["base"] == "main"
