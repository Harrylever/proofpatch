"""Clerk session verification and connected GitHub identity lookup, entirely offline."""
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from proofpatch.clerk_auth import AuthError, ClerkAuth, from_env

ISSUER = "https://clerk.example.test"
ORIGIN = "http://localhost:3000"


@pytest.fixture(scope="module")
def key():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key(), as_dict=True)
    jwk.update(kid="test-key", alg="RS256", use="sig")
    return pem, {"keys": [jwk]}


def session(key, **changes):
    pem, _ = key
    claims = {"iss": ISSUER, "azp": ORIGIN, "sub": "user_123", "exp": int(time.time()) + 300}
    claims.update(changes)
    return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": "test-key"})


def auth(key, handler=None):
    _, jwks = key

    def route(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json=jwks)
        return handler(request) if handler else httpx.Response(404)

    return ClerkAuth(ISSUER, "sk_test_secret", [ORIGIN], transport=httpx.MockTransport(route))


def test_session_verification_accepts_valid_token_and_returns_subject(key):
    assert auth(key).verify_session(session(key)) == "user_123"


def test_session_verification_rejects_wrong_issuer_azp_expiry_and_kid(key):
    verifier = auth(key)
    for token in (session(key, iss="https://attacker.test"),
                  session(key, azp="https://attacker.test"),
                  session(key, exp=int(time.time()) - 300),
                  jwt.encode({"iss": ISSUER, "azp": ORIGIN, "sub": "user_123",
                              "exp": int(time.time()) + 300}, key[0], algorithm="RS256",
                             headers={"kid": "unknown"}),
                  jwt.encode({"iss": ISSUER, "azp": ORIGIN,
                              "exp": int(time.time()) + 300}, key[0], algorithm="RS256",
                             headers={"kid": "test-key"})):
        with pytest.raises(AuthError):
            verifier.verify_session(token)


def test_jwks_is_cached_and_config_is_required(key, monkeypatch):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, json=key[1])

    verifier = ClerkAuth(ISSUER, "sk_test_secret", [ORIGIN], transport=httpx.MockTransport(handler))
    verifier.verify_session(session(key))
    verifier.verify_session(session(key))
    assert calls == ["/.well-known/jwks.json"]
    monkeypatch.delenv("CLERK_ISSUER", raising=False)
    monkeypatch.delenv("CLERK_SECRET_KEY", raising=False)
    assert from_env([ORIGIN]) is None
    monkeypatch.setenv("CLERK_ISSUER", ISSUER + "/")
    monkeypatch.setenv("CLERK_SECRET_KEY", "sk_test_secret")
    configured = from_env([ORIGIN])
    assert configured is not None and configured.issuer == ISSUER


def test_github_login_reads_only_the_connected_github_username(key):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/users/user_123"
        assert request.headers["authorization"] == "Bearer sk_test_secret"
        return httpx.Response(200, json={"id": "user_123", "external_accounts": [
            {"provider": "oauth_google", "username": "not-github"},
            {"provider": "oauth_github", "username": "octocat", "verification": {"status": "verified"}},
        ]})

    assert auth(key, handler).github_login("user_123") == "octocat"


def test_github_login_distinguishes_missing_connection_from_outage(key):
    def unverified(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"external_accounts": [
            {"provider": "oauth_github", "username": "someone", "verification": {"status": "unverified"}}]})

    assert auth(key, unverified).github_login("user_123") is None
    for failure in (lambda _r: httpx.Response(503, text="private failure"),
                    lambda _r: (_ for _ in ()).throw(httpx.ReadTimeout("timeout"))):
        with pytest.raises(AuthError) as error:
            auth(key, failure).github_login("user_123")
        assert error.value.status == 503


def test_jwks_rotation_refreshes_unknown_key_and_outage_is_503(key, monkeypatch):
    monkeypatch.setattr("proofpatch.clerk_auth.time.monotonic", lambda: 10.0)  # CI can have a low monotonic origin
    rotated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rotated_pem = rotated.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()).decode()
    rotated_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(rotated.public_key(), as_dict=True)
    rotated_jwk.update(kid="rotated", alg="RS256", use="sig")
    current = {"jwks": key[1]}
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, json=current["jwks"])

    verifier = ClerkAuth(ISSUER, "sk_test_secret", [ORIGIN], transport=httpx.MockTransport(handler))
    assert verifier.verify_session(session(key)) == "user_123"
    current["jwks"] = {"keys": [rotated_jwk]}
    rotated_token = jwt.encode({"iss": ISSUER, "azp": ORIGIN, "sub": "user_123",
                                "exp": int(time.time()) + 300}, rotated_pem, algorithm="RS256",
                               headers={"kid": "rotated"})
    assert verifier.verify_session(rotated_token) == "user_123"
    assert len(calls) == 2

    unavailable = ClerkAuth(ISSUER, "sk_test_secret", [ORIGIN],
                            transport=httpx.MockTransport(lambda _r: httpx.Response(503)))
    with pytest.raises(AuthError) as error:
        unavailable.verify_session(session(key))
    assert error.value.status == 503


def test_failed_unknown_key_refresh_stays_unavailable_during_cooldown(key, monkeypatch):
    monkeypatch.setattr("proofpatch.clerk_auth.time.monotonic", lambda: 100.0)
    state = {"rotated": False}
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(503) if state["rotated"] else httpx.Response(200, json=key[1])

    verifier = ClerkAuth(ISSUER, "sk_test_secret", [ORIGIN], transport=httpx.MockTransport(handler))
    assert verifier.verify_session(session(key)) == "user_123"
    state["rotated"] = True
    unknown = jwt.encode({"iss": ISSUER, "azp": ORIGIN, "sub": "user_123", "exp": int(time.time()) + 300},
                         key[0], algorithm="RS256", headers={"kid": "rotated"})
    for _ in range(2):
        with pytest.raises(AuthError) as error:
            verifier.verify_session(unknown)
        assert error.value.status == 503
    assert len(calls) == 2  # initial fetch + one failed refresh; the cooldown makes no third request
