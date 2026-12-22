"""Verify Clerk session tokens and resolve the user's connected GitHub account.

The worker needs only the standard PyJWT dependency it already uses for GitHub App JWTs. JWKS and
Clerk API calls go through one injectable HTTP client so the tests never need the network.
"""
import os
import time

import httpx
import jwt

CLERK_API = "https://api.clerk.com"


class AuthError(ValueError):
    """A session is invalid (401), or verification is temporarily unavailable (503)."""

    def __init__(self, message: str, status: int = 401):
        super().__init__(message)
        self.status = status


class ClerkAuth:
    def __init__(self, issuer: str, backend_key: str, allowed_origins: list[str],
                 transport: httpx.BaseTransport | None = None):
        self.issuer = issuer.rstrip("/")
        self.backend_key = backend_key
        self.allowed_origins = {origin.rstrip("/") for origin in allowed_origins}
        self._http = httpx.Client(timeout=15, transport=transport,
                                  headers={"User-Agent": "proofpatch"})
        self._keys: dict[str, jwt.PyJWK] | None = None
        self._keys_at = 0.0
        self._last_kid_refresh: float | None = None
        self._kid_refresh_failed = False

    def _fetch_keys(self) -> dict[str, jwt.PyJWK]:
        try:
            response = self._http.get(f"{self.issuer}/.well-known/jwks.json")
            response.raise_for_status()
            keys = jwt.PyJWKSet.from_dict(response.json()).keys
        except (httpx.HTTPError, jwt.PyJWTError, ValueError, TypeError) as exc:
            raise AuthError("session verification is temporarily unavailable", status=503) from exc
        self._keys = {key.key_id: key for key in keys if key.key_id}
        self._keys_at = time.monotonic()
        self._kid_refresh_failed = False
        return self._keys

    def _signing_keys(self, kid: str) -> dict[str, jwt.PyJWK]:
        now = time.monotonic()
        keys = self._keys if self._keys is not None and now - self._keys_at < 300 else self._fetch_keys()
        if kid not in keys and (self._last_kid_refresh is None or now - self._last_kid_refresh >= 60):
            self._last_kid_refresh = now
            try:
                keys = self._fetch_keys()  # Clerk key rotation: one throttled refetch for an unknown kid
            except AuthError:
                self._kid_refresh_failed = True
                raise
        if kid not in keys and self._kid_refresh_failed:
            raise AuthError("session verification is temporarily unavailable", status=503)
        return keys

    def verify_session(self, token: str) -> str:
        """Return the Clerk user id, or raise AuthError. Signature, issuer, expiry and azp all matter."""
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256":
                raise AuthError("invalid session")
            key = self._signing_keys(header.get("kid", "")).get(header.get("kid", ""))
            if key is None:
                raise AuthError("invalid session")
            claims = jwt.decode(token, key=key.key, algorithms=["RS256"], issuer=self.issuer,
                                options={"verify_aud": False, "require": ["iss", "sub", "azp", "exp"]})
            if claims.get("azp") not in self.allowed_origins:
                raise AuthError("session is not authorized for this frontend")
            user_id = claims.get("sub")
            if not isinstance(user_id, str) or not user_id:
                raise AuthError("invalid session")
            return user_id
        except AuthError:
            raise
        except (jwt.PyJWTError, httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise AuthError("invalid session") from exc

    def github_login(self, user_id: str) -> str | None:
        """The connected GitHub username, or None. A Clerk failure is not proof of a GitHub identity."""
        try:
            response = self._http.get(f"{CLERK_API}/v1/users/{user_id}",
                                      headers={"Authorization": f"Bearer {self.backend_key}"})
            if response.status_code >= 400:
                raise AuthError("GitHub account lookup is temporarily unavailable", status=503)
            user = response.json()
            accounts = user.get("external_accounts") if isinstance(user, dict) else None
            if not isinstance(accounts, list):
                return None
            for account in accounts:
                if isinstance(account, dict) and account.get("provider") == "oauth_github" \
                        and (account.get("verification") or {}).get("status") == "verified":
                    username = account.get("username")
                    return username if isinstance(username, str) and username else None
        except AuthError:
            raise
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            raise AuthError("GitHub account lookup is temporarily unavailable", status=503) from exc
        return None


def from_env(allowed_origins: list[str]) -> ClerkAuth | None:
    """PR creation is unavailable unless both worker-side Clerk settings are present."""
    issuer = os.environ.get("CLERK_ISSUER", "").strip()
    backend_key = os.environ.get("CLERK_SECRET_KEY", "").strip()
    return ClerkAuth(issuer, backend_key, allowed_origins) if issuer and backend_key else None
