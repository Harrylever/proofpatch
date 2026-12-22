"""Verify Clerk session tokens and resolve the user's connected GitHub account.

The worker needs only the standard PyJWT dependency it already uses for GitHub App JWTs. JWKS and
Clerk API calls go through one injectable HTTP client so the tests never need the network.
"""
import os

import httpx
import jwt

CLERK_API = "https://api.clerk.com"


class AuthError(ValueError):
    """A session is absent, invalid or not authorized for this frontend."""


class ClerkAuth:
    def __init__(self, issuer: str, backend_key: str, allowed_origins: list[str],
                 transport: httpx.BaseTransport | None = None):
        self.issuer = issuer.rstrip("/")
        self.backend_key = backend_key
        self.allowed_origins = {origin.rstrip("/") for origin in allowed_origins}
        self._http = httpx.Client(timeout=15, transport=transport,
                                  headers={"User-Agent": "proofpatch"})
        self._keys: dict[str, jwt.PyJWK] | None = None

    def _signing_keys(self) -> dict[str, jwt.PyJWK]:
        if self._keys is None:
            response = self._http.get(f"{self.issuer}/.well-known/jwks.json")
            response.raise_for_status()
            keys = jwt.PyJWKSet.from_dict(response.json()).keys
            self._keys = {key.key_id: key for key in keys if key.key_id}
        return self._keys

    def verify_session(self, token: str) -> str:
        """Return the Clerk user id, or raise AuthError. Signature, issuer, expiry and azp all matter."""
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256":
                raise AuthError("invalid session")
            key = self._signing_keys().get(header.get("kid", ""))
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
            response = self._http.get(f"{CLERK_API}/v1/users/{user_id}/external_accounts",
                                      headers={"Authorization": f"Bearer {self.backend_key}"})
            if response.status_code >= 400:
                return None
            accounts = response.json()
            if not isinstance(accounts, list):
                return None
            for account in accounts:
                if isinstance(account, dict) and account.get("provider") == "oauth_github":
                    username = account.get("username")
                    return username if isinstance(username, str) and username else None
        except (httpx.HTTPError, ValueError, TypeError):
            return None
        return None


def from_env(allowed_origins: list[str]) -> ClerkAuth | None:
    """PR creation is unavailable unless both worker-side Clerk settings are present."""
    issuer = os.environ.get("CLERK_ISSUER", "").strip()
    backend_key = os.environ.get("CLERK_SECRET_KEY", "").strip()
    return ClerkAuth(issuer, backend_key, allowed_origins) if issuer and backend_key else None
