"""Authentication strategies for the Zscaler API surface.

Three interchangeable providers, all satisfying :class:`AuthProvider`:

* :class:`OneAPIAuth`  - ZIdentity OAuth2 client-credentials, one bearer
  token valid across ZIA / ZPA / ZCC / ZDX. Token is cached and refreshed
  30s before expiry.
* :class:`LegacyAuth`  - the per-product scheme: a ZIA ``/authenticatedSession``
  cookie obtained with a time-obfuscated API key, plus a ZPA ``/signin``
  bearer token.
* :class:`MockAuth`    - no network, no credentials.

The obfuscation routine in :func:`obfuscate_api_key` is Zscaler's published
ZIA scheme, reimplemented here so the auditor has no vendor SDK dependency.
"""

from __future__ import annotations

import abc
import time
from dataclasses import dataclass

import httpx

from .config import AuthMode, Settings

_TOKEN_SKEW_SECONDS = 30


class AuthError(RuntimeError):
    """Authentication failed in a way that retrying will not fix."""


def obfuscate_api_key(api_key: str, now_ms: int | None = None) -> tuple[str, str]:
    """Return ``(obfuscated_key, timestamp_ms)`` for ZIA legacy auth.

    ZIA derives a one-time key from the tenant API key and the current epoch
    milliseconds: the last six digits of the timestamp index into the key,
    then those six digits halved (zero-padded) index in again at ``+2``.

    Args:
        api_key: the tenant API key from ZIA Administration > API Key Management.
        now_ms: epoch milliseconds; defaults to now. Injectable for tests.

    Raises:
        AuthError: if the API key is too short for the derived indices.
    """
    if not api_key:
        raise AuthError("ZIA API key is empty")
    timestamp = str(now_ms if now_ms is not None else int(time.time() * 1000))
    low = timestamp[-6:]
    high = str(int(low) >> 1).zfill(6)

    try:
        obfuscated = "".join(api_key[int(digit)] for digit in low)
        obfuscated += "".join(api_key[int(digit) + 2] for digit in high)
    except IndexError as exc:
        raise AuthError(
            "ZIA API key is shorter than the obfuscation scheme requires "
            "(expected at least 12 characters)"
        ) from exc
    return obfuscated, timestamp


@dataclass
class AuthContext:
    """Per-product headers/cookies the client should attach to a request."""

    headers: dict[str, str]
    cookies: dict[str, str]


class AuthProvider(abc.ABC):
    """Strategy interface: give me a product, I give you auth material."""

    mode: AuthMode

    @abc.abstractmethod
    async def context_for(self, product: str, client: httpx.AsyncClient) -> AuthContext:
        """Return auth material for ``product`` ("zia", "zpa", "zcc", "zdx")."""

    async def close(self, client: httpx.AsyncClient) -> None:
        """Tear down any server-side session. Default: nothing to do."""
        return None


class MockAuth(AuthProvider):
    """Fixture mode: the mock transport ignores credentials entirely."""

    mode = AuthMode.MOCK

    async def context_for(self, product: str, client: httpx.AsyncClient) -> AuthContext:
        return AuthContext(headers={"X-Zscaler-Auditor-Mode": "mock"}, cookies={})


class OneAPIAuth(AuthProvider):
    """ZIdentity OAuth2 client-credentials, shared across all products."""

    mode = AuthMode.ONEAPI

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._token: str = ""
        self._expires_at: float = 0.0

    @property
    def token_is_valid(self) -> bool:
        return bool(self._token) and time.time() < self._expires_at

    async def _fetch_token(self, client: httpx.AsyncClient) -> None:
        s = self._settings
        response = await client.post(
            s.oauth_token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": s.client_id.reveal(),
                "client_secret": s.client_secret.reveal(),
                "audience": "https://api.zscaler.com",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if response.status_code >= 400:
            raise AuthError(
                f"ZIdentity token request failed ({response.status_code}). "
                "Check ZSCALER_VANITY_DOMAIN, client ID/secret, and that the "
                "API client has the required scopes."
            )
        payload = response.json()
        token = payload.get("access_token")
        if not token:
            raise AuthError("ZIdentity response contained no access_token")
        self._token = token
        ttl = float(payload.get("expires_in", 3600))
        self._expires_at = time.time() + max(ttl - _TOKEN_SKEW_SECONDS, 0)

    async def context_for(self, product: str, client: httpx.AsyncClient) -> AuthContext:
        if not self.token_is_valid:
            await self._fetch_token(client)
        return AuthContext(
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
            },
            cookies={},
        )


class LegacyAuth(AuthProvider):
    """Per-product legacy auth: ZIA JSESSIONID cookie + ZPA bearer token."""

    mode = AuthMode.LEGACY

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._zia_cookie: str = ""
        self._zia_expires_at: float = 0.0
        self._zpa_token: str = ""
        self._zpa_expires_at: float = 0.0

    async def _zia_login(self, client: httpx.AsyncClient) -> None:
        s = self._settings
        key, timestamp = obfuscate_api_key(s.zia_api_key.reveal())
        response = await client.post(
            f"{s.zia_base_url}/authenticatedSession",
            json={
                "apiKey": key,
                "username": s.zia_username,
                "password": s.zia_password.reveal(),
                "timestamp": timestamp,
            },
            headers={"Content-Type": "application/json"},
        )
        if response.status_code >= 400:
            raise AuthError(
                f"ZIA authenticatedSession failed ({response.status_code}). "
                "Verify the API key, the admin account, and that the source IP "
                "is permitted by the tenant's API access restrictions."
            )
        cookie = response.cookies.get("JSESSIONID")
        if not cookie:
            raise AuthError("ZIA login returned no JSESSIONID cookie")
        self._zia_cookie = cookie
        # ZIA sessions idle out at 30 minutes; refresh conservatively.
        self._zia_expires_at = time.time() + 20 * 60

    async def _zpa_login(self, client: httpx.AsyncClient) -> None:
        s = self._settings
        base = s.zpa_base_url.split("/mgmtconfig")[0]
        response = await client.post(
            f"{base}/signin",
            data={
                "client_id": s.zpa_client_id.reveal(),
                "client_secret": s.zpa_client_secret.reveal(),
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if response.status_code >= 400:
            raise AuthError(f"ZPA signin failed ({response.status_code})")
        payload = response.json()
        self._zpa_token = payload.get("access_token", "")
        if not self._zpa_token:
            raise AuthError("ZPA signin returned no access_token")
        self._zpa_expires_at = time.time() + float(
            payload.get("expires_in", 3600)
        ) - _TOKEN_SKEW_SECONDS

    async def context_for(self, product: str, client: httpx.AsyncClient) -> AuthContext:
        product = product.lower()
        if product in ("zia", "zdx", "zcc"):
            if not self._zia_cookie or time.time() >= self._zia_expires_at:
                await self._zia_login(client)
            return AuthContext(
                headers={"Content-Type": "application/json"},
                cookies={"JSESSIONID": self._zia_cookie},
            )
        if product == "zpa":
            if not self._zpa_token or time.time() >= self._zpa_expires_at:
                await self._zpa_login(client)
            return AuthContext(
                headers={
                    "Authorization": f"Bearer {self._zpa_token}",
                    "Content-Type": "application/json",
                },
                cookies={},
            )
        raise AuthError(f"no legacy auth strategy for product {product!r}")

    async def close(self, client: httpx.AsyncClient) -> None:
        """Delete the ZIA session so it does not consume a concurrent-session slot."""
        if not self._zia_cookie:
            return
        try:
            await client.delete(
                f"{self._settings.zia_base_url}/authenticatedSession",
                headers={"Cookie": f"JSESSIONID={self._zia_cookie}"},
            )
        except httpx.HTTPError:
            pass  # best effort; the session idles out on its own
        finally:
            self._zia_cookie = ""


def build_auth(settings: Settings) -> AuthProvider:
    """Select the provider matching ``settings.auth_mode``."""
    if settings.auth_mode is AuthMode.MOCK:
        return MockAuth()
    if settings.auth_mode is AuthMode.ONEAPI:
        return OneAPIAuth(settings)
    return LegacyAuth(settings)
