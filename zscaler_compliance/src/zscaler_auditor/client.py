"""Async, rate-limited, read-only Zscaler API client.

Design constraints this file exists to enforce:

* **Read-only.** Only GET is exposed to controls. An audit tool that can
  mutate a production SWG tenant is a liability, not an asset.
* **Rate limited.** ZIA publishes per-endpoint rate limits and answers 429
  with ``Retry-After``; the token bucket plus honoured backoff keeps a scan
  from tripping them.
* **Uniform across auth modes.** Controls call ``client.zia("/urlFilteringRules")``
  and never learn whether a bearer token, a session cookie, or a fixture
  answered.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any

import httpx

from .auth import AuthError, AuthProvider, build_auth
from .config import AuthMode, Settings
from .mock.transport import mock_transport

log = logging.getLogger(__name__)

_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


class ZscalerAPIError(RuntimeError):
    """A non-retryable API error, carrying enough context to explain itself."""

    def __init__(self, product: str, path: str, status: int, body: str) -> None:
        self.product = product
        self.path = path
        self.status = status
        self.body = body[:400]
        super().__init__(
            f"{product.upper()} GET {path} -> HTTP {status}: {self.body}"
        )


class _TokenBucket:
    """Simple async token bucket; smooths bursts across concurrent controls."""

    def __init__(self, rate_per_second: float, capacity: int | None = None) -> None:
        self._rate = max(rate_per_second, 0.1)
        self._capacity = capacity if capacity is not None else max(int(self._rate), 1)
        self._tokens = float(self._capacity)
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = time.monotonic()
                self._tokens = min(
                    self._capacity, self._tokens + (now - self._updated) * self._rate
                )
                self._updated = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                await asyncio.sleep((1.0 - self._tokens) / self._rate)


class ZscalerClient:
    """Read-only façade over the ZIA / ZPA / ZCC configuration APIs."""

    def __init__(
        self,
        settings: Settings,
        *,
        auth: AuthProvider | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        transport_factory: Callable[[], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        self.settings = settings
        self.auth = auth or build_auth(settings)
        if transport is None and transport_factory is not None:
            transport = transport_factory()
        if transport is None and settings.auth_mode is AuthMode.MOCK:
            transport = mock_transport()
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._bucket = _TokenBucket(settings.rate_limit_per_second)

    # -- lifecycle ---------------------------------------------------------

    async def __aenter__(self) -> ZscalerClient:
        self._client = httpx.AsyncClient(
            timeout=self.settings.timeout_seconds,
            transport=self._transport,
            verify=self.settings.verify_tls,
            follow_redirects=False,
        )
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        if self._client is not None:
            try:
                await self.auth.close(self._client)
            finally:
                await self._client.aclose()
                self._client = None

    @property
    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            raise RuntimeError(
                "ZscalerClient must be used as an async context manager: "
                "`async with ZscalerClient(settings) as client:`"
            )
        return self._client

    # -- request path ------------------------------------------------------

    def _base_url(self, product: str) -> str:
        return {
            "zia": self.settings.zia_base_url,
            "zpa": self.settings.zpa_base_url,
            "zcc": self.settings.zcc_base_url,
        }[product]

    async def get(
        self, product: str, path: str, params: dict[str, Any] | None = None
    ) -> Any:
        """GET ``path`` under ``product``, with auth, rate limiting and retries.

        Raises:
            ZscalerAPIError: on a non-retryable HTTP error, or after retries.
            AuthError: if credentials are rejected outright.
        """
        product = product.lower()
        url = f"{self._base_url(product)}{path}"
        last_error: Exception | None = None

        for attempt in range(1, self.settings.max_retries + 1):
            await self._bucket.acquire()
            ctx = await self.auth.context_for(product, self._http)
            headers = dict(ctx.headers)
            if ctx.cookies:
                # Sent as a header rather than via httpx's per-request cookies=,
                # which is deprecated and would otherwise persist session state
                # on a client shared across products.
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in ctx.cookies.items())
            try:
                response = await self._http.get(url, params=params, headers=headers)
            except httpx.HTTPError as exc:  # network/timeout
                last_error = exc
                await self._backoff(attempt)
                continue

            if response.status_code < 400:
                if not response.content:
                    return None
                try:
                    return response.json()
                except ValueError as exc:
                    raise ZscalerAPIError(
                        product, path, response.status_code, "non-JSON response body"
                    ) from exc

            if (
                response.status_code in (401, 403)
                and attempt < self.settings.max_retries
                and self._invalidate_credentials()
            ):
                # A token or cookie may have gone stale mid-scan. Retry once
                # with fresh credentials; a second rejection is a real
                # authorisation problem (usually a missing API scope) and is
                # raised rather than retried.
                log.debug("re-authenticating after %s on %s", response.status_code, path)
                continue

            if response.status_code in _RETRYABLE_STATUS:
                retry_after = response.headers.get("Retry-After")
                delay = float(retry_after) if _is_number(retry_after) else None
                last_error = ZscalerAPIError(
                    product, path, response.status_code, response.text
                )
                await self._backoff(attempt, override=delay)
                continue

            raise ZscalerAPIError(product, path, response.status_code, response.text)

        if isinstance(last_error, ZscalerAPIError):
            raise last_error
        raise ZscalerAPIError(
            product, path, 0, f"exhausted {self.settings.max_retries} attempts: {last_error}"
        )

    def _invalidate_credentials(self) -> bool:
        """Drop any cached token/cookie. Returns True if there was one to drop.

        Mock auth holds no credential, so a 403 there is a genuine denial and
        must not be retried as if it were an expired token.
        """
        invalidated = False
        if getattr(self.auth, "_token", ""):
            self.auth._token = ""  # noqa: SLF001 - deliberate invalidation
            invalidated = True
        if getattr(self.auth, "_zia_cookie", ""):
            self.auth._zia_cookie = ""  # noqa: SLF001
            invalidated = True
        if getattr(self.auth, "_zpa_token", ""):
            self.auth._zpa_token = ""  # noqa: SLF001
            invalidated = True
        return invalidated

    async def _backoff(self, attempt: int, override: float | None = None) -> None:
        delay = override if override is not None else min(2 ** (attempt - 1), 8)
        await asyncio.sleep(delay)

    # -- product shorthands ------------------------------------------------

    async def zia(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self.get("zia", path, params)

    async def zpa(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self.get("zpa", path, params)

    async def zcc(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self.get("zcc", path, params)

    async def verify_connectivity(self) -> dict[str, str]:
        """Probe one cheap endpoint per product; report reachability.

        The live analogue of the Azure auditor's ``test_azure_auth`` script:
        run this before a full scan to separate credential problems from
        control failures.
        """
        probes = {
            "zia": "/adminUsers",
            "zpa": "/application",
            "zcc": "/getAppProfiles",
        }
        out: dict[str, str] = {}
        for product, path in probes.items():
            try:
                await self.get(product, path)
                out[product] = "OK"
            except AuthError as exc:
                out[product] = f"AUTH FAILED: {exc}"
            except ZscalerAPIError as exc:
                out[product] = f"HTTP {exc.status}"
        return out


def _is_number(value: str | None) -> bool:
    if value is None:
        return False
    try:
        float(value)
    except ValueError:
        return False
    return True
