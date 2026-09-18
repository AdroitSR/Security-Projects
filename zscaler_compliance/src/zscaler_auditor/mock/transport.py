"""An ``httpx.MockTransport`` that answers as a Zscaler tenant would.

The control code is identical in mock and live mode — only the transport
underneath the ``httpx.AsyncClient`` changes. That is what makes the mock
tenant a test fixture rather than a parallel implementation.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx

from .tenant import TENANT


def _resolve(path: str, tenant: dict[str, Any]) -> Any | None:
    """Match a request path against the fixture routing table.

    Live base URLs carry product-specific prefixes (``/api/v1``,
    ``/mgmtconfig/v1/admin/customers/<id>``, ``/papi/public/v1``); the fixture
    keys are normalised to ``/<product>/<resource>``, so match on suffix.
    """
    for key, value in tenant.items():
        resource = key.split("/", 2)[2]  # drop leading "" and product
        if path.endswith(resource) or path.endswith(key):
            return value
    return None


def mock_transport(
    tenant: dict[str, Any] | None = None,
    *,
    fail_paths: tuple[str, ...] = (),
) -> httpx.MockTransport:
    """Build a transport serving ``tenant`` (defaults to the bundled fixture).

    Args:
        tenant: routing table of ``"/product/resource" -> payload``.
        fail_paths: substrings whose requests return 403, for testing the
            client's error handling and a control's ERROR branch.
    """
    table = TENANT if tenant is None else tenant

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path

        # Auth endpoints: mock mode never reaches these, but a test that
        # exercises OneAPI/legacy auth against this transport should get a
        # well-formed answer rather than a 404.
        if path.endswith("/oauth2/v1/token"):
            return httpx.Response(
                200,
                json={
                    "access_token": "mock-oauth-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        if path.endswith("/authenticatedSession"):
            if request.method == "DELETE":
                return httpx.Response(204)
            return httpx.Response(
                200,
                json={"authType": "ADMIN_LOGIN"},
                headers={"set-cookie": "JSESSIONID=mock-session; Path=/"},
            )
        if path.endswith("/signin"):
            return httpx.Response(
                200, json={"access_token": "mock-zpa-token", "expires_in": 3600}
            )

        if any(marker in path for marker in fail_paths):
            return httpx.Response(
                403, json={"code": "AUTHZ_FAILED", "message": "insufficient scope"}
            )

        payload = _resolve(path, table)
        if payload is None:
            return httpx.Response(
                404, json={"code": "RESOURCE_NOT_FOUND", "path": path}
            )
        # Deep-copy through JSON so a control mutating a payload cannot leak
        # that mutation into the next control's view of the tenant.
        return httpx.Response(200, json=json.loads(json.dumps(payload)))

    return httpx.MockTransport(handler)


def transport_factory(
    tenant: dict[str, Any] | None = None,
) -> Callable[[], httpx.MockTransport]:
    """Return a zero-arg factory, for injecting into :class:`ZscalerClient`."""
    return lambda: mock_transport(tenant)
