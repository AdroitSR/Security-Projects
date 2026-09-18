"""Client behaviour: retries, rate limiting, error surfacing, read-only API."""

from __future__ import annotations

import httpx
import pytest

from zscaler_auditor.client import ZscalerAPIError, ZscalerClient, _TokenBucket
from zscaler_auditor.config import AuthMode, Settings
from zscaler_auditor.mock.transport import mock_transport


async def test_get_returns_parsed_json(client) -> None:
    admins = await client.zia("/adminUsers")
    assert isinstance(admins, list)
    assert admins[0]["loginName"] == "superadmin@example.com"


async def test_unknown_path_raises_with_context(client) -> None:
    with pytest.raises(ZscalerAPIError) as exc:
        await client.zia("/thisDoesNotExist")
    assert exc.value.status == 404
    assert "/thisDoesNotExist" in str(exc.value)


async def test_forbidden_path_is_surfaced_not_swallowed(settings) -> None:
    transport = mock_transport(fail_paths=("adminUsers",))
    async with ZscalerClient(settings, transport=transport) as client:
        with pytest.raises(ZscalerAPIError) as exc:
            await client.zia("/adminUsers")
    assert exc.value.status == 403


async def test_retries_then_succeeds_on_transient_error(settings) -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, json={"error": "try again"})
        return httpx.Response(200, json={"ok": True})

    settings.max_retries = 3
    async with ZscalerClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        assert await client.zia("/adminUsers") == {"ok": True}
    assert calls["n"] == 2


async def test_honours_retry_after_header(settings, monkeypatch) -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr("zscaler_auditor.client.asyncio.sleep", fake_sleep)
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "7"}, json={})
        return httpx.Response(200, json={"ok": True})

    settings.max_retries = 3
    async with ZscalerClient(settings, transport=httpx.MockTransport(handler)) as client:
        await client.zia("/adminUsers")
    assert 7.0 in slept


async def test_gives_up_after_max_retries(settings, monkeypatch) -> None:
    async def fake_sleep(seconds: float) -> None:
        return None

    monkeypatch.setattr("zscaler_auditor.client.asyncio.sleep", fake_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "down"})

    settings.max_retries = 2
    async with ZscalerClient(settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ZscalerAPIError):
            await client.zia("/adminUsers")


async def test_client_outside_context_manager_raises_clearly(settings) -> None:
    client = ZscalerClient(settings, transport=mock_transport())
    with pytest.raises(RuntimeError) as exc:
        await client.zia("/adminUsers")
    assert "context manager" in str(exc.value)


def test_client_exposes_no_write_methods(settings) -> None:
    """The audit tool must not be able to mutate a production tenant."""
    client = ZscalerClient(settings)
    for verb in ("post", "put", "patch", "delete", "create", "update"):
        assert not hasattr(client, verb), f"read-only client exposes {verb}()"


async def test_verify_connectivity_reports_per_product(client) -> None:
    results = await client.verify_connectivity()
    assert results == {"zia": "OK", "zpa": "OK", "zcc": "OK"}


async def test_verify_connectivity_reports_a_failure(settings) -> None:
    transport = mock_transport(fail_paths=("application",))
    async with ZscalerClient(settings, transport=transport) as client:
        results = await client.verify_connectivity()
    assert results["zia"] == "OK"
    assert "403" in results["zpa"]


async def test_token_bucket_limits_throughput() -> None:
    import time

    bucket = _TokenBucket(rate_per_second=20, capacity=1)
    start = time.monotonic()
    for _ in range(4):
        await bucket.acquire()
    elapsed = time.monotonic() - start
    # 4 tokens at 20/s with capacity 1 must take at least ~3 intervals.
    assert elapsed >= 0.1


def test_mock_mode_installs_the_fixture_transport_by_default() -> None:
    client = ZscalerClient(Settings(auth_mode=AuthMode.MOCK))
    assert client._transport is not None


async def test_mutating_a_payload_does_not_leak_to_the_next_call(client) -> None:
    first = await client.zia("/adminUsers")
    first[0]["loginName"] = "tampered"
    second = await client.zia("/adminUsers")
    assert second[0]["loginName"] == "superadmin@example.com"
