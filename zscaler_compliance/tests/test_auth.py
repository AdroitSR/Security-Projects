"""Authentication provider tests, all against the mock transport."""

from __future__ import annotations

import time

import httpx
import pytest

from zscaler_auditor.auth import (
    AuthError,
    LegacyAuth,
    MockAuth,
    OneAPIAuth,
    build_auth,
    obfuscate_api_key,
)
from zscaler_auditor.config import AuthMode, Secret, Settings
from zscaler_auditor.mock.transport import mock_transport


def test_obfuscation_is_deterministic_for_a_fixed_timestamp() -> None:
    key = "abcdefghijklmnop"
    first, ts1 = obfuscate_api_key(key, now_ms=1_700_000_123_456)
    second, ts2 = obfuscate_api_key(key, now_ms=1_700_000_123_456)
    assert first == second
    assert ts1 == ts2 == "1700000123456"


def test_obfuscation_changes_with_the_timestamp() -> None:
    key = "abcdefghijklmnop"
    a, _ = obfuscate_api_key(key, now_ms=1_700_000_123_456)
    b, _ = obfuscate_api_key(key, now_ms=1_700_000_987_654)
    assert a != b


def test_obfuscation_output_length_is_twelve() -> None:
    """Six digits from the low timestamp plus six from its halved form."""
    key = "0123456789abcdef"
    obfuscated, _ = obfuscate_api_key(key, now_ms=1_700_000_123_456)
    assert len(obfuscated) == 12


def test_obfuscation_rejects_a_short_key() -> None:
    with pytest.raises(AuthError):
        obfuscate_api_key("abc", now_ms=1_700_000_999_999)


def test_obfuscation_rejects_an_empty_key() -> None:
    with pytest.raises(AuthError):
        obfuscate_api_key("")


async def test_mock_auth_needs_no_credentials() -> None:
    async with httpx.AsyncClient(transport=mock_transport()) as http:
        ctx = await MockAuth().context_for("zia", http)
    assert "Authorization" not in ctx.headers


async def test_oneapi_fetches_and_caches_a_token() -> None:
    settings = Settings(
        auth_mode=AuthMode.ONEAPI,
        vanity_domain="acme",
        client_id=Secret("id"),
        client_secret=Secret("secret"),
    )
    auth = OneAPIAuth(settings)
    async with httpx.AsyncClient(transport=mock_transport()) as http:
        assert not auth.token_is_valid
        ctx = await auth.context_for("zia", http)
        assert ctx.headers["Authorization"] == "Bearer mock-oauth-token"
        assert auth.token_is_valid
        expiry = auth._expires_at
        # Second call must reuse the cached token rather than re-fetching.
        await auth.context_for("zpa", http)
        assert auth._expires_at == expiry


async def test_oneapi_token_expiry_accounts_for_skew() -> None:
    settings = Settings(
        auth_mode=AuthMode.ONEAPI,
        vanity_domain="acme",
        client_id=Secret("id"),
        client_secret=Secret("secret"),
    )
    auth = OneAPIAuth(settings)
    async with httpx.AsyncClient(transport=mock_transport()) as http:
        await auth.context_for("zia", http)
    # expires_in is 3600 in the fixture; skew is 30s.
    assert auth._expires_at < time.time() + 3600


async def test_oneapi_raises_on_rejected_credentials() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid_client"})

    settings = Settings(
        auth_mode=AuthMode.ONEAPI,
        vanity_domain="acme",
        client_id=Secret("id"),
        client_secret=Secret("wrong"),
    )
    auth = OneAPIAuth(settings)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        with pytest.raises(AuthError):
            await auth.context_for("zia", http)


async def test_legacy_auth_uses_a_cookie_for_zia_and_a_bearer_for_zpa() -> None:
    settings = Settings(
        auth_mode=AuthMode.LEGACY,
        zia_username="admin@example.com",
        zia_password=Secret("pw"),
        zia_api_key=Secret("0123456789abcdef"),
        zpa_client_id=Secret("zid"),
        zpa_client_secret=Secret("zsecret"),
        zpa_customer_id="1234",
    )
    auth = LegacyAuth(settings)
    async with httpx.AsyncClient(transport=mock_transport()) as http:
        zia_ctx = await auth.context_for("zia", http)
        zpa_ctx = await auth.context_for("zpa", http)

    assert zia_ctx.cookies["JSESSIONID"] == "mock-session"
    assert "Authorization" not in zia_ctx.headers
    assert zpa_ctx.headers["Authorization"] == "Bearer mock-zpa-token"


async def test_legacy_auth_rejects_an_unknown_product() -> None:
    settings = Settings(auth_mode=AuthMode.LEGACY)
    async with httpx.AsyncClient(transport=mock_transport()) as http:
        with pytest.raises(AuthError):
            await LegacyAuth(settings).context_for("zdx-unknown", http)


async def test_legacy_close_deletes_the_zia_session() -> None:
    settings = Settings(
        auth_mode=AuthMode.LEGACY,
        zia_username="admin@example.com",
        zia_password=Secret("pw"),
        zia_api_key=Secret("0123456789abcdef"),
    )
    auth = LegacyAuth(settings)
    async with httpx.AsyncClient(transport=mock_transport()) as http:
        await auth.context_for("zia", http)
        assert auth._zia_cookie
        await auth.close(http)
    assert auth._zia_cookie == ""


def test_build_auth_selects_by_mode() -> None:
    assert isinstance(build_auth(Settings(auth_mode=AuthMode.MOCK)), MockAuth)
    assert isinstance(
        build_auth(Settings(auth_mode=AuthMode.ONEAPI, vanity_domain="a")), OneAPIAuth
    )
    assert isinstance(build_auth(Settings(auth_mode=AuthMode.LEGACY)), LegacyAuth)


def test_secret_never_renders_its_value() -> None:
    secret = Secret("super-secret-key")
    assert "super-secret-key" not in repr(secret)
    assert "super-secret-key" not in str(secret)
    assert "super-secret-key" not in f"{secret}"
    assert secret.reveal() == "super-secret-key"


def test_settings_validation_names_the_missing_variables() -> None:
    with pytest.raises(ValueError) as exc:
        Settings(auth_mode=AuthMode.ONEAPI).validate()
    message = str(exc.value)
    assert "ZSCALER_VANITY_DOMAIN" in message
    assert "ZSCALER_CLIENT_ID" in message


def test_mock_settings_need_no_credentials() -> None:
    Settings(auth_mode=AuthMode.MOCK).validate()  # must not raise


def test_oneapi_token_url_for_non_production_cloud() -> None:
    settings = Settings(
        auth_mode=AuthMode.ONEAPI, vanity_domain="acme", oneapi_cloud="beta"
    )
    assert settings.oauth_token_url == "https://acme.zsloginbeta.net/oauth2/v1/token"


def test_oneapi_token_url_for_production() -> None:
    settings = Settings(auth_mode=AuthMode.ONEAPI, vanity_domain="acme")
    assert settings.oauth_token_url == "https://acme.zslogin.net/oauth2/v1/token"
