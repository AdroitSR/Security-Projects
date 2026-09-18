"""Shared fixtures. Every test runs against the mock transport - no network."""

from __future__ import annotations

import copy

import pytest

from zscaler_auditor.client import ZscalerClient
from zscaler_auditor.config import AuthMode, Settings
from zscaler_auditor.mock.tenant import TENANT
from zscaler_auditor.mock.transport import mock_transport


@pytest.fixture
def settings() -> Settings:
    return Settings(
        auth_mode=AuthMode.MOCK,
        tenant_label="pytest-tenant",
        rate_limit_per_second=1000,  # no artificial delay in tests
        max_retries=1,
    )


@pytest.fixture
def tenant() -> dict:
    """A deep copy of the fixture tenant, safe for a test to mutate."""
    return copy.deepcopy(TENANT)


@pytest.fixture
async def client(settings):
    async with ZscalerClient(settings, transport=mock_transport()) as c:
        yield c


def client_for(settings, tenant_data: dict) -> ZscalerClient:
    """Build a client bound to a customised tenant."""
    return ZscalerClient(settings, transport=mock_transport(tenant_data))
