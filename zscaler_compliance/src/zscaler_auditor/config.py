"""Runtime configuration, loaded from environment (or a .env file).

No secret is ever written to a report, a log line, or a repr. Credential
fields are stored behind :class:`Secret`, whose ``__repr__``/``__str__``
redact.
"""

from __future__ import annotations

import enum
import os
from dataclasses import dataclass, field
from pathlib import Path


class AuthMode(str, enum.Enum):
    """How the client talks to Zscaler."""

    ONEAPI = "oneapi"  # ZIdentity OAuth2 client-credentials (current)
    LEGACY = "legacy"  # per-product API keys (ZIA session, ZPA signin)
    MOCK = "mock"  # fixture tenant, no network, no credentials


# Zscaler cloud names -> ZIA API host prefix.
ZIA_CLOUDS = {
    "zscaler": "zsapi.zscaler.net",
    "zscalerone": "zsapi.zscalerone.net",
    "zscalertwo": "zsapi.zscalertwo.net",
    "zscalerthree": "zsapi.zscalerthree.net",
    "zscloud": "zsapi.zscloud.net",
    "zscalerbeta": "zsapi.zscalerbeta.net",
    "zscalergov": "zsapi.zscalergov.net",
}

ZPA_CLOUDS = {
    "PRODUCTION": "https://config.private.zscaler.com",
    "BETA": "https://config.zpabeta.net",
    "GOV": "https://config.zpagov.net",
    "PREVIEW": "https://config.zpapreview.net",
}


class Secret:
    """A string that refuses to render itself."""

    __slots__ = ("_value",)

    def __init__(self, value: str | None) -> None:
        self._value = value or ""

    def reveal(self) -> str:
        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __repr__(self) -> str:
        return "Secret('***redacted***')" if self._value else "Secret(empty)"

    __str__ = __repr__


def _load_dotenv(path: Path) -> None:
    """Populate os.environ from a .env file without adding a dependency."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


@dataclass
class Settings:
    """Everything the client needs to reach (or fake) a tenant."""

    auth_mode: AuthMode = AuthMode.MOCK
    cloud: str = "zscaler"
    tenant_label: str = "mock-tenant"

    # OneAPI / ZIdentity
    vanity_domain: str = ""
    oneapi_cloud: str = "production"
    client_id: Secret = field(default_factory=lambda: Secret(""))
    client_secret: Secret = field(default_factory=lambda: Secret(""))

    # Legacy ZIA
    zia_username: str = ""
    zia_password: Secret = field(default_factory=lambda: Secret(""))
    zia_api_key: Secret = field(default_factory=lambda: Secret(""))

    # Legacy ZPA
    zpa_client_id: Secret = field(default_factory=lambda: Secret(""))
    zpa_client_secret: Secret = field(default_factory=lambda: Secret(""))
    zpa_customer_id: str = ""

    timeout_seconds: float = 30.0
    max_retries: int = 3
    rate_limit_per_second: float = 4.0
    verify_tls: bool = True

    @classmethod
    def from_env(cls, dotenv: str | Path | None = ".env") -> Settings:
        if dotenv:
            _load_dotenv(Path(dotenv))
        raw_mode = os.getenv("ZSCALER_AUTH_MODE", "mock").strip().lower()
        try:
            mode = AuthMode(raw_mode)
        except ValueError as exc:
            valid = ", ".join(m.value for m in AuthMode)
            raise ValueError(
                f"ZSCALER_AUTH_MODE={raw_mode!r} is not one of: {valid}"
            ) from exc

        settings = cls(
            auth_mode=mode,
            cloud=os.getenv("ZSCALER_CLOUD", "zscaler").strip(),
            tenant_label=os.getenv("ZSCALER_TENANT_LABEL", "").strip()
            or ("mock-tenant" if mode is AuthMode.MOCK else "unnamed-tenant"),
            vanity_domain=os.getenv("ZSCALER_VANITY_DOMAIN", "").strip(),
            oneapi_cloud=os.getenv("ZSCALER_ONEAPI_CLOUD", "production").strip(),
            client_id=Secret(os.getenv("ZSCALER_CLIENT_ID")),
            client_secret=Secret(os.getenv("ZSCALER_CLIENT_SECRET")),
            zia_username=os.getenv("ZIA_USERNAME", "").strip(),
            zia_password=Secret(os.getenv("ZIA_PASSWORD")),
            zia_api_key=Secret(os.getenv("ZIA_API_KEY")),
            zpa_client_id=Secret(os.getenv("ZPA_CLIENT_ID")),
            zpa_client_secret=Secret(os.getenv("ZPA_CLIENT_SECRET")),
            zpa_customer_id=os.getenv("ZPA_CUSTOMER_ID", "").strip(),
            timeout_seconds=float(os.getenv("ZSCALER_TIMEOUT", "30")),
            max_retries=int(os.getenv("ZSCALER_MAX_RETRIES", "3")),
            rate_limit_per_second=float(os.getenv("ZSCALER_RPS", "4")),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        """Fail fast with an actionable message rather than a 401 mid-scan."""
        if self.auth_mode is AuthMode.MOCK:
            return
        missing: list[str] = []
        if self.auth_mode is AuthMode.ONEAPI:
            if not self.vanity_domain:
                missing.append("ZSCALER_VANITY_DOMAIN")
            if not self.client_id:
                missing.append("ZSCALER_CLIENT_ID")
            if not self.client_secret:
                missing.append("ZSCALER_CLIENT_SECRET")
        else:  # LEGACY
            if not self.zia_username:
                missing.append("ZIA_USERNAME")
            if not self.zia_password:
                missing.append("ZIA_PASSWORD")
            if not self.zia_api_key:
                missing.append("ZIA_API_KEY")
            if self.cloud not in ZIA_CLOUDS:
                raise ValueError(
                    f"ZSCALER_CLOUD={self.cloud!r} unknown; expected one of: "
                    + ", ".join(sorted(ZIA_CLOUDS))
                )
        if missing:
            raise ValueError(
                f"auth_mode={self.auth_mode.value} requires: {', '.join(missing)}. "
                "Set them in .env, or use ZSCALER_AUTH_MODE=mock to run against "
                "the bundled fixture tenant."
            )

    @property
    def zia_base_url(self) -> str:
        if self.auth_mode is AuthMode.ONEAPI:
            return "https://api.zsapi.net/zia/api/v1"
        host = ZIA_CLOUDS.get(self.cloud, ZIA_CLOUDS["zscaler"])
        return f"https://{host}/api/v1"

    @property
    def zpa_base_url(self) -> str:
        if self.auth_mode is AuthMode.ONEAPI:
            return "https://api.zsapi.net/zpa/mgmtconfig/v1/admin"
        base = ZPA_CLOUDS.get(self.cloud.upper(), ZPA_CLOUDS["PRODUCTION"])
        return f"{base}/mgmtconfig/v1/admin/customers/{self.zpa_customer_id}"

    @property
    def zcc_base_url(self) -> str:
        if self.auth_mode is AuthMode.ONEAPI:
            return "https://api.zsapi.net/zcc/papi/public/v1"
        return "https://api-mobile.zscaler.net/papi/public/v1"

    @property
    def oauth_token_url(self) -> str:
        cloud = self.oneapi_cloud.lower()
        suffix = "" if cloud in ("production", "prod", "") else cloud
        return f"https://{self.vanity_domain}.zslogin{suffix}.net/oauth2/v1/token"
