"""Demo app settings (prefix ``AUTHZ_DEMO_``); secrets are ``SecretStr`` and never logged."""

from datetime import timedelta
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from authz_pep import Mode


class DemoSettings(BaseSettings):
    """Everything the demo app reads from the environment. Tests build it with ``_env_file=None``."""

    model_config = SettingsConfigDict(
        env_prefix="AUTHZ_DEMO_", extra="ignore", frozen=True, validate_by_name=True, validate_by_alias=True
    )

    pdp_url: str = "http://127.0.0.1:8090"
    pep_api_key: SecretStr = Field(min_length=16)
    # The PDP's producer key: same variable as the PDP reads, so one .env serves both.
    event_producer_api_key: SecretStr = Field(min_length=16, validation_alias="AUTHZ_EVENT_PRODUCER_API_KEY")
    password: SecretStr = Field(min_length=12, description="One demo password for every seed user")
    device_key: SecretStr = Field(min_length=32, description="HMAC key of the device cookie")
    public_origin: str = "http://127.0.0.1:8081"
    cookie_secure: bool = True
    trusted_proxies: str = Field("", description="Comma-separated CIDRs allowed to set X-Forwarded-For")
    lab_mode: bool = False
    pep_mode: Mode = Mode.DEPENDENCY
    pdp_timeout_ms: int = Field(300, ge=50, le=5000)
    event_timeout_ms: int = Field(2000, ge=100, le=10_000)
    session_idle_minutes: int = Field(30, ge=1)
    session_absolute_hours: int = Field(8, ge=1)
    log_level: str = "INFO"

    @model_validator(mode="after")
    def _proxies_parse(self) -> Self:
        self.proxy_networks()  # a malformed CIDR fails at startup, not on the first request
        return self

    def proxy_networks(self) -> tuple[IPv4Network | IPv6Network, ...]:
        """Trusted reverse proxies; empty means the socket peer is always the client."""
        return tuple(ip_network(part.strip()) for part in self.trusted_proxies.split(",") if part.strip())

    @property
    def session_idle(self) -> timedelta:
        """Inactivity after which a session ends."""
        return timedelta(minutes=self.session_idle_minutes)

    @property
    def session_absolute(self) -> timedelta:
        """Lifetime after which a session ends whatever the activity."""
        return timedelta(hours=self.session_absolute_hours)


def load_settings() -> DemoSettings:
    """Settings for a real run: environment first, then ``.env`` in the working directory."""
    return DemoSettings(_env_file=".env")
