"""Typed PDP configuration from the environment (prefix ``AUTHZ_``) and, locally, from ``.env``."""

from enum import StrEnum
from pathlib import Path
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from authz_core.risk.settings import LevelThresholds


class Env(StrEnum):
    """Deployment environment; ``LOCAL`` enables the interactive API docs."""

    LOCAL = "local"
    TEST = "test"
    PROD = "prod"


class Settings(BaseSettings):
    """All PDP settings. Secrets are ``SecretStr`` so they never appear in logs or reprs."""

    model_config = SettingsConfigDict(env_prefix="AUTHZ_", extra="ignore", frozen=True)

    env: Env = Env.LOCAL
    database_url: SecretStr
    redis_url: SecretStr
    log_level: str = "INFO"
    max_body_bytes: int = Field(default=16_384, gt=0, le=1_048_576)
    seed_on_startup: bool = False
    seed_dir: Path = Path(__file__).resolve().parents[2] / "seed"
    db_pool_size: int = Field(default=10, gt=0)
    store_timeout_seconds: float = Field(default=2.0, gt=0)
    admin_user: str | None = None
    admin_password: SecretStr | None = None
    policy_reload_seconds: float = Field(default=5.0, gt=0)
    event_producer_api_key: SecretStr | None = None
    risk_medium: int = 30
    risk_high: int = 60
    risk_critical: int = 85

    @model_validator(mode="after")
    def _risk_thresholds_ascend(self) -> Self:
        self.risk_thresholds()  # raises ValueError if they do not ascend within 1..100
        return self

    def risk_thresholds(self) -> LevelThresholds:
        """Lower bounds of the MEDIUM, HIGH and CRITICAL risk levels."""
        return LevelThresholds(self.risk_medium, self.risk_high, self.risk_critical)


def load_settings() -> Settings:
    """Settings for a real run: environment first, then ``.env`` in the working directory."""
    return Settings(_env_file=".env")
