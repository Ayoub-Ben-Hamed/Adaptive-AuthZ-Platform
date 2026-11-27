"""Typed PDP configuration from the environment (prefix ``AUTHZ_``) and, locally, from ``.env``."""

from enum import StrEnum
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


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


def load_settings() -> Settings:
    """Settings for a real run: environment first, then ``.env`` in the working directory."""
    return Settings(_env_file=".env")
