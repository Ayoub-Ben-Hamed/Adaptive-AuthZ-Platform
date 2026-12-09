"""Typed PDP configuration from the environment (prefix ``AUTHZ_``) and, locally, from ``.env``."""

from enum import StrEnum
from pathlib import Path
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from authz_core.risk.settings import LevelThresholds
from authz_pdp.security.pep import parse_pep_keys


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
    """The runtime role's connection (``authz_app`` in ``authz_runtime``): audit INSERT and SELECT only."""
    owner_database_url: SecretStr | None = None
    """The schema owner: migrations, seed, retention, ``db-user``. Unset means ``database_url`` is the owner
    (the pre-Module 6 setup; the triggers still refuse audit changes)."""
    redis_url: SecretStr
    log_level: str = "INFO"
    max_body_bytes: int = Field(default=16_384, gt=0, le=1_048_576)
    seed_on_startup: bool = False
    seed_dir: Path = Path(__file__).resolve().parents[2] / "seed"
    # Source-tree defaults; an installed package (the Docker image) sets both to where it copied the files.
    alembic_ini: Path = Path(__file__).resolve().parents[2] / "alembic.ini"
    policy_scenarios: Path = (
        Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "policy-scenarios.json"
    )
    """The hand-written scenarios the simulator's ``policy-scenarios`` request set compares on."""
    db_pool_size: int = Field(default=10, gt=0)
    store_timeout_seconds: float = Field(default=2.0, gt=0)
    redis_timeout_seconds: float = Field(default=0.05, gt=0, le=5)
    admin_user: str | None = None
    admin_password: SecretStr | None = None
    auditor_user: str | None = None
    auditor_password: SecretStr | None = None
    policy_reload_seconds: float = Field(default=5.0, gt=0)
    event_producer_api_key: SecretStr | None = None
    risk_medium: int = 30
    risk_high: int = 60
    risk_critical: int = 85
    pep_api_keys: SecretStr | None = None
    rate_limit_per_minute: int = Field(default=1200, gt=0)
    breaker_failures: int = Field(default=5, ge=0)
    """Consecutive store errors that open a circuit breaker (Module 9); 0 disables the breakers."""
    breaker_open_seconds: float = Field(default=5.0, gt=0, le=300)
    """How long an open breaker fails calls at once before letting one trial through."""
    event_rate_limit_per_minute: int = Field(default=3000, gt=0)
    """Events per minute from the producer key (Module 9, threat T-08): a runaway producer cannot flood the
    risk store and the event history."""
    decision_deadline_ms: int = Field(default=250, gt=0, le=5000)
    audit_queue_size: int = Field(default=1000, gt=0)
    audit_partitions_ahead: int = Field(default=3, ge=0, le=24)
    audit_retention_months: int = Field(default=13, ge=1, le=120)

    @model_validator(mode="after")
    def _risk_thresholds_ascend(self) -> Self:
        self.risk_thresholds()  # raises ValueError if they do not ascend within 1..100
        parse_pep_keys(self.pep_api_keys)  # raises on a malformed entry, at startup
        return self

    def owner_url(self) -> str:
        """URL for schema and data administration: the owner's if configured, else the runtime URL."""
        return (self.owner_database_url or self.database_url).get_secret_value()

    def risk_thresholds(self) -> LevelThresholds:
        """Lower bounds of the MEDIUM, HIGH and CRITICAL risk levels."""
        return LevelThresholds(self.risk_medium, self.risk_high, self.risk_critical)


def load_settings() -> Settings:
    """Settings for a real run: environment first, then ``.env`` in the working directory."""
    return Settings(_env_file=".env")
