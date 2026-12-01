"""The real PDP for end-to-end tests: Testcontainers Postgres and Redis, migrations, the seed, and the
PDP app served by uvicorn on a real port in a background thread. Imported by integration/conftest.py."""

import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
import uvicorn
from alembic import command
from alembic.config import Config
from testcontainers.community.postgres import PostgresContainer
from testcontainers.community.redis import RedisContainer

from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings

PDP_DIR = Path(__file__).resolve().parents[2] / "pdp-service"
PEP_KEY = "e2e-pep-key-0123456789abcdef"
PRODUCER_KEY = "e2e-producer-key-0123456789"
REDIS_PASSWORD = "e2e-redis-password"


@dataclass
class RealPdp:
    """A running PDP: its URL, its database URL for assertions, and a way to stop it."""

    url: str
    database_url: str
    server: uvicorn.Server
    thread: threading.Thread

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


@contextmanager
def start_real_pdp() -> Iterator[RealPdp]:
    with (
        PostgresContainer("postgres:18.7", username="authz", password="e2e-password", dbname="authz") as pg,
        RedisContainer("redis:8.10.3", password=REDIS_PASSWORD) as redis,
    ):
        host, port = pg.get_container_host_ip(), pg.get_exposed_port(5432)
        database_url = f"postgresql+asyncpg://authz:e2e-password@{host}:{port}/authz"
        redis_url = (
            f"redis://:{REDIS_PASSWORD}@{redis.get_container_host_ip()}:{redis.get_exposed_port(6379)}/0"
        )
        alembic = Config(str(PDP_DIR / "alembic.ini"))
        alembic.set_main_option("sqlalchemy.url", database_url)
        alembic.attributes["configure_logging"] = False
        command.upgrade(alembic, "head")
        settings = Settings(
            env=Env.TEST,
            database_url=database_url,  # type: ignore[arg-type]
            redis_url=redis_url,  # type: ignore[arg-type]
            pep_api_keys=f"demo-app:{PEP_KEY}",  # type: ignore[arg-type]
            event_producer_api_key=PRODUCER_KEY,  # type: ignore[arg-type]
            seed_on_startup=True,
            log_level="WARNING",
            # A cold Postgres pool on Windows can exceed 250 ms on the first decisions; the real budget
            # is exercised by the socket tests and the live run.
            decision_deadline_ms=2000,
            redis_timeout_seconds=0.5,
        )
        pdp_port = _free_port()
        config = uvicorn.Config(
            create_app(settings), host="127.0.0.1", port=pdp_port, log_config=None, proxy_headers=False
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{pdp_port}"
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{url}/health/ready", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            server.should_exit = True
            pytest.fail("the PDP did not become ready in 30 s")
        pdp = RealPdp(url, database_url, server, thread)
        yield pdp
        pdp.stop()
