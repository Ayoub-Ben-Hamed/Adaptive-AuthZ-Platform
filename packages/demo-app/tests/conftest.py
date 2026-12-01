"""Shared fixtures; makes ``demo_harness`` importable. Tests in ``integration/`` need Docker."""

import sys
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from demo_harness import Demo, running

from authz_pep import Mode


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Every test in the integration folder needs Docker or real sockets."""
    for item in items:
        if "integration" in item.path.parts and "demo-app" in item.path.parts:
            item.add_marker(pytest.mark.integration)


@pytest.fixture(params=[Mode.DEPENDENCY, Mode.MIDDLEWARE], ids=["dependency", "middleware"])
async def demo(request: pytest.FixtureRequest) -> AsyncIterator[Demo]:
    """The demo app in each PEP mode: every API test runs twice."""
    async with running(Mode(request.param)) as app:
        yield app
