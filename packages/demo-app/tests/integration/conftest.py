"""End-to-end fixtures: one real PDP per test module."""

from collections.abc import Iterator

import pytest
from e2e_pdp import RealPdp, start_real_pdp


@pytest.fixture(scope="module")
def real_pdp() -> Iterator[RealPdp]:
    with start_real_pdp() as pdp:
        yield pdp
