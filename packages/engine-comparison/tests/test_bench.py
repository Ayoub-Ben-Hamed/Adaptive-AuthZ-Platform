"""S-8-11 smoke test: the benchmark runs end to end and prints one row per variant (numbers are recorded
in verification.md from a full run, not asserted)."""

import sys

import pytest

from authz_compare import bench
from authz_compare.engine import AVAILABLE, UNAVAILABLE_REASON


@pytest.mark.skipif(not AVAILABLE, reason=UNAVAILABLE_REASON)
def test_the_benchmark_prints_every_variant(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(bench, "WARMUP", 1)
    monkeypatch.setattr(bench, "BATCH", 2)
    monkeypatch.setattr(sys, "argv", ["bench", "--rounds", "2"])
    bench.main()
    rows = [
        line
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("| ") and "Variant" not in line
    ]
    assert [r.split(" | ")[0] for r in rows] == [
        "| ours: evaluate",
        "| cedar: is_authorized",
        "| cedar + conversion",
        "| cedar: no schema validation",
        "| cedar: no schema, prebuilt Entities",
        "| cedar floor: permit-all policy, prebuilt Entities",
        "| cedar: is_authorized_batch of 2",
    ]
