"""Engine micro-benchmark (Module 9, plan E1): ``authz_core.decision.pipeline.decide`` alone, the step every
production and simulated decision runs, on the 56 attribute bags of the scenario fixture with the compiled
seed release. No PIP, no Redis, no HTTP: the floor under the API numbers. Target (labeled): p99 under 1 ms.

Variants: LOW risk, HIGH risk (step-up and DENY paths), ``explain=True`` (the simulator's traces).

Run: ``uv run python load-tests/bench_decide.py [--rounds 2000]``
"""

import argparse
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

from authz_core.decision.combiner import RiskView
from authz_core.decision.pipeline import decide
from authz_core.model.enums import RiskLevel
from authz_core.policy.codec import decode_attributes
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import NamedCondition, Policy

REPOSITORY = Path(__file__).resolve().parents[1]
SEED = REPOSITORY / "packages" / "pdp-service" / "seed"
SCENARIOS = REPOSITORY / "tests" / "fixtures" / "policy-scenarios.json"
WARMUP = 200
TARGET_P99_US = 1000.0


def seed_release() -> CompiledRelease:
    """The seed release compiled as the PDP compiles it."""
    return compile_release(
        [
            VersionedPolicy(Policy.model_validate_json(p.read_bytes()), 1)
            for p in sorted(SEED.glob("policies/*.json"))
        ],
        [NamedCondition.model_validate_json(p.read_bytes()) for p in sorted(SEED.glob("conditions/*.json"))],
        release_no=1,
    )


def samples(rounds: int, risk: RiskView, *, explain: bool) -> list[float]:
    """Microseconds per ``decide`` call, every bag every round, after a warm-up."""
    release = seed_release()
    bags = [
        decode_attributes(case["attributes"])
        for case in json.loads(SCENARIOS.read_text(encoding="utf-8"))["cases"]
    ]
    for _ in range(WARMUP):
        for bag in bags:
            decide(bag, release, risk, explain=explain)
    out: list[float] = []
    for _ in range(rounds):
        for bag in bags:
            start = time.perf_counter_ns()
            decide(bag, release, risk, explain=explain)
            out.append((time.perf_counter_ns() - start) / 1000)
    return out


def main() -> int:
    """Print the machine and one row per variant; exit 1 if a p99 misses the target."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rounds", type=int, default=2000)
    args = parser.parse_args()
    print(
        f"{platform.processor() or platform.machine()}, {os.cpu_count()} logical CPUs, "
        f"{platform.system()} {platform.release()}, Python {sys.version.split()[0]}; "
        f"56 bags x {args.rounds} rounds per variant"
    )
    print("| Variant | median us | p95 us | p99 us | max us | decisions/s (one core) |")
    print("|---|---|---|---|---|---|")
    missed = False
    variants = [
        ("LOW risk", RiskView(RiskLevel.LOW, RiskLevel.LOW), False),
        ("HIGH risk", RiskView(RiskLevel.HIGH, RiskLevel.HIGH), False),
        ("LOW risk, explain", RiskView(RiskLevel.LOW, RiskLevel.LOW), True),
    ]
    for name, risk, explain in variants:
        s = samples(args.rounds, risk, explain=explain)
        q = statistics.quantiles(s, n=100)
        missed |= q[98] > TARGET_P99_US
        print(
            f"| {name} | {statistics.median(s):.1f} | {q[94]:.1f} | {q[98]:.1f} | {max(s):.0f} | "
            f"{1e6 / statistics.mean(s):,.0f} |"
        )
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
