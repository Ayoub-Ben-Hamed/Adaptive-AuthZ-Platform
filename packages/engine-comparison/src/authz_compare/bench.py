"""Benchmark both engines on identical inputs (plan D9): the 56 bags of the scenario fixture.

Variants, per decision, policy level only (no PIP, no risk, no HTTP):
- ours: ``evaluate(release, bag)``, the compiled seed release;
- cedar: ``is_authorized`` with the policy set and schema parsed once, the input converted beforehand;
- cedar+convert: the same, plus our bag converted to Cedar's form (what an adapter would pay);
- cedar batch: ``is_authorized_batch`` of 100 copies of each request, time divided by 100;
- the breakdown: no schema validation, prebuilt ``Entities`` handles, and a one-line permit-all policy over
  the same inputs (the floor: the call itself, request and context marshalling, no policy work).
``cedarpy`` crosses from Python into Rust and marshals JSON on every call: the Cedar numbers measure the
binding as a Python service would use it, not Cedar's Rust core alone.

Run: ``uv run python -m authz_compare.bench [--rounds 1000]``
"""

import argparse
import json
import os
import platform
import statistics
import sys
import time
from collections.abc import Callable
from functools import partial
from importlib.metadata import version

from authz_compare.engine import cedarpy
from authz_compare.fixture import cases, seed_release
from authz_compare.mapping import to_cedar
from authz_compare.runner import CedarEvaluator
from authz_core.policy.codec import decode_attributes
from authz_core.policy.combining import evaluate

WARMUP = 100
BATCH = 100


def _timed(calls: list[Callable[[], object]], rounds: int, per_call: int = 1) -> list[float]:
    """Microseconds per decision for every call of every round, after a warm-up."""
    for _ in range(WARMUP):
        for call in calls:
            call()
    samples: list[float] = []
    for _ in range(rounds):
        for call in calls:
            start = time.perf_counter_ns()
            call()
            samples.append((time.perf_counter_ns() - start) / 1000 / per_call)
    return samples


def _row(name: str, samples: list[float]) -> str:
    q = statistics.quantiles(samples, n=100)
    median, rate = statistics.median(samples), 1e6 / statistics.mean(samples)
    return f"| {name} | {median:.1f} | {q[94]:.1f} | {q[98]:.1f} | {rate:,.0f} |"


def main() -> None:
    """Print the machine, the versions and one table row per variant."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rounds", type=int, default=1000)
    rounds = parser.parse_args().rounds
    release, cedar = seed_release(), CedarEvaluator()
    bags = [decode_attributes(c["attributes"]) for c in cases()]
    inputs = [to_cedar(b) for b in bags]
    engine = cedar.engine
    assert cedarpy is not None  # noqa: S101 (CedarEvaluator raised otherwise)
    policies = cedarpy.PolicySet.from_str(cedar.policy_text)
    floor = cedarpy.PolicySet.from_str("permit (principal, action, resource);")
    handles = [cedarpy.Entities.from_json_str(json.dumps(i.entities)) for i in inputs]
    pairs = list(zip(inputs, handles, strict=True))
    variants: list[tuple[str, list[Callable[[], object]], int]] = [
        ("ours: evaluate", [partial(evaluate, release, b) for b in bags], 1),
        ("cedar: is_authorized", [partial(engine.decide, i.request, i.entities) for i in inputs], 1),
        ("cedar + conversion", [partial(cedar.evaluate, b) for b in bags], 1),
        (
            "cedar: no schema validation",
            [partial(cedarpy.is_authorized, i.request, policies, i.entities) for i in inputs],
            1,
        ),
        (
            "cedar: no schema, prebuilt Entities",
            [partial(cedarpy.is_authorized, i.request, policies, h) for i, h in pairs],
            1,
        ),
        (
            "cedar floor: permit-all policy, prebuilt Entities",
            [partial(cedarpy.is_authorized, i.request, floor, h) for i, h in pairs],
            1,
        ),
        (
            f"cedar: is_authorized_batch of {BATCH}",
            [partial(engine.decide_batch, [i.request] * BATCH, i.entities) for i in inputs],
            BATCH,
        ),
    ]
    print(f"python {sys.version.split()[0]} on {platform.platform()}, {os.cpu_count()} logical CPUs")
    print(f"cedarpy {version('cedarpy')}; {len(bags)} bags x {rounds} rounds after {WARMUP} warm-up rounds")
    print("| Variant | median us | p95 us | p99 us | decisions per second |")
    print("|---|---|---|---|---|")
    for name, calls, per_call in variants:
        effective = rounds if per_call == 1 else max(rounds // 20, 10)  # a batch call is 100 decisions
        print(_row(name, _timed(calls, effective, per_call)), flush=True)


if __name__ == "__main__":
    main()
