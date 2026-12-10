"""Prometheus metrics of the PDP (Module 9, ADR-023): one registry per app, so tests and workers do not
share counters. Exposed at ``GET /metrics`` to the auditor or the admin only (metrics describe traffic).

Cache hit ratio is a query:
``rate(authz_decisions_total{cache="hit"}[5m]) / rate(authz_decisions_total[5m])``.
"""

import asyncio
import time
from collections.abc import Callable, Mapping

import structlog
from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

from authz_core.model import Decision

log = structlog.get_logger(__name__)

LATENCY_BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.015, 0.025, 0.04, 0.06, 0.1, 0.15, 0.25, 0.5, 1.0)
"""Seconds; 15 ms and 60 ms are the Module 9 targets, 250 ms the decision deadline."""
LAG_BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0)


class Metrics:
    """Every metric of one PDP process."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.decision_latency = Histogram(
            "authz_decision_latency_seconds",
            "Time to decide, audit write included, by decision and cache result",
            ["decision", "cache"],
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.decisions = Counter(
            "authz_decisions_total",
            "Decisions by outcome, first reason and cache result",
            ["decision", "reason", "cache"],
            registry=self.registry,
        )
        self.rate_limited = Counter(
            "authz_rate_limited_total", "Requests refused with 429", ["who"], registry=self.registry
        )
        self.events = Counter(
            "authz_events_total",
            "Authentication events received, by type and status",
            ["type", "status"],
            registry=self.registry,
        )
        self.loop_lag = Histogram(
            "authz_event_loop_lag_seconds",
            "How late a 100 ms ticker wakes up: time the event loop was blocked",
            buckets=LAG_BUCKETS,
            registry=self.registry,
        )
        self.audit_batch_seconds = Histogram(
            "authz_audit_batch_seconds",
            "Time to write one audit batch (a waited record waits for the batch in flight and its own)",
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.audit_batch_rows = Histogram(
            "authz_audit_batch_rows",
            "Records per audit batch",
            buckets=(1, 2, 5, 10, 20, 50, 100, 200),
            registry=self.registry,
        )
        self.audit_queue = Gauge("authz_audit_queue_depth", "Audit records waiting", registry=self.registry)
        self.audit_lost = Gauge(
            "authz_audit_lost_total", "Audit records lost since start", registry=self.registry
        )
        self.breaker_open = Gauge(
            "authz_breaker_open",
            "1 while a store's circuit breaker is open or half-open",
            ["store"],
            registry=self.registry,
        )

    def watch(
        self,
        *,
        audit_pending: Callable[[], int],
        audit_lost: Callable[[], int],
        breakers_open: Mapping[str, Callable[[], float]],
    ) -> None:
        """Gauges read at scrape time. Typed here because prometheus-client's ``set_function`` is not: a
        value passed instead of a callable type-checked and failed only at the first scrape (Module 9)."""
        self.audit_queue.set_function(audit_pending)
        self.audit_lost.set_function(audit_lost)
        for name, is_open in breakers_open.items():
            self.breaker_open.labels(name).set_function(is_open)

    def audit_batch(self, rows: int, seconds: float) -> None:
        """One audit batch written."""
        self.audit_batch_rows.observe(rows)
        self.audit_batch_seconds.observe(seconds)

    def decision(self, decision: Decision, cache_hit: bool, seconds: float) -> None:
        """Record one decision."""
        cache = "hit" if cache_hit else "miss"
        first = decision.reasons[0].value if decision.reasons else "NONE"
        self.decision_latency.labels(decision.decision.value, cache).observe(seconds)
        self.decisions.labels(decision.decision.value, first, cache).inc()


async def watch_loop_lag(metrics: Metrics, every: float = 0.1) -> None:
    """Sleep ``every`` seconds and record how much later the loop woke: any blocking call shows here."""
    while True:
        start = time.perf_counter()
        await asyncio.sleep(every)
        metrics.loop_lag.observe(max(0.0, time.perf_counter() - start - every))
