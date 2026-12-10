"""Summarise a ``/metrics`` scrape taken after a load run (Module 9, plan E2): the server-side view next to
Locust's client-side one. Decision latency by cache result, event-loop lag, audit queue and losses, breakers.
A client p99 far above the server's means the wait is before the handler (accept queue, event loop).

Run: ``uv run python load-tests/metrics_summary.py load-out/NAME.metrics`` (run.sh does it).
"""

import re
import sys
from pathlib import Path

LABELS = re.compile(r'(\w+)="([^"]*)"')


def samples(text: str, name: str) -> list[tuple[dict[str, str], float]]:
    """Every sample of one metric name, with its labels."""
    out = []
    for line in text.splitlines():
        if line.startswith(name) and not line.startswith("#"):
            head, _, value = line.rpartition(" ")
            if head.split("{")[0] == name:
                out.append((dict(LABELS.findall(head)), float(value)))
    return out


def quantile(buckets: dict[float, float], count: float, q: float) -> str:
    """The upper bound of the bucket holding quantile ``q`` (a histogram only knows that much)."""
    for le in sorted(buckets):
        if buckets[le] >= q * count:
            return "over 1000 ms" if le == float("inf") else f"<= {le * 1000:g} ms"
    return "n/a"


def histogram(text: str, name: str, **want: str) -> str:
    """Count, mean, and the p50, p95 and p99 buckets of a histogram, summed over the other labels."""
    buckets: dict[float, float] = {}
    for labels, value in samples(text, f"{name}_bucket"):
        if all(labels.get(k) == v for k, v in want.items()):
            le = float("inf") if labels["le"] == "+Inf" else float(labels["le"])
            buckets[le] = buckets.get(le, 0.0) + value

    def matching(suffix: str) -> float:
        rows = samples(text, f"{name}_{suffix}")
        return sum(v for labels, v in rows if all(labels.get(k) == w for k, w in want.items()))

    count, total = matching("count"), matching("sum")
    if not count:
        return "no samples"
    return (
        f"count {count:.0f}, mean {1000 * total / count:.1f} ms, p50 {quantile(buckets, count, 0.5)}, "
        f"p95 {quantile(buckets, count, 0.95)}, p99 {quantile(buckets, count, 0.99)}"
    )


def main(path: str) -> None:
    """Print the summary lines."""
    text = Path(path).read_text(encoding="utf-8")
    if not text.startswith("#"):
        print(f"no metrics: {text[:200]}")
        return
    for cache in ("miss", "hit"):
        latency = histogram(text, "authz_decision_latency_seconds", cache=cache)
        print(f"server decision latency, cache {cache}: {latency}")
    print(f"event-loop lag (100 ms ticker): {histogram(text, 'authz_event_loop_lag_seconds')}")
    print(f"audit batch write: {histogram(text, 'authz_audit_batch_seconds')}")
    rows = samples(text, "authz_audit_batch_rows_sum")
    batches = samples(text, "authz_audit_batch_rows_count")
    if rows and batches and batches[0][1]:
        print(f"audit rows per batch: mean {rows[0][1] / batches[0][1]:.1f} over {batches[0][1]:.0f} batches")
    gauges = {
        f"{name}{labels}": value
        for name in ("authz_audit_queue_depth", "authz_audit_lost_total", "authz_breaker_open")
        for labels, value in samples(text, name)
    }
    print("gauges: " + ", ".join(f"{k} {v:g}" for k, v in gauges.items()))


if __name__ == "__main__":
    main(sys.argv[1])
