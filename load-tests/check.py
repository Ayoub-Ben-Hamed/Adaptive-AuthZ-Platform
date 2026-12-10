"""Read Locust's ``<prefix>_stats.csv`` and compare with the Module 9 targets (labeled targets, plan E1):
``authorize hit`` p99 under 15 ms, ``authorize miss`` p99 under 60 ms, no failures. Prints one table row per
request name; exit 1 if a target is missed.

Run: ``uv run python load-tests/check.py load-out/miss``.
"""

import csv
import sys
from pathlib import Path

TARGETS_MS = {"authorize hit": 15.0, "authorize miss": 60.0}


def main(prefix: str) -> int:
    with Path(f"{prefix}_stats.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    print("| Request | count | failures | rps | p50 ms | p95 ms | p99 ms | max ms | target p99 | met |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    missed = False
    for row in rows:
        name = row["Name"]
        if name == "Aggregated":
            continue
        p99, failures = float(row["99%"]), int(row["Failure Count"])
        target = TARGETS_MS.get(name)
        met = "" if target is None else ("yes" if p99 <= target and failures == 0 else "**no**")
        missed |= met == "**no**"
        print(
            f"| {name} | {row['Request Count']} | {failures} | {float(row['Requests/s']):.0f} | "
            f"{row['50%']} | {row['95%']} | {row['99%']} | {float(row['Max Response Time']):.0f} | "
            f"{'' if target is None else f'{target:.0f}'} | {met} |"
        )
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
