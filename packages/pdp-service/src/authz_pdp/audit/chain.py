"""Hash chain per writer (plan A5): ``record_hash = SHA-256(prev_hash || canonical JSON)``.

The canonical form is built from typed values by one function, used when writing and when verifying, so
JSONB's key reordering and number normalization cannot change a hash: keys are sorted, times are UTC ISO
strings with microseconds, decimals are strings, UUIDs are strings and floats are refused.
"""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

GENESIS = bytes(32)
"""``prev_hash`` of a writer's first record."""

HASHED_FACT_COLUMNS = (
    "decision_id",
    "decided_at",
    "writer_id",
    "seq",
    "correlation_id",
    "origin_decision_id",
    "pep_id",
    "subject_id",
    "session_id",
    "resource_type",
    "resource_id",
    "action",
    "sensitivity",
    "decision",
    "reasons",
    "policy_result",
    "release_no",
    "applicable_policies",
    "matched_policies",
    "risk_score",
    "risk_level",
    "risk_rules",
    "latency_ms",
    "cache_hit",
)
"""Every stored fact column except the two hashes. Adding a column means adding it here (a test checks)."""


def _plain(value: Any) -> Any:
    match value:
        case None | bool() | int() | str():
            return value
        case float():
            raise TypeError("floats are not hashed: their text form is not stable through JSONB")
        case Decimal():
            return str(value)
        case UUID():
            return str(value)
        case datetime():
            if value.tzinfo is None:
                raise TypeError("naive datetime in an audit record")
            return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        case Mapping():
            return {str(k): _plain(v) for k, v in value.items()}
        case list() | tuple():
            return [_plain(v) for v in value]
        case _:
            raise TypeError(f"cannot hash a {type(value).__name__}")


def canonical(fact: Mapping[str, Any], detail: Mapping[str, Any]) -> bytes:
    """Bytes that are hashed: the fact columns of ``HASHED_FACT_COLUMNS`` and the detail."""
    document = {"fact": {c: fact[c] for c in HASHED_FACT_COLUMNS}, "detail": detail}
    text = json.dumps(_plain(document), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def link(prev_hash: bytes, fact: Mapping[str, Any], detail: Mapping[str, Any]) -> bytes:
    """The record hash that follows ``prev_hash``."""
    return hashlib.sha256(prev_hash + canonical(fact, detail)).digest()


@dataclass(frozen=True, slots=True)
class Head:
    """Where a writer's chain stands: the last sequence number and hash."""

    seq: int = 0
    hash: bytes = GENESIS
