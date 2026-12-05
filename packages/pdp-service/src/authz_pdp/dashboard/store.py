"""Reading the audit: one decision, a filtered page of decisions (keyset pagination), and the read-only
transaction every dashboard read runs in."""

import base64
import binascii
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Select, and_, any_, literal, or_, select, text, tuple_
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from authz_pdp.adapters.postgres.tables import decision_audit, decision_audit_detail
from authz_pdp.dashboard.queries import Filters, plain

READ_TIMEOUT_MS = 15_000
"""Aggregations over a month of rows need more than the 2 s the decision path allows its statements."""


@asynccontextmanager
async def reading(engine: AsyncEngine, timeout_ms: int = READ_TIMEOUT_MS) -> AsyncIterator[AsyncConnection]:
    """A read-only transaction with its own statement timeout: a dashboard read can neither write nor hold
    a connection for long (the pool is shared with decisions)."""
    async with engine.begin() as conn:
        await conn.execute(text("SET TRANSACTION READ ONLY"))
        await conn.execute(text("SELECT set_config('statement_timeout', :ms, true)"), {"ms": str(timeout_ms)})
        yield conn


class CursorError(ValueError):
    """A pagination cursor that was not produced by this API."""


@dataclass(frozen=True, slots=True)
class Cursor:
    """Position after the last row of a page, newest first: ``(decided_at, decision_id)``."""

    decided_at: datetime
    decision_id: UUID

    def encode(self) -> str:
        """Opaque to clients (base64url JSON); validated on the way back in."""
        raw = json.dumps({"t": self.decided_at.isoformat(), "id": str(self.decision_id)}).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    @classmethod
    def decode(cls, value: str) -> Cursor:
        """Parse a cursor; anything malformed is a ``CursorError``."""
        try:
            data = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
            at = datetime.fromisoformat(data["t"])
            if at.tzinfo is None:
                raise CursorError("cursor time without zone")
            return cls(at, UUID(data["id"]))
        except (binascii.Error, ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise CursorError("invalid cursor") from exc


@dataclass(frozen=True, slots=True)
class DecisionFilters:
    """Filters of the decision list on top of the window: all equality on indexed or narrow columns."""

    window: Filters
    subject_id: str | None = None
    resource_id: str | None = None
    session_id: str | None = None
    correlation_id: str | None = None
    reason: str | None = None
    policy: str | None = None


def _filtered(f: DecisionFilters) -> Select[Any]:
    a = decision_audit.c
    query = select(decision_audit).where(a.decided_at >= f.window.start, a.decided_at < f.window.end)
    for column, value in (
        (a.pep_id, f.window.pep_id),
        (a.resource_type, f.window.resource_type),
        (a.decision, f.window.decision),
        (a.subject_id, f.subject_id),
        (a.resource_id, f.resource_id),
        (a.session_id, f.session_id),
        (a.correlation_id, f.correlation_id),
    ):
        if value is not None:
            query = query.where(column == value)
    if f.reason is not None:
        # ``value = ANY(array)``: the generic ARRAY type of tables.py has no ``@>`` operator.
        query = query.where(literal(f.reason) == any_(a.reasons))
    if f.policy is not None:
        query = query.where(
            or_(
                literal(f.policy) == any_(a.applicable_policies),
                literal(f.policy) == any_(a.matched_policies),
            )
        )
    return query


async def page(
    conn: AsyncConnection, f: DecisionFilters, *, limit: int, after: Cursor | None
) -> tuple[list[dict[str, Any]], Cursor | None]:
    """One page, newest first. Keyset: ``WHERE (decided_at, decision_id) < cursor``, so page 900 costs
    what page 1 costs, and rows inserted meanwhile do not shift pages (OFFSET would do both wrong)."""
    a = decision_audit.c
    query = _filtered(f)
    if after is not None:
        query = query.where(tuple_(a.decided_at, a.decision_id) < tuple_(after.decided_at, after.decision_id))
    query = query.order_by(a.decided_at.desc(), a.decision_id.desc()).limit(limit + 1)
    rows = [dict(r) for r in (await conn.execute(query)).mappings()]
    more = len(rows) > limit
    rows = rows[:limit]
    cursor = Cursor(rows[-1]["decided_at"], rows[-1]["decision_id"]) if more and rows else None
    return [_public(r) for r in rows], cursor


def _public(row: dict[str, Any]) -> dict[str, Any]:
    """Hashes as hex (bytes are not JSON)."""
    out = plain({k: v for k, v in row.items() if k not in ("prev_hash", "record_hash")})
    out["record_hash"] = row["record_hash"].hex()
    out["prev_hash"] = row["prev_hash"].hex()
    return out  # type: ignore[no-any-return]


async def one(conn: AsyncConnection, decision_id: UUID) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Fact row and detail of one decision (one index probe per monthly partition)."""
    d = decision_audit_detail.c
    query = (
        select(decision_audit, d.detail)
        .join(
            decision_audit_detail,
            and_(d.decision_id == decision_audit.c.decision_id, d.decided_at == decision_audit.c.decided_at),
        )
        .where(decision_audit.c.decision_id == decision_id)
        .limit(1)
    )
    row = (await conn.execute(query)).mappings().first()
    if row is None:
        return None
    data = dict(row)
    detail: dict[str, Any] = data.pop("detail")
    return _public(data), detail
