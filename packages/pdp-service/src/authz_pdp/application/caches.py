"""Attribute cache, decision cache, idempotency store and rate limiter, all on the ``Kv`` port.

Keys (plan section 4.5): the epoch invalidates attributes and decisions on any subject, resource or
device write; the policy generation and the live risk level are part of every decision key.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from authz_core.model import (
    AuthorizationRequest,
    Decision,
    Device,
    Resource,
    ResourceType,
    RiskLevel,
    Subject,
)
from authz_pdp.adapters.kv import Kv

EPOCH_KEY = "authz:epoch"
ATTRIBUTE_TTL = 300
DECISION_TTL = 30
IDEMPOTENCY_TTL = 60


def request_hash(request: AuthorizationRequest) -> str:
    """SHA-256 of the canonical request JSON: every field, so any difference is a different key."""
    canonical = json.dumps(request.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


class Caches:
    """Everything the decision path caches. Misses (unknown ids) are never cached."""

    def __init__(self, kv: Kv) -> None:
        self._kv = kv

    async def epoch(self) -> int:
        """The current attribute epoch (0 before the first bump)."""
        return int(await self._kv.get(EPOCH_KEY) or 0)

    async def bump_epoch(self) -> int:
        """Invalidate every cached attribute and decision. Called by every writer of PIP data."""
        return await self._kv.incr(EPOCH_KEY)

    async def subject(self, epoch: int, subject_id: str) -> Subject | None:
        raw = await self._kv.get(f"pip:{epoch}:subject:{subject_id}")
        return Subject.model_validate_json(raw) if raw else None

    async def put_subject(self, epoch: int, subject: Subject) -> None:
        await self._kv.set(f"pip:{epoch}:subject:{subject.id}", subject.model_dump_json(), ATTRIBUTE_TTL)

    async def resource(self, epoch: int, resource_type: ResourceType, resource_id: str) -> Resource | None:
        raw = await self._kv.get(f"pip:{epoch}:resource:{resource_type.value}:{resource_id}")
        return Resource.model_validate_json(raw) if raw else None

    async def put_resource(self, epoch: int, resource: Resource) -> None:
        key = f"pip:{epoch}:resource:{resource.type.value}:{resource.id}"
        await self._kv.set(key, resource.model_dump_json(), ATTRIBUTE_TTL)

    async def device(self, epoch: int, device_id: str) -> Device | None:
        raw = await self._kv.get(f"pip:{epoch}:device:{device_id}")
        return Device.model_validate_json(raw) if raw else None

    async def put_device(self, epoch: int, device: Device) -> None:
        await self._kv.set(f"pip:{epoch}:device:{device.id}", device.model_dump_json(), ATTRIBUTE_TTL)

    @staticmethod
    def decision_key(generation: int, epoch: int, level: RiskLevel, request: AuthorizationRequest) -> str:
        """``decision:{generation}:{epoch}:{risk_level}:{sha256(request)}``."""
        return f"decision:{generation}:{epoch}:{level.value}:{request_hash(request)}"

    async def decision(self, key: str) -> Decision | None:
        raw = await self._kv.get(key)
        return Decision.model_validate_json(raw) if raw else None

    async def put_decision(self, key: str, decision: Decision) -> None:
        await self._kv.set(key, decision.model_dump_json(), DECISION_TTL)

    async def idempotent(self, pep_id: str, key: str) -> tuple[str, Decision] | None:
        """A stored (request hash, decision) for this PEP and Idempotency-Key, or None."""
        raw = await self._kv.get(f"idem:{pep_id}:{key}")
        if raw is None:
            return None
        stored: dict[str, Any] = json.loads(raw)
        return stored["request"], Decision.model_validate_json(stored["decision"])

    async def put_idempotent(
        self, pep_id: str, key: str, request: AuthorizationRequest, decision: Decision
    ) -> None:
        value = json.dumps({"request": request_hash(request), "decision": decision.model_dump_json()})
        await self._kv.set(f"idem:{pep_id}:{key}", value, IDEMPOTENCY_TTL)


@dataclass(frozen=True, slots=True)
class RateResult:
    """Whether the call may proceed, and when the window resets."""

    allowed: bool
    retry_after: int


class RateLimiter:
    """Fixed window per PEP and minute. A burst of up to 2x the limit is possible across a window edge
    (documented; GCRA would smooth it)."""

    def __init__(self, kv: Kv, per_minute: int) -> None:
        self._kv = kv
        self._limit = per_minute

    async def hit(self, pep_id: str, now: datetime) -> RateResult:
        """Count one request; refuse beyond the limit."""
        minute = int(now.timestamp()) // 60
        n = await self._kv.incr_window(f"rl:{pep_id}:{minute}", 60)
        return RateResult(n <= self._limit, 60 - int(now.timestamp()) % 60)
